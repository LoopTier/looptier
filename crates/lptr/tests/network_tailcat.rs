#![allow(missing_docs)]
#![cfg(feature = "net-tailcat")]
//! CLI tests of the Tailcat network type with one Service.
//!
//! Each test starts the test relay server in the test process. The
//! Service gets the address of the relay server and of its relay map
//! through the test variables of the test build. No test reaches a
//! public relay server. No Service of this file advertises on the local
//! network.

mod common;

use common::tailcat::{OWN_RELAY_HOST, TestRelay, is_tunnel_address};
use common::{ServiceProcess, detail_field, lptr_cmd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The join deadline of `network add`.
const JOIN_DEADLINE: Duration = Duration::from_secs(25);

/// The bound of one CLI command of these tests. It holds the join
/// deadline and the start of the client.
const COMMAND_BOUND: Duration = Duration::from_secs(60);

/// The first line of the notice of the public relay servers.
const NOTICE_HEAD: &str = "notice: this network uses the free relay servers of Tailscale";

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

/// The cells of the `network list` row of the Tailcat type, if any.
fn tailcat_row(dir: &Path) -> Option<Vec<String>> {
    let list = network(dir, &["list"]);
    assert!(list.status.success(), "network list must succeed");
    let (stdout, _) = texts(&list);
    stdout.lines().find_map(|line| {
        let cells: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        (cells.get(1).map(String::as_str) == Some("tailcat")).then_some(cells)
    })
}

/// The state folder of the Tailcat profile `id`.
fn state_folder(dir: &Path, id: &str) -> PathBuf {
    dir.join("net").join(id)
}

/// Every path below `dir` whose file name is `name`.
fn files_named(dir: &Path, name: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(folder) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if entry.file_name() == name {
                found.push(path);
            }
        }
    }
    found
}

/// The Tailcat entries of `networks.json`.
fn tailcat_entries(dir: &Path) -> Vec<serde_json::Value> {
    let Ok(text) = std::fs::read_to_string(dir.join("networks.json")) else {
        return Vec::new();
    };
    let file: serde_json::Value = serde_json::from_str(&text).expect("networks.json parses");
    file["profiles"]
        .as_array()
        .map(|profiles| {
            profiles
                .iter()
                .filter(|p| p["type"] == "tailcat")
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}

/// Add a Tailcat network. Give the output and the time of the command.
fn add(dir: &Path, name: &str, relay: Option<&str>) -> (std::process::Output, Duration) {
    let mut args = vec!["add", "tailcat", "--name", name];
    if let Some(relay) = relay {
        args.extend(["--relay", relay]);
    }
    let started = Instant::now();
    let output = network(dir, &args);
    (output, started.elapsed())
}

/// Add a Tailcat network that must read `joined`. Give its profile ID.
fn add_joined(dir: &Path, name: &str, relay: Option<&str>) -> String {
    let (output, _) = add(dir, name, relay);
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "the add must pass: {stderr}");
    assert_eq!(stdout, format!("added \"{name}\" (joined)\n"));
    let row = tailcat_row(dir).expect("the list holds the Tailcat row");
    row[0].clone()
}

/// `network add tailcat` reads `joined` inside the join deadline, and
/// `network list` shows the type and the tunnel address.
///
/// Falsification: let the add arm of `lptr-daemon/src/router.rs` give
/// the state of the registry before the relay check. The add then
/// prints `joining`, and the first assertion goes RED.
#[test]
fn add_reads_joined_and_lists_the_type() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = relay.service(tmp.path()).start();

    let (output, took) = add(tmp.path(), "cat", None);
    let (stdout, stderr) = texts(&output);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert_eq!(stdout, "added \"cat\" (joined)\n", "the state word");
    assert!(took < JOIN_DEADLINE, "the add took {took:?}");

    let row = tailcat_row(tmp.path()).expect("the list holds the Tailcat row");
    assert_eq!(row[1], "tailcat", "the TYPE cell: {row:?}");
    assert_eq!(row[2], "joined", "the STATE cell: {row:?}");
    assert!(
        is_tunnel_address(&row[3]),
        "the ADDRESS cell holds a tunnel address: {row:?}"
    );
}

/// A failed join exits 1 with `join_failed` and the relay cause. It
/// leaves no profile and no key file.
///
/// The relay server and its relay map are down, so the fetch of the map
/// fails at the start.
///
/// Falsification: drop the folder from the rollback of the Tailcat add
/// in `lptr-daemon/src/router.rs`. The key file then stays, and the last
/// assertion goes RED.
#[test]
fn a_failed_join_leaves_no_profile_and_no_key_file() {
    let relay = TestRelay::start();
    relay.stop();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = relay.service(tmp.path()).start();

    let (output, _) = add(tmp.path(), "cat", None);
    let (stdout, stderr) = texts(&output);
    assert_eq!(output.status.code(), Some(1), "{stdout}{stderr}");
    assert!(stderr.contains("join failed"), "join_failed: {stderr}");
    assert!(stderr.contains("relay_map_failed"), "the cause: {stderr}");
    assert!(!stderr.contains(NOTICE_HEAD), "no notice: {stderr}");

    assert!(tailcat_row(tmp.path()).is_none(), "the list has no row");
    assert!(
        tailcat_entries(tmp.path()).is_empty(),
        "no entry in the file"
    );
    assert!(
        files_named(tmp.path(), "keys.json").is_empty(),
        "no key file stays"
    );
}

/// The public relay source prints the notice one time on stderr. The
/// notice names the free relay servers, their limits, what a relay
/// server sees, and `--relay`. Stdout holds the result alone.
///
/// Falsification: print the notice for each relay source in
/// `cmd_network_add` of `lptr/src/main.rs`. The tests of a relay server
/// of the user then go RED. Drop the notice, and this test goes RED.
#[test]
fn the_public_relay_source_prints_one_notice() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = relay.service(tmp.path()).start();

    let (output, _) = add(tmp.path(), "cat", None);
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(
        stderr.matches(NOTICE_HEAD).count(),
        1,
        "one notice: {stderr}"
    );
    for part in [
        "free relay servers of Tailscale (tailcat.dev)",
        "They limit the data rate and promise no uptime.",
        "A relay server sees the tunnel keys, the network addresses, and the timing of your Points.",
        "It cannot read your data: LoopTier encrypts all data end to end.",
        "A relay server of your own: lptr network set <name> --relay <host>",
    ] {
        assert!(stderr.contains(part), "the notice holds {part:?}: {stderr}");
    }
    assert_eq!(
        stdout, "added \"cat\" (joined)\n",
        "stdout holds the result alone"
    );
}

/// A bad relay value is a usage error. The client sends no request, so
/// no profile comes. A good add with a host keeps the host in
/// `networks.json`.
///
/// The bad value runs twice: once with no Service and once with one. A
/// request with no Service gives exit 1, so exit 2 shows that no request
/// went out.
///
/// Falsification: drop the relay check of `cmd_network_add`. The value
/// then reaches the Service, and the exit code goes RED.
#[test]
fn a_bad_relay_value_is_a_usage_error() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().unwrap();

    let (output, _) = add(tmp.path(), "cat", Some("not a host"));
    let (_, stderr) = texts(&output);
    assert_eq!(output.status.code(), Some(2), "no Service: {stderr}");
    assert!(
        stderr.contains("not a host"),
        "the error names the value: {stderr}"
    );

    let _svc = relay.service(tmp.path()).start();
    let (output, _) = add(tmp.path(), "cat", Some("not a host"));
    let (_, stderr) = texts(&output);
    assert_eq!(output.status.code(), Some(2), "with a Service: {stderr}");
    assert!(tailcat_row(tmp.path()).is_none(), "no profile came");
    assert!(tailcat_entries(tmp.path()).is_empty(), "no entry came");

    add_joined(tmp.path(), "cat", Some(OWN_RELAY_HOST));
    let entries = tailcat_entries(tmp.path());
    assert_eq!(entries.len(), 1, "{entries:?}");
    assert_eq!(
        entries[0]["params"],
        serde_json::json!({ "relay": OWN_RELAY_HOST }),
        "the entry stores the relay source alone"
    );
}

/// `network show` of a Tailcat profile on a relay server of the user
/// prints the six fields. `--json` gives the same fields in one
/// document. The add of that profile prints no notice.
///
/// Falsification: give the relay source `public` in `tailcat_show` of
/// `lptr-daemon/src/router.rs`. The relay assertion then goes RED.
#[test]
fn show_prints_the_six_fields() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = relay.service(tmp.path()).start();

    let (output, _) = add(tmp.path(), "cat", Some(OWN_RELAY_HOST));
    let (_, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert!(
        !stderr.contains(NOTICE_HEAD),
        "no notice for an own relay: {stderr}"
    );

    let show = network(tmp.path(), &["show", "cat"]);
    let (stdout, stderr) = texts(&show);
    assert!(show.status.success(), "{stderr}");
    let fields: Vec<&str> = stdout.lines().collect();
    assert_eq!(fields.len(), 6, "six fields: {stdout}");
    assert_eq!(detail_field(&stdout, "Type").as_deref(), Some("tailcat"));
    assert_eq!(detail_field(&stdout, "State").as_deref(), Some("joined"));
    assert_eq!(detail_field(&stdout, "Enabled").as_deref(), Some("true"));
    let address = detail_field(&stdout, "Tunnel address").expect("the address line");
    assert!(is_tunnel_address(&address), "{stdout}");
    assert_eq!(
        detail_field(&stdout, "Relay").as_deref(),
        Some(OWN_RELAY_HOST),
        "the relay source reads the host name"
    );
    let region = detail_field(&stdout, "Relay region").expect("the region line");
    let region_id: i64 = region.parse().expect("the region is a number");

    let show = network(tmp.path(), &["show", "cat", "--json"]);
    let (stdout, stderr) = texts(&show);
    assert!(show.status.success(), "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("one JSON document");
    assert_eq!(json["kind"], "tailcat");
    assert_eq!(json["type"], "tailcat");
    assert_eq!(json["state"], "joined");
    assert_eq!(json["enabled"], true);
    assert_eq!(json["address"], address.as_str());
    assert_eq!(json["relay"], OWN_RELAY_HOST);
    assert_eq!(json["region"], region_id);
    assert!(json.get("cause").is_none(), "no cause when joined: {json}");
}

/// The key file has mode 0600 in a folder of mode 0700, and it holds the
/// four values. No output holds a key or a token.
///
/// The search reads `networks.json`, the log of the Service, and each
/// `--json` output. It looks for each key text and the part after its
/// prefix. It also looks for each long word that starts with `tc`, the
/// form of a token.
///
/// Falsification: put the node key into the cause of `tailcat_show` in
/// `lptr-daemon/src/router.rs`. The scan of the show output goes RED.
#[test]
fn the_key_file_has_mode_0600_and_no_output_holds_a_key() {
    use std::os::unix::fs::PermissionsExt;
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let mut svc = relay
        .service(tmp.path())
        .arg("--log-level")
        .arg("debug")
        .start();
    let id = add_joined(tmp.path(), "cat", None);

    let folder = state_folder(tmp.path(), &id);
    let path = folder.join("keys.json");
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o600, "the key file");
    assert_eq!(mode(&folder), 0o700, "the folder");
    let keys: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let mut secrets = Vec::new();
    for key in ["node_key", "psk", "check_key"] {
        let text = keys[key].as_str().expect("a key text").to_string();
        assert!(!text.is_empty(), "{key}");
        let tail = text.split_once(':').map(|(_, tail)| tail.to_string());
        secrets.push(text);
        secrets.extend(tail);
    }
    assert!(keys["region"].is_i64(), "the region: {keys}");

    let mut outputs = vec![(
        "networks.json".to_string(),
        std::fs::read_to_string(tmp.path().join("networks.json")).unwrap(),
    )];
    for args in [
        vec!["network", "show", "cat", "--json"],
        vec!["network", "peers", "cat", "--json"],
        vec!["status", "--json"],
    ] {
        let output = lptr_cmd(tmp.path())
            .env("LC_ALL", "C")
            .args(&args)
            .timeout(COMMAND_BOUND)
            .output()
            .expect("the command must run");
        assert!(output.status.success(), "{args:?}");
        let (stdout, stderr) = texts(&output);
        outputs.push((args.join(" "), format!("{stdout}{stderr}")));
    }
    let capture = svc.stop_and_collect();
    outputs.push((
        "the Service log".to_string(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&capture.stdout),
            String::from_utf8_lossy(&capture.stderr)
        ),
    ));
    for (name, text) in &outputs {
        for secret in &secrets {
            assert!(!text.contains(secret.as_str()), "{name} holds a key");
        }
        let token = text
            .split(|c: char| !c.is_ascii_alphanumeric())
            .find(|word| word.starts_with("tc") && word.len() >= 64);
        assert!(token.is_none(), "{name} holds a token");
    }
}

/// A second Tailcat network is refused with `network_type_exists`, exit
/// 1. `networks.json` and the key file keep their bytes.
///
/// Falsification: drop the type check of `add_profile_locked` in
/// `lptr-daemon/src/router.rs`. The second add then passes, and the
/// exit code goes RED.
#[test]
fn a_second_tailcat_network_is_refused() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = relay.service(tmp.path()).start();
    let id = add_joined(tmp.path(), "cat", Some(OWN_RELAY_HOST));
    let file = |p: PathBuf| std::fs::read(p).expect("the file");
    let registry = tmp.path().join("networks.json");
    let keys = state_folder(tmp.path(), &id).join("keys.json");
    let (registry_before, keys_before) = (file(registry.clone()), file(keys.clone()));

    let (output, _) = add(tmp.path(), "second", Some(OWN_RELAY_HOST));
    let (_, stderr) = texts(&output);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("this Point has a tailcat network already"),
        "network_type_exists: {stderr}"
    );
    assert_eq!(
        file(registry),
        registry_before,
        "networks.json keeps its bytes"
    );
    assert_eq!(file(keys), keys_before, "the key file keeps its bytes");
}

/// A restart of the Service starts the profile from its saved keys and
/// its saved region. The tunnel address and the key file stay.
///
/// Falsification: make new keys at each start in `load_or_create` of
/// `lptr-daemon/src/network/tailcat.rs`. The address then changes, and
/// the address assertion goes RED.
#[test]
fn a_restart_keeps_the_keys_and_the_tunnel_address() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let svc = relay.service(tmp.path()).start();
    let id = add_joined(tmp.path(), "cat", None);
    let before = tailcat_row(tmp.path()).expect("the row")[3].clone();
    let keys = state_folder(tmp.path(), &id).join("keys.json");
    let keys_before = std::fs::read(&keys).unwrap();
    drop(svc);

    let _svc: ServiceProcess = relay.service(tmp.path()).start();
    let deadline = Instant::now() + JOIN_DEADLINE + Duration::from_secs(5);
    let mut row = None;
    while Instant::now() < deadline {
        row = tailcat_row(tmp.path());
        if row.as_ref().is_some_and(|r| r[2] == "joined") {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let row = row.expect("the row after the restart");
    assert_eq!(row[2], "joined", "{row:?}");
    assert_eq!(row[3], before, "the tunnel address stays");
    assert_eq!(std::fs::read(&keys).unwrap(), keys_before, "the keys stay");
}

/// The network ID of the EasyTier profile of the three-type test.
const EASYTIER_NETWORK: &str = "tailcat-beside-easytier";

/// The secret of the EasyTier profile of the three-type test.
const EASYTIER_SECRET: &str = "a-test-secret-of-the-easytier-profile";

/// The wait for the `error` state after a relay stop. It holds two
/// failed relay checks after the next check time, with their bounds.
const RELAY_ERROR_WAIT: Duration = Duration::from_secs(150);

/// The cells of the `network list` row of the type `network_type`.
fn type_row(dir: &Path, network_type: &str) -> Option<Vec<String>> {
    let list = network(dir, &["list"]);
    assert!(list.status.success(), "network list must succeed");
    let (stdout, _) = texts(&list);
    stdout.lines().find_map(|line| {
        let cells: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        (cells.get(1).map(String::as_str) == Some(network_type)).then_some(cells)
    })
}

/// The state cell of the `network list` row of each type, in order.
fn type_states(dir: &Path, types: &[&str]) -> Vec<String> {
    types
        .iter()
        .map(|network_type| {
            type_row(dir, network_type)
                .and_then(|row| row.get(2).cloned())
                .unwrap_or_default()
        })
        .collect()
}

/// Poll until `ready` answers true, or until `bound` passes. Give the
/// last answer.
fn poll(bound: Duration, mut ready: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if ready() {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    ready()
}

/// The `network show --json` document of `name`.
fn show_json(dir: &Path, name: &str) -> serde_json::Value {
    let show = network(dir, &["show", name, "--json"]);
    let (stdout, stderr) = texts(&show);
    assert!(show.status.success(), "{stderr}");
    serde_json::from_str(&stdout).expect("one JSON document")
}

/// Send one `network_set` request with a relay value over the socket of
/// the Service. The command line has no relay option for `network set`
/// yet. Give the final reply.
fn set_relay(dir: &Path, network: &str, relay: &str) -> lptr_ipc::ServerMsg {
    use std::io::{Read, Write};
    let params = lptr_ipc::encode_body(&lptr_ipc::NetworkSetParams {
        network: network.to_string(),
        name: None,
        secret: None,
        peers: None,
        address: None,
        hostname: None,
        relay: Some(relay.to_string()),
    })
    .expect("the params encode");
    let request = lptr_ipc::encode_frame(&lptr_ipc::ClientMsg::Request {
        v: lptr_ipc::PROTOCOL_VERSION,
        cmd: lptr_ipc::CMD_NETWORK_SET.to_string(),
        params,
    })
    .expect("the request encodes");
    let mut socket = std::os::unix::net::UnixStream::connect(dir.join("lptr.sock"))
        .expect("the socket of the Service must accept");
    socket.set_read_timeout(Some(COMMAND_BOUND)).unwrap();
    socket.write_all(&request).expect("the request goes out");
    socket.shutdown(std::net::Shutdown::Write).unwrap();
    let mut reply = Vec::new();
    socket.read_to_end(&mut reply).expect("the reply comes");
    let mut offset = 0;
    while offset < reply.len() {
        let (message, used) = lptr_ipc::decode_frame::<lptr_ipc::ServerMsg>(&reply[offset..])
            .expect("each frame decodes");
        offset += used;
        if matches!(message, lptr_ipc::ServerMsg::Final { .. }) {
            return message;
        }
    }
    panic!("the Service must send a final reply");
}

/// A Tailcat profile on a relay server of the user fetches no relay map
/// and prints no notice. A restart of its node fetches none either.
///
/// A counter stands at the address of the relay map of the test build.
///
/// Falsification: give the source `public` to the node of a relay server
/// of the user in `node_config` of `lptr-daemon/src/network/tailcat.rs`.
/// The node then fetches the map, and the count assertion goes RED.
#[test]
fn lan_an_own_relay_fetches_no_map_and_prints_no_notice() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = relay.service(tmp.path()).start();

    let (output, _) = add(tmp.path(), "cat", Some(OWN_RELAY_HOST));
    let (stdout, stderr) = texts(&output);
    assert!(output.status.success(), "{stderr}");
    assert_eq!(stdout, "added \"cat\" (joined)\n");
    assert!(!stderr.contains(NOTICE_HEAD), "no notice: {stderr}");
    assert_eq!(show_json(tmp.path(), "cat")["state"], "joined");
    assert_eq!(relay.map_fetches(), 0, "the add fetched no relay map");

    let reconnect = network(tmp.path(), &["reconnect", "cat"]);
    let (stdout, stderr) = texts(&reconnect);
    assert!(reconnect.status.success(), "{stdout}{stderr}");
    assert!(stdout.contains("(joined)"), "the restart joins: {stdout}");
    assert_eq!(relay.map_fetches(), 0, "the restart fetched no relay map");
}

/// The one-Service part of `down` and `up`. `down` stops the node and
/// keeps the key file. `up` starts the node with the same keys, so the
/// tunnel address stays.
///
/// Falsification: delete the key file in `stop_profile` of
/// `lptr-daemon/src/lib.rs`. The key file assertion after `down` then
/// goes RED.
#[test]
fn lan_down_and_up_keep_the_keys_and_the_address() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = relay.service(tmp.path()).start();
    let id = add_joined(tmp.path(), "cat", None);
    let address = tailcat_row(tmp.path()).expect("the row")[3].clone();
    let keys = state_folder(tmp.path(), &id).join("keys.json");
    let keys_before = std::fs::read(&keys).unwrap();

    let down = network(tmp.path(), &["down", "cat"]);
    let (stdout, stderr) = texts(&down);
    assert!(down.status.success(), "{stderr}");
    assert_eq!(stdout, "\"cat\": stopped\nsessions closed: 0\n");
    let row = tailcat_row(tmp.path()).expect("the row after down");
    assert_eq!(row[2..4], ["stopped", "-"], "{row:?}");
    let show = network(tmp.path(), &["show", "cat"]);
    let (stdout, _) = texts(&show);
    assert_eq!(detail_field(&stdout, "State").as_deref(), Some("stopped"));
    assert_eq!(
        detail_field(&stdout, "Tunnel address").as_deref(),
        Some("-")
    );
    assert_eq!(
        std::fs::read(&keys).ok(),
        Some(keys_before.clone()),
        "down keeps the key file"
    );

    let up = network(tmp.path(), &["up", "cat"]);
    let (stdout, stderr) = texts(&up);
    assert!(up.status.success(), "{stderr}");
    assert_eq!(stdout, "\"cat\": joined\n");
    let row = tailcat_row(tmp.path()).expect("the row after up");
    assert_eq!(row[2], "joined", "{row:?}");
    assert_eq!(row[3], address, "up keeps the tunnel address");
    assert_eq!(
        std::fs::read(&keys).unwrap(),
        keys_before,
        "up keeps the keys"
    );
}

/// The one-Service part of `remove`. The removal deletes the entry, the
/// state folder, and the key file. A new add makes new keys, so the
/// tunnel address changes.
///
/// Falsification: keep the state folder of a Tailcat profile in
/// `remove_profile` of `lptr-daemon/src/lib.rs`. The key file then
/// stays, and the key file assertion goes RED.
#[test]
fn lan_remove_deletes_the_key_file_and_a_new_add_makes_new_keys() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = relay.service(tmp.path()).start();
    let id = add_joined(tmp.path(), "cat", None);
    let address = tailcat_row(tmp.path()).expect("the row")[3].clone();

    let remove = network(tmp.path(), &["remove", "cat"]);
    let (stdout, stderr) = texts(&remove);
    assert!(remove.status.success(), "{stderr}");
    assert!(stdout.contains("sessions closed: 0"), "{stdout}");
    assert!(tailcat_row(tmp.path()).is_none(), "the list has no row");
    assert!(tailcat_entries(tmp.path()).is_empty(), "no entry stays");
    assert!(
        !state_folder(tmp.path(), &id).exists(),
        "the state folder goes"
    );
    assert!(
        files_named(tmp.path(), "keys.json").is_empty(),
        "no key file stays"
    );

    let new_id = add_joined(tmp.path(), "cat", None);
    let new_address = tailcat_row(tmp.path()).expect("the new row")[3].clone();
    assert_ne!(new_id, id, "a new profile");
    assert!(is_tunnel_address(&new_address), "{new_address}");
    assert_ne!(new_address, address, "new keys give a new tunnel address");
}

/// A change of the relay source restarts a running node on the new
/// relay server. The keys stay, so the tunnel address stays. A bad
/// value is `invalid_params` and changes nothing.
///
/// The request goes over the socket of the Service. The count of the
/// relay map shows that the new start used the relay server of the user.
///
/// Falsification: drop the write of the relay in `set_profile` of
/// `lptr-daemon/src/lib.rs`. The restart then fetches the map again,
/// and the count assertion goes RED.
#[test]
fn lan_a_relay_change_restarts_the_node_on_the_new_relay() {
    let relay = TestRelay::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = relay.service(tmp.path()).start();
    add_joined(tmp.path(), "cat", None);
    let before = show_json(tmp.path(), "cat");
    assert_eq!(before["relay"], "public");
    let fetches = relay.map_fetches();
    assert!(fetches > 0, "the public source fetched the map");

    let body = match set_relay(tmp.path(), "cat", OWN_RELAY_HOST) {
        lptr_ipc::ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } => body,
        other => panic!("the change must pass: {other:?}"),
    };
    let result: lptr_ipc::NetworkLifecycleResult =
        lptr_ipc::decode_body(&body).expect("the result decodes");
    assert_eq!(result.changed, vec!["relay"]);
    assert!(result.restarted, "the running node restarts");

    let mut shown = serde_json::Value::Null;
    let joined = poll(JOIN_DEADLINE, || {
        shown = show_json(tmp.path(), "cat");
        shown["state"] == "joined"
    });
    assert!(joined, "the node joins on the new relay: {shown}");
    assert_eq!(shown["relay"], OWN_RELAY_HOST);
    assert_eq!(shown["address"], before["address"], "the keys stay");
    assert_eq!(relay.map_fetches(), fetches, "the new start fetched no map");

    let error = match set_relay(tmp.path(), "cat", "not a host") {
        lptr_ipc::ServerMsg::Final {
            ok: false,
            error: Some(error),
            ..
        } => error,
        other => panic!("a bad value must fail: {other:?}"),
    };
    assert_eq!(error.code, "invalid_params");
    assert_eq!(show_json(tmp.path(), "cat")["relay"], OWN_RELAY_HOST);
}

/// A Tailscale profile, an EasyTier profile, and a Tailcat profile run
/// in one Service. The failure of the Tailcat relay and the stop of the
/// Tailscale profile change no other profile.
///
/// The Tailscale profile joins the headscale fixture. The EasyTier
/// profile is the seed of a second Service that advertises nothing. No
/// profile reaches a public control plane or a public relay server.
#[test]
fn lan_three_types_run_in_one_service() {
    use common::easytier::{JOIN_ADDR, SEED_ADDR, add_profile, seed_url, wait_for_listener};
    use common::headscale::{HeadscaleFixture, join_one};
    let relay = TestRelay::start();
    let hs = HeadscaleFixture::start();
    let tmp = tempfile::TempDir::new().unwrap();
    let peer = tempfile::TempDir::new().unwrap();
    let _svc = relay.service(tmp.path()).start();
    let _peer_svc = ServiceProcess::builder(peer.path())
        .without_local_discovery()
        .start();
    join_one(tmp.path(), "ts", "node-a", &hs.url, &hs.key1);
    add_profile(
        tmp.path(),
        "et",
        EASYTIER_NETWORK,
        EASYTIER_SECRET,
        SEED_ADDR,
        &[],
    );
    assert!(wait_for_listener(15), "the seed listens");
    add_profile(
        peer.path(),
        "et",
        EASYTIER_NETWORK,
        EASYTIER_SECRET,
        JOIN_ADDR,
        &[&seed_url()],
    );

    add_joined(tmp.path(), "cat", Some(OWN_RELAY_HOST));
    let types = ["tailscale", "easytier", "tailcat"];
    let mut states = Vec::new();
    let all_joined = poll(Duration::from_secs(60), || {
        states = type_states(tmp.path(), &types);
        states.iter().all(|state| state == "joined")
    });
    assert!(all_joined, "the three profiles read joined: {states:?}");

    relay.set_relay_down(true);
    let failed = poll(RELAY_ERROR_WAIT, || {
        states = type_states(tmp.path(), &types);
        states[2] == "error:"
    });
    assert!(failed, "the Tailcat profile reads error: {states:?}");
    assert_eq!(
        states[..2],
        ["joined", "joined"],
        "the failure of the Tailcat relay changes no other profile"
    );

    let down = network(tmp.path(), &["down", "ts"]);
    let (_, stderr) = texts(&down);
    assert!(down.status.success(), "{stderr}");
    let states = type_states(tmp.path(), &types);
    assert_eq!(states[0], "stopped", "{states:?}");
    assert_eq!(
        states[1], "joined",
        "the stop of the Tailscale profile changes no other profile"
    );
}
