//! Command-line tests of `lptr grant list`, `grant show`, and `grant
//! revoke`, and of the hint of `point remove`.
//!
//! Every case starts a real service and drives the commands through the
//! real binary. The trust files come from seeded records, so each case
//! names the markers of both ends.
//!
//! Every case starts a service, so every name carries the `lan_` prefix.
//! A case that needs a peer on the local network carries the `ignore`
//! mark of the other live link cases. It needs a DNS-SD daemon.

mod common;

use common::seeded::{
    Markers, UNSAFE_NAME_CHARACTERS, UNSAFE_PEER_ADDRESS, UNSAFE_PEER_NAME, VISIBLE_FIELD_ADDRESS,
    VISIBLE_FIELD_NAME, VISIBLE_ROW_NAME, column_start_of, debug_service, keys_of, log_line_with,
    row_of, run_json, run_lptr, texts, wait_for_discovery, wait_for_log_with, write_trust,
    write_trust_named,
};
use common::{
    ServiceProcess, detail_field, record_of, trust_file, write_address_hint, write_identity,
};
use std::path::Path;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// How long a case waits for a state that follows a command.
const STATE_BUDGET: Duration = Duration::from_secs(20);

/// The bound of the Session close after `grant revoke`.
const REVOKE_BOUND: Duration = Duration::from_secs(5);

/// The grant time of the first seeded grant (Unix seconds).
const FIRST_GRANT: u64 = 1_789_000_000;

/// The grant time of the second seeded grant (Unix seconds).
const SECOND_GRANT: u64 = 1_789_000_600;

/// The line of `grant show` without a grant.
const NO_GRANT_LINE: &str = "no grant exists for that point";

/// The address of a route hint that no other source names.
const HINT_ADDRESS: &str = "100.64.250.1";

/// A record that holds the grant of the Point alone.
const GRANT: Markers = Markers {
    grant: Some(FIRST_GRANT),
    link: None,
};

/// A record that holds the control-link marker alone.
const LINK: Markers = Markers {
    grant: None,
    link: Some(FIRST_GRANT),
};

/// A record that holds both markers.
const BOTH: Markers = Markers {
    grant: Some(FIRST_GRANT),
    link: Some(FIRST_GRANT),
};

/// Open a Session from one service to another with `point ping`.
fn open_session(from: &Path, to_id: &str) {
    let output = run_lptr(from, &["point", "ping", &to_id[..8]]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the ping must open a Session: {stdout} {stderr}"
    );
}

// ---------------------------------------------------------------------------
// grant list
// ---------------------------------------------------------------------------

/// `grant list` shows two Controllers with their status.
///
/// The Target holds the grants of two Points. The first one runs a
/// service, and the Target sees it on the local network. The second one
/// runs no service. The table holds POINT, NAME, GRANTED, and STATUS.
/// The first row reads online, and the second row reads offline. The
/// JSON form holds the same state. Neither end opens a Session for the
/// list.
///
/// Falsification: answer every Point as online in `handle_grant_list`
/// of `lptr-daemon/src/router.rs`. The second row then reads online and
/// the case goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_grant_list_two_rows_and_status() {
    let tmp_target = TempDir::new().expect("the data directory must exist");
    let tmp_online = TempDir::new().expect("the data directory must exist");
    let tmp_offline = TempDir::new().expect("the data directory must exist");
    for dir in [&tmp_target, &tmp_online, &tmp_offline] {
        write_identity(dir.path());
    }
    let second = Markers {
        grant: Some(SECOND_GRANT),
        link: None,
    };
    let ids = write_trust(
        tmp_target.path(),
        &[(tmp_online.path(), GRANT), (tmp_offline.path(), second)],
    );
    // The online Controller holds its marker. A dial of the Target
    // would therefore pass, and the log would show the Session.
    let target_id = write_trust(tmp_online.path(), &[(tmp_target.path(), LINK)]).remove(0);

    let target = debug_service(tmp_target.path());
    let online = debug_service(tmp_online.path());
    wait_for_discovery(&target, &ids[0]);

    let output = run_lptr(tmp_target.path(), &["grant", "list"]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the list must succeed: {stderr}"
    );
    let header = stdout.lines().next().unwrap_or_default();
    let columns: Vec<&str> = header.split_whitespace().collect();
    assert_eq!(
        columns,
        ["POINT", "NAME", "GRANTED", "STATUS"],
        "the header must name the four columns: {stdout}"
    );
    assert_eq!(
        stdout.lines().count(),
        3,
        "the list must hold two rows: {stdout}"
    );

    let first = row_of(&stdout, &ids[0]);
    assert!(
        first.contains("peer"),
        "the row must name the Point: {first}"
    );
    assert!(
        first.contains(&lptr_daemon::format_unix_time(FIRST_GRANT)),
        "the row must hold the grant time: {first}"
    );
    assert!(
        first.trim_end().ends_with("online"),
        "the running Point is online: {first}"
    );
    let second_row = row_of(&stdout, &ids[1]);
    assert!(
        second_row.contains(&lptr_daemon::format_unix_time(SECOND_GRANT)),
        "the row must hold the grant time: {second_row}"
    );
    assert!(
        second_row.trim_end().ends_with("offline"),
        "the stopped Point is offline: {second_row}"
    );
    assert!(
        stdout.find(&ids[0][..12]) < stdout.find(&ids[1][..12]),
        "the rows come in the order of the grant time: {stdout}"
    );

    let json = run_json(tmp_target.path(), &["grant", "list", "--json"]);
    let points = json["points"]
        .as_array()
        .expect("the JSON must hold points");
    assert_eq!(points.len(), 2, "the JSON must hold two points: {json}");
    assert_eq!(points[0]["short_id"], ids[0][..12]);
    assert_eq!(
        points[0]["online"], true,
        "the running Point is online: {json}"
    );
    assert_eq!(points[1]["short_id"], ids[1][..12]);
    assert_eq!(
        points[1]["online"], false,
        "the stopped Point is offline: {json}"
    );

    // No end opened a Session. A Session writes its ready record at
    // both ends.
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(
        log_line_with(&target, "linked session ready", &ids[0]),
        None,
        "the list must open no Session at the Target"
    );
    assert_eq!(
        log_line_with(&online, "linked session ready", &target_id),
        None,
        "the list must open no Session at the Controller"
    );
}

/// `grant list` on a fresh service prints the catalog message.
///
/// The service holds no record. The table form prints the message and
/// exits with zero. The JSON form holds an empty list. The service
/// writes no trust file.
///
/// Falsification: return an error for an empty list in
/// `handle_grant_list`. The command then exits with one and the case
/// goes RED.
#[test]
fn lan_grant_list_empty_exits_zero() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let _service = ServiceProcess::start(tmp.path());

    let output = run_lptr(tmp.path(), &["grant", "list"]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "an empty list must exit with zero: {stdout} {stderr}"
    );
    assert_eq!(
        stdout.trim(),
        "no grants",
        "the list must print the message"
    );

    let json = run_json(tmp.path(), &["grant", "list", "--json"]);
    assert_eq!(
        json,
        serde_json::json!({ "points": [] }),
        "the JSON form must hold an empty list"
    );
    assert!(
        trust_file(tmp.path()).is_none(),
        "the list must write no trust file"
    );
}

/// `grant list --json` holds the four keys of each Point.
///
/// The Target holds two grants and one record without a grant. The
/// JSON holds the two grants. Each entry holds `short_id`, `name`,
/// `granted`, and `online` and no other key. `granted` holds the raw
/// Unix time.
///
/// Falsification: drop the `granted` key in `print_grant_list_json` of
/// `lptr/src/commands/grant.rs`. The key assertion then goes RED.
#[test]
fn lan_grant_list_json_shape() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let tmp_first = TempDir::new().expect("the data directory must exist");
    let tmp_second = TempDir::new().expect("the data directory must exist");
    let tmp_linked = TempDir::new().expect("the data directory must exist");
    for dir in [&tmp, &tmp_first, &tmp_second, &tmp_linked] {
        write_identity(dir.path());
    }
    let second = Markers {
        grant: Some(SECOND_GRANT),
        link: Some(FIRST_GRANT),
    };
    let ids = write_trust(
        tmp.path(),
        &[
            (tmp_second.path(), second),
            (tmp_first.path(), GRANT),
            (tmp_linked.path(), LINK),
        ],
    );
    let _service = ServiceProcess::start(tmp.path());

    let json = run_json(tmp.path(), &["grant", "list", "--json"]);
    assert_eq!(
        keys_of(&json),
        ["points"],
        "the top level holds points: {json}"
    );
    let points = json["points"].as_array().expect("points must be a list");
    assert_eq!(points.len(), 2, "the list holds the grants only: {json}");
    for point in points {
        assert_eq!(
            keys_of(point),
            ["granted", "name", "online", "short_id"],
            "each entry holds the four keys: {point}"
        );
        assert_eq!(point["name"], "peer");
        assert_eq!(point["online"], false, "no source names the Point: {point}");
    }
    assert_eq!(
        points[0]["short_id"],
        ids[1][..12],
        "the first grant comes first"
    );
    assert_eq!(points[0]["granted"], FIRST_GRANT);
    assert_eq!(points[1]["short_id"], ids[0][..12]);
    assert_eq!(points[1]["granted"], SECOND_GRANT);
}

// ---------------------------------------------------------------------------
// grant show
// ---------------------------------------------------------------------------

/// Run `grant show` and return the address, network, and status lines.
#[cfg(all(target_os = "linux", feature = "net-tailscale"))]
fn shown_address(data_dir: &Path, peer_id: &str) -> (String, String, String) {
    let output = run_lptr(data_dir, &["grant", "show", &peer_id[..8]]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "grant show must succeed: {stdout} {stderr}"
    );
    let field = |label: &str| {
        detail_field(&stdout, label)
            .unwrap_or_else(|| panic!("grant show must print {label}: {stdout}"))
    };
    (field("Address"), field("Network"), field("Status"))
}

/// Poll `grant show` until the network reads the expected value.
#[cfg(all(target_os = "linux", feature = "net-tailscale"))]
fn wait_for_network(data_dir: &Path, peer_id: &str, network: &str) -> (String, String, String) {
    let deadline = Instant::now() + STATE_BUDGET;
    loop {
        let shown = shown_address(data_dir, peer_id);
        if shown.1 == network || Instant::now() >= deadline {
            return shown;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Return the tailnet address of the service in one data directory.
#[cfg(all(target_os = "linux", feature = "net-tailscale"))]
fn tailnet_address(data_dir: &Path) -> String {
    let deadline = Instant::now() + STATE_BUDGET;
    loop {
        let output = run_lptr(data_dir, &["network", "list"]);
        let (stdout, _) = texts(&output);
        let address = stdout
            .lines()
            .find(|line| line.contains("tailscale"))
            .and_then(|line| line.split_whitespace().last())
            .filter(|word| word.starts_with("100.64."))
            .map(str::to_string);
        if let Some(address) = address {
            return address;
        }
        assert!(
            Instant::now() < deadline,
            "the service must hold a tailnet address: {stdout}"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// `grant show` reads the Session, the discovery entry, and the hint.
///
/// The Controller reaches no local network, so its ping to the Target
/// runs through the tailnet. The test process advertises the Controller
/// on the local network, and the Target holds a route hint with another
/// address. Each step removes one source:
///
/// 1. The inbound Session names the tailnet address of the Controller
///    and the profile of the Target. The entry and the hint lose.
/// 2. The Controller removes the Target, so the Session closes. The
///    discovery entry names the local network. The hint loses.
/// 3. The advert goes. The hint names its address and profile, and the
///    Point is offline.
/// 4. The hint goes. Both fields read `-`.
///
/// Every step also shows the Point ID, the name, the grant time, and
/// `Processes: 0`.
///
/// The case runs on Linux only. An invalid D-Bus address stops Avahi
/// for one service there. Bonjour ignores that address, so on macOS the
/// ping would take the local path.
///
/// Falsification: record an empty address in the linked branch of
/// `spawn_overlay_accept` of `lptr-daemon/src/lib.rs`. The first step
/// then reads `-` and the case goes RED. Read the hint first in
/// `last_known_address` of `lptr-daemon/src/router.rs`: the first step
/// then reads the hint.
#[cfg(all(target_os = "linux", feature = "net-tailscale"))]
#[test]
#[ignore = "requires a running DNS-SD daemon and the headscale fixture; included in the VM acceptance run"]
fn lan_grant_show_fields() {
    use common::headscale::{HeadscaleFixture, join_tailnet};

    let hs = HeadscaleFixture::start();
    let tmp_controller = TempDir::new().expect("the data directory must exist");
    let tmp_target = TempDir::new().expect("the data directory must exist");
    write_identity(tmp_controller.path());
    write_identity(tmp_target.path());
    let controller_id = write_trust(tmp_target.path(), &[(tmp_controller.path(), GRANT)]).remove(0);
    let target_id = write_trust(tmp_controller.path(), &[(tmp_target.path(), LINK)]).remove(0);

    let fake_bus = format!("unix:path=/nonexistent-{}", std::process::id());
    let controller = ServiceProcess::builder(tmp_controller.path())
        .env("DBUS_SYSTEM_BUS_ADDRESS", &fake_bus)
        .start();
    let target = ServiceProcess::start(tmp_target.path());
    join_tailnet(
        tmp_controller.path(),
        tmp_target.path(),
        &hs.url,
        &hs.key1,
        &hs.key2,
    );
    let controller_address = tailnet_address(tmp_controller.path());
    let target_address = tailnet_address(tmp_target.path());
    let controller_profile = common::profile_id_of(tmp_controller.path(), "tailscale");
    let target_profile = common::profile_id_of(tmp_target.path(), "tailscale");
    assert!(
        common::wait_for_overlay_peer(tmp_controller.path(), "ts-a", &target_address),
        "the Target must reach the peer list of the Controller"
    );
    write_address_hint(
        tmp_controller.path(),
        &target_id,
        &controller_profile,
        &target_address,
        lptr_transport::DEFAULT_PORT,
    );
    write_address_hint(
        tmp_target.path(),
        &controller_id,
        &target_profile,
        HINT_ADDRESS,
        lptr_transport::DEFAULT_PORT,
    );

    let parsed = lptr_identity::DeviceId::parse(&controller_id).expect("the ID must parse");
    let (advert, advert_error) = lptr_transport::dnssd::register(&parsed, controller.port, true)
        .expect("the advert must go out");
    assert!(
        advert_error.is_none(),
        "the advert must reach the daemon: {advert_error:?}"
    );
    wait_for_discovery(&target, &controller_id);

    // 1. The open Session.
    open_session(tmp_controller.path(), &target_id);
    let output = run_lptr(tmp_target.path(), &["grant", "show", &controller_id[..8]]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "grant show must succeed: {stderr}"
    );
    let field = |label: &str| {
        detail_field(&stdout, label)
            .unwrap_or_else(|| panic!("grant show must print {label}: {stdout}"))
    };
    assert_eq!(
        field("Point ID"),
        controller_id,
        "the view names the Point ID"
    );
    assert_eq!(field("Name"), "peer", "the view names the Point");
    assert_eq!(
        field("Granted"),
        lptr_daemon::format_unix_time(FIRST_GRANT),
        "the view holds the grant time"
    );
    assert_eq!(
        field("Status"),
        "online",
        "a Point with a Session is online"
    );
    assert_eq!(
        (field("Address"), field("Network")),
        (controller_address.clone(), target_profile.clone()),
        "the inbound Session must name the tailnet address and the profile"
    );
    assert_eq!(
        field("Processes"),
        "0",
        "the process hook counts no process"
    );

    // 2. The Session closes. The discovery entry stays.
    let removed = run_lptr(tmp_controller.path(), &["point", "remove", &target_id[..8]]);
    assert_eq!(
        removed.status.code(),
        Some(0),
        "the Controller must remove the Target"
    );
    let (address, network, status) = wait_for_network(tmp_target.path(), &controller_id, "local");
    assert_eq!(
        network, "local",
        "the discovery entry must name the local network"
    );
    assert!(
        address.parse::<std::net::IpAddr>().is_ok()
            && address != controller_address
            && address != HINT_ADDRESS,
        "the discovery entry must name a local address: {address}"
    );
    assert_eq!(status, "online", "a Point with a discovery entry is online");

    // 3. The advert goes. The hint stays.
    drop(advert);
    let shown = wait_for_network(tmp_target.path(), &controller_id, &target_profile);
    assert_eq!(
        shown,
        (
            HINT_ADDRESS.to_string(),
            target_profile.clone(),
            "offline".to_string()
        ),
        "without an entry the hint must name its address and profile"
    );

    // 4. No source.
    std::fs::remove_file(tmp_target.path().join("paths.json")).expect("the hint file must go");
    assert_eq!(
        shown_address(tmp_target.path(), &controller_id),
        ("-".to_string(), "-".to_string(), "offline".to_string()),
        "without a source both fields must read -"
    );
}

/// `grant show --json` holds the fields of the table form.
///
/// The Target holds the grant of one Point and a route hint for it.
/// The JSON holds `id`, `short_id`, `name`, `granted`, `online`,
/// `address`, `network`, and `processes` and no other key. Each value
/// equals the value of the table form.
///
/// Falsification: drop the `processes` key in `print_grant_show_json`
/// of `lptr/src/commands/grant.rs`. The key assertion then goes RED.
#[test]
fn lan_grant_show_json_shape() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    write_identity(tmp.path());
    write_identity(tmp_peer.path());
    let peer_id = write_trust(tmp.path(), &[(tmp_peer.path(), BOTH)]).remove(0);
    write_address_hint(tmp.path(), &peer_id, "ts-hint", HINT_ADDRESS, 47_100);
    let _service = ServiceProcess::start(tmp.path());

    let json = run_json(tmp.path(), &["grant", "show", &peer_id[..8], "--json"]);
    assert_eq!(
        keys_of(&json),
        [
            "address",
            "granted",
            "id",
            "name",
            "network",
            "online",
            "processes",
            "short_id"
        ],
        "the JSON holds the eight fields: {json}"
    );

    let output = run_lptr(tmp.path(), &["grant", "show", &peer_id[..8]]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "grant show must succeed: {stderr}"
    );
    let field = |label: &str| {
        detail_field(&stdout, label)
            .unwrap_or_else(|| panic!("grant show must print {label}: {stdout}"))
    };
    assert_eq!(json["id"], field("Point ID"));
    assert_eq!(json["id"], peer_id);
    assert_eq!(json["short_id"], peer_id[..12]);
    assert_eq!(json["name"], field("Name"));
    assert_eq!(json["granted"], FIRST_GRANT);
    assert_eq!(
        lptr_daemon::format_unix_time(FIRST_GRANT),
        field("Granted"),
        "the table form renders the same grant time"
    );
    assert_eq!(json["online"], false);
    assert_eq!(field("Status"), "offline");
    assert_eq!(json["address"], field("Address"));
    assert_eq!(json["address"], HINT_ADDRESS);
    assert_eq!(json["network"], field("Network"));
    assert_eq!(json["network"], "ts-hint");
    assert_eq!(json["processes"], 0);
    assert_eq!(field("Processes"), "0");
}

/// A stored route address never reaches the terminal as it stands.
///
/// The route hint of the store holds the address of the Point. That
/// value comes from a Session or from the claim of a peer. The value
/// of this case holds the escape character of a terminal. It also
/// holds an override of the writing direction, a line break, and a
/// Chinese character.
///
/// The hint of this case also carries an unsafe network name. The
/// profile of a hint is a key of the store. A record of an older
/// store can hold such a key.
///
/// The address line and the network line of `grant show` hold the
/// visible form of their value. Every field of the show keeps one
/// line, and no character that a terminal runs reaches the output.
/// The JSON form carries both values of the store.
///
/// Falsification: print `result.address` in `print_grant_show`
/// (`lptr/src/commands/grant.rs`). The address assertion then goes
/// RED. Print `result.network` there. The network assertion then goes
/// RED.
#[test]
fn lan_unsafe_stored_address_never_reaches_the_grant_show() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    write_identity(tmp.path());
    write_identity(tmp_peer.path());
    let peer_id = write_trust(tmp.path(), &[(tmp_peer.path(), GRANT)]).remove(0);
    write_address_hint(
        tmp.path(),
        &peer_id,
        UNSAFE_PEER_NAME,
        UNSAFE_PEER_ADDRESS,
        47_100,
    );
    let _service = ServiceProcess::start(tmp.path());

    let output = run_lptr(tmp.path(), &["grant", "show", &peer_id[..8]]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the show must succeed: {stderr}"
    );
    assert_eq!(
        detail_field(&stdout, "Address").as_deref(),
        Some(VISIBLE_FIELD_ADDRESS),
        "the address line must hold the visible address: {stdout}"
    );
    assert_eq!(
        detail_field(&stdout, "Network").as_deref(),
        Some(VISIBLE_FIELD_NAME),
        "the network line must hold the visible name: {stdout}"
    );
    assert_eq!(
        stdout.lines().count(),
        7,
        "every field of the show keeps one line: {stdout}"
    );
    for character in UNSAFE_NAME_CHARACTERS {
        assert!(
            !stdout.contains(character),
            "no {character:?} reaches the show: {stdout}"
        );
    }

    let json = run_json(tmp.path(), &["grant", "show", &peer_id[..8], "--json"]);
    assert_eq!(
        json["address"], UNSAFE_PEER_ADDRESS,
        "the JSON form carries the exact address: {json}"
    );
    assert_eq!(
        json["network"], UNSAFE_PEER_NAME,
        "the JSON form carries the exact network name: {json}"
    );
}

/// `grant show` for a Point without a grant exits with one.
///
/// The Target controls the recorded Point, and that Point holds no
/// grant. An unknown prefix names no record. Both commands print the
/// `no_grant` line and exit with one, in the table form and in the
/// JSON form. The trust file keeps its bytes.
///
/// Falsification: resolve the prefix against every record in
/// `handle_grant_show` of `lptr-daemon/src/router.rs`. The first
/// command then succeeds and the case goes RED.
#[test]
fn lan_grant_show_without_grant_exits_one() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    write_identity(tmp.path());
    write_identity(tmp_peer.path());
    let peer_id = write_trust(tmp.path(), &[(tmp_peer.path(), LINK)]).remove(0);
    let before = std::fs::read(tmp.path().join("trust.json")).expect("the trust file must exist");
    let _service = ServiceProcess::start(tmp.path());

    for args in [
        vec!["grant", "show", &peer_id[..8]],
        vec!["grant", "show", &peer_id[..8], "--json"],
        vec!["grant", "show", "zzzz"],
    ] {
        let output = run_lptr(tmp.path(), &args);
        let (stdout, stderr) = texts(&output);
        assert_eq!(
            output.status.code(),
            Some(1),
            "{args:?} must exit with one: {stdout}"
        );
        assert!(
            stderr.contains(NO_GRANT_LINE),
            "{args:?} must print the line: {stderr}"
        );
        assert!(stdout.is_empty(), "{args:?} must print no view: {stdout}");
    }
    let after = std::fs::read(tmp.path().join("trust.json")).expect("the trust file must stay");
    assert_eq!(
        before, after,
        "grant show must leave the trust file as it was"
    );
}

// ---------------------------------------------------------------------------
// grant revoke
// ---------------------------------------------------------------------------

/// `grant revoke` closes the Session of the Point within five seconds.
///
/// The Controller holds a Session to the Target. `grant revoke` on the
/// Target reports one closed Session and no ended process. The Target
/// and the Controller both log the close of that Session within five
/// seconds of the command start.
///
/// Falsification: skip the three close steps of `revoke_grant_by_prefix`
/// in `lptr-daemon/src/session_lifecycle.rs`: the cancel signals, the
/// request close, and the row close. No close then follows, the report
/// counts no Session, and the case goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_grant_revoke_closes_session_within_five_seconds() {
    let tmp_controller = TempDir::new().expect("the data directory must exist");
    let tmp_target = TempDir::new().expect("the data directory must exist");
    write_identity(tmp_controller.path());
    write_identity(tmp_target.path());
    let controller_id = write_trust(tmp_target.path(), &[(tmp_controller.path(), GRANT)]).remove(0);
    let target_id = write_trust(tmp_controller.path(), &[(tmp_target.path(), LINK)]).remove(0);

    let controller = debug_service(tmp_controller.path());
    let target = debug_service(tmp_target.path());
    wait_for_discovery(&controller, &target_id);
    open_session(tmp_controller.path(), &target_id);
    assert!(
        wait_for_log_with(
            &target,
            "linked session ready",
            &controller_id,
            STATE_BUDGET
        )
        .is_some(),
        "the Target must hold the Session of the Controller"
    );

    let started = Instant::now();
    let output = run_lptr(tmp_target.path(), &["grant", "revoke", &controller_id[..8]]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the revoke must succeed: {stdout} {stderr}"
    );
    let short = &controller_id[..12];
    assert!(
        stdout.contains(&format!("the grant of {short} (peer) is removed")),
        "the report must name the Point: {stdout}"
    );
    assert!(
        stdout.contains("sessions closed: 1, processes ended: 0"),
        "the report must count one Session and no process: {stdout}"
    );

    let remaining = REVOKE_BOUND.saturating_sub(started.elapsed());
    assert!(
        wait_for_log_with(&target, "linked session closed", &controller_id, remaining).is_some(),
        "the Target must close the Session within {REVOKE_BOUND:?}"
    );
    let remaining = REVOKE_BOUND.saturating_sub(started.elapsed());
    assert!(
        wait_for_log_with(&controller, "linked session closed", &target_id, remaining).is_some(),
        "the Controller must see the close within {REVOKE_BOUND:?}"
    );
    assert!(
        started.elapsed() < REVOKE_BOUND,
        "the whole revoke must end within {REVOKE_BOUND:?}: {:?}",
        started.elapsed()
    );
}

/// `grant revoke` keeps a record that holds the control-link marker.
///
/// The Target controls the recorded Point, and that Point holds a
/// grant. The revoke removes the grant. The record keeps its key, its
/// name, its link time, and its control-link marker. `grant list` then
/// holds no row, and `grant show` answers the `no_grant` line.
///
/// Falsification: remove the whole record in `revoke_grant_by_prefix`
/// of `lptr-daemon/src/session_lifecycle.rs`. The record assertion then
/// goes RED.
#[test]
fn lan_grant_revoke_keeps_record_with_link() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    write_identity(tmp.path());
    write_identity(tmp_peer.path());
    let peer_id = write_trust(tmp.path(), &[(tmp_peer.path(), BOTH)]).remove(0);
    let before = record_of(tmp.path(), &peer_id).expect("the seeded record must exist");
    let _service = ServiceProcess::start(tmp.path());

    let output = run_lptr(tmp.path(), &["grant", "revoke", &peer_id[..8]]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the revoke must succeed: {stdout} {stderr}"
    );
    assert!(
        stdout.contains("sessions closed: 0, processes ended: 0"),
        "no Session was open: {stdout}"
    );

    let after = record_of(tmp.path(), &peer_id).expect("the record must stay");
    assert!(
        after["control_grant"].is_null(),
        "the grant must go: {after}"
    );
    assert_eq!(
        after["control_link"], before["control_link"],
        "the control-link marker must keep its value"
    );
    for key in ["public_key_spki", "display_name", "linked_at"] {
        assert_eq!(after[key], before[key], "the record must keep {key}");
    }

    let list = run_lptr(tmp.path(), &["grant", "list"]);
    assert_eq!(
        texts(&list).0.trim(),
        "no grants",
        "the list must hold no row"
    );
    let show = run_lptr(tmp.path(), &["grant", "show", &peer_id[..8]]);
    assert_eq!(show.status.code(), Some(1), "grant show must refuse");
    assert!(
        texts(&show).1.contains(NO_GRANT_LINE),
        "grant show must print the line"
    );
}

/// `grant revoke` drops a record without a link.
///
/// The recorded Point holds a grant, and the Target does not control
/// it. Before the revoke `point discover` shows the recorded Point with
/// the grant direction. The revoke removes the grant, and the record
/// goes with its last marker. `point discover` then shows the Point
/// with no link. The next linked dial of the Point meets the refusal at
/// the handshake.
///
/// Falsification: keep a record without a marker in
/// `TrustStore::insert` of `lptr-trust/src/store.rs`. The record then
/// stays and the case goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_grant_revoke_drops_last_link_record() {
    let tmp_controller = TempDir::new().expect("the data directory must exist");
    let tmp_target = TempDir::new().expect("the data directory must exist");
    write_identity(tmp_controller.path());
    write_identity(tmp_target.path());
    let controller_id = write_trust(tmp_target.path(), &[(tmp_controller.path(), GRANT)]).remove(0);
    let target_id = write_trust(tmp_controller.path(), &[(tmp_target.path(), LINK)]).remove(0);

    let controller = ServiceProcess::start(tmp_controller.path());
    let target = ServiceProcess::start(tmp_target.path());
    wait_for_discovery(&controller, &target_id);
    wait_for_discovery(&target, &controller_id);
    let short = &controller_id[..12];

    let listed = texts(&run_lptr(tmp_target.path(), &["point", "discover"])).0;
    assert!(
        row_of(&listed, &controller_id)
            .trim_end()
            .ends_with("grant"),
        "the Point with the grant shows the grant direction: {listed}"
    );

    let output = run_lptr(tmp_target.path(), &["grant", "revoke", &controller_id[..8]]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the revoke must succeed: {stdout} {stderr}"
    );
    assert_eq!(
        record_of(tmp_target.path(), &controller_id),
        None,
        "the record must go with its last marker"
    );
    let peers = trust_file(tmp_target.path()).expect("the trust file must stay")["peers"].clone();
    assert_eq!(
        peers,
        serde_json::json!([]),
        "the trust file must hold no record"
    );

    let deadline = Instant::now() + STATE_BUDGET;
    loop {
        let shown = texts(&run_lptr(tmp_target.path(), &["point", "discover"])).0;
        if shown
            .lines()
            .any(|line| line.starts_with(short) && line.trim_end().ends_with('-'))
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the Point without a link must show no direction: {shown}"
        );
    }

    let ping = run_lptr(tmp_controller.path(), &["point", "ping", &target_id[..8]]);
    let (ping_out, ping_err) = texts(&ping);
    assert_eq!(
        ping.status.code(),
        Some(1),
        "the dial must fail: {ping_out} {ping_err}"
    );
    assert!(
        ping_err.contains("the peer rejected the connection"),
        "the Target must refuse the dial at the handshake: {ping_out} {ping_err}"
    );
    assert_eq!(
        record_of(tmp_target.path(), &controller_id),
        None,
        "the refused dial must write no record"
    );
}

/// A revoked Point that opens a gated stream gets `no_grant`.
///
/// Both Points held a link to the other. The Controller already took
/// the grant of the Target back and keeps its own marker. It holds a
/// Session to the Target. `grant revoke` on the Target closes that
/// Session and keeps the record, because the Target controls the
/// Controller. The Controller then runs `grant add`. That command opens
/// the gated grant stream, the one stream purpose that a command can
/// open today. The gate of the Target reads no grant and refuses it.
/// The command prints the `no_grant` line and exits with one. Neither
/// store changes. The simulation case
/// `stream_gate::revoked_point_terminal_stream_gets_no_grant` covers
/// the terminal stream.
///
/// Falsification: keep the grant in `revoke_grant_by_prefix` of
/// `lptr-daemon/src/session_lifecycle.rs`. The gate then admits the
/// stream and the case goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_revoked_point_gets_no_grant() {
    let tmp_controller = TempDir::new().expect("the data directory must exist");
    let tmp_target = TempDir::new().expect("the data directory must exist");
    write_identity(tmp_controller.path());
    write_identity(tmp_target.path());
    let controller_id = write_trust(tmp_target.path(), &[(tmp_controller.path(), BOTH)]).remove(0);
    let target_id = write_trust(tmp_controller.path(), &[(tmp_target.path(), LINK)]).remove(0);

    let controller = ServiceProcess::start(tmp_controller.path());
    let _target = ServiceProcess::start(tmp_target.path());
    wait_for_discovery(&controller, &target_id);
    open_session(tmp_controller.path(), &target_id);

    let output = run_lptr(tmp_target.path(), &["grant", "revoke", &controller_id[..8]]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the revoke must succeed: {stdout} {stderr}"
    );
    assert!(
        stdout.contains("sessions closed: 1"),
        "the revoke must close the Session: {stdout}"
    );
    let at_target_before =
        std::fs::read(tmp_target.path().join("trust.json")).expect("the trust file must exist");
    let at_controller_before =
        std::fs::read(tmp_controller.path().join("trust.json")).expect("the trust file must exist");

    let offer = run_lptr(tmp_controller.path(), &["grant", "add", &target_id[..8]]);
    let (offer_out, offer_err) = texts(&offer);
    assert_eq!(
        offer.status.code(),
        Some(1),
        "the refused stream must exit with one: {offer_out} {offer_err}"
    );
    assert!(
        offer_err.contains(NO_GRANT_LINE),
        "the gate must refuse with no_grant: {offer_out} {offer_err}"
    );

    let record = record_of(tmp_target.path(), &controller_id).expect("the record must stay");
    assert!(
        record["control_grant"].is_null(),
        "the grant must stay gone: {record}"
    );
    assert!(
        !record["control_link"].is_null(),
        "the marker must stay: {record}"
    );
    assert_eq!(
        std::fs::read(tmp_target.path().join("trust.json")).expect("the file must stay"),
        at_target_before,
        "the refusal must leave the file of the Target as it was"
    );
    assert_eq!(
        std::fs::read(tmp_controller.path().join("trust.json")).expect("the file must stay"),
        at_controller_before,
        "the refusal must leave the file of the Controller as it was"
    );
}

/// `grant revoke` without a grant exits with one and changes nothing.
///
/// The Target controls the recorded Point, and that Point holds no
/// grant. An unknown prefix names no record. Both commands print the
/// `no_grant` line and exit with one. The trust file keeps its bytes.
///
/// Falsification: resolve the prefix against every record in
/// `revoke_grant_by_prefix` of `lptr-daemon/src/session_lifecycle.rs`.
/// The first command then succeeds and the case goes RED.
#[test]
fn lan_grant_revoke_without_grant_exits_one() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    write_identity(tmp.path());
    write_identity(tmp_peer.path());
    let peer_id = write_trust(tmp.path(), &[(tmp_peer.path(), LINK)]).remove(0);
    let before = std::fs::read(tmp.path().join("trust.json")).expect("the trust file must exist");
    let _service = ServiceProcess::start(tmp.path());

    for point in [&peer_id[..8], "zzzz"] {
        let output = run_lptr(tmp.path(), &["grant", "revoke", point]);
        let (stdout, stderr) = texts(&output);
        assert_eq!(
            output.status.code(),
            Some(1),
            "\"{point}\" must exit with one: {stdout} {stderr}"
        );
        assert!(
            stderr.contains(NO_GRANT_LINE),
            "\"{point}\" must print the line: {stderr}"
        );
        assert!(
            stdout.is_empty(),
            "\"{point}\" must print no report: {stdout}"
        );
    }
    let after = std::fs::read(tmp.path().join("trust.json")).expect("the trust file must stay");
    assert_eq!(
        before, after,
        "the refusal must leave the trust file as it was"
    );
}

/// A stored name never reaches the terminal as it stands.
///
/// The record of the first Point carries the escape character of a
/// terminal. It also carries an override of the writing direction, a
/// line break, and a Chinese character. `grant list`, `grant show`,
/// and `grant revoke` print the visible form of that name. No line of the three carries a
/// character that a terminal runs, and every line stays one line. The
/// table keeps its columns, because the width counts the columns of
/// the terminal. Both JSON forms carry the name of the record.
///
/// Falsification: pass `row.name` to the cells in `format_link_table`
/// of `lptr/src/commands/link_table.rs`. The row assertion then goes
/// RED. Pass `result.name` in `print_grant_revoke` of
/// `lptr/src/commands/grant.rs`. The revoke assertion then goes RED.
#[test]
fn lan_unsafe_stored_name_never_reaches_the_grant_lines() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let tmp_first = TempDir::new().expect("the data directory must exist");
    let tmp_second = TempDir::new().expect("the data directory must exist");
    for dir in [&tmp, &tmp_first, &tmp_second] {
        write_identity(dir.path());
    }
    let second = Markers {
        grant: Some(SECOND_GRANT),
        link: None,
    };
    let ids = write_trust_named(
        tmp.path(),
        &[
            (tmp_first.path(), GRANT, UNSAFE_PEER_NAME),
            (tmp_second.path(), second, "aa"),
        ],
    );
    let _service = ServiceProcess::start(tmp.path());

    // The table shows the visible form of the name on one line.
    let output = run_lptr(tmp.path(), &["grant", "list"]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the list must succeed: {stderr}"
    );
    assert_eq!(
        stdout.lines().count(),
        3,
        "the header and the two rows keep one line each: {stdout}"
    );
    let first = row_of(&stdout, &ids[0]);
    assert!(
        first.contains(VISIBLE_ROW_NAME),
        "the row must hold the visible name: {first}"
    );
    for character in UNSAFE_NAME_CHARACTERS {
        assert!(
            !stdout.contains(character),
            "no {character:?} reaches the table: {stdout}"
        );
    }

    // Every row starts the time column at the same terminal column.
    let second_row = row_of(&stdout, &ids[1]);
    let header = stdout.lines().next().unwrap_or_default();
    let first_time = lptr_daemon::format_unix_time(FIRST_GRANT);
    let second_time = lptr_daemon::format_unix_time(SECOND_GRANT);
    let start = column_start_of(header, "GRANTED");
    assert_eq!(
        column_start_of(first, &first_time),
        start,
        "the wide name must keep the column of the time: {first}"
    );
    assert_eq!(
        column_start_of(second_row, &second_time),
        start,
        "the narrow name must keep the column of the time: {second_row}"
    );

    // The JSON form carries the name of the record.
    let json = run_json(tmp.path(), &["grant", "list", "--json"]);
    assert_eq!(
        json["points"][0]["name"], UNSAFE_PEER_NAME,
        "the JSON form carries the exact name: {json}"
    );

    // The show holds the visible form of the name in its field.
    let shown = run_lptr(tmp.path(), &["grant", "show", &ids[0][..8]]);
    let (shown_out, shown_err) = texts(&shown);
    assert_eq!(
        shown.status.code(),
        Some(0),
        "the show must succeed: {shown_err}"
    );
    assert_eq!(
        detail_field(&shown_out, "Name").as_deref(),
        Some(VISIBLE_FIELD_NAME),
        "the name line must hold the visible name: {shown_out}"
    );
    assert_eq!(
        shown_out.lines().count(),
        7,
        "every field of the show keeps one line: {shown_out}"
    );
    for character in UNSAFE_NAME_CHARACTERS {
        assert!(
            !shown_out.contains(character),
            "no {character:?} reaches the show: {shown_out}"
        );
    }
    let shown_json = run_json(tmp.path(), &["grant", "show", &ids[0][..8], "--json"]);
    assert_eq!(
        shown_json["name"], UNSAFE_PEER_NAME,
        "the JSON form carries the exact name: {shown_json}"
    );

    // The report of the revoke holds the visible form on one line.
    let revoked = run_lptr(tmp.path(), &["grant", "revoke", &ids[0][..8]]);
    let (revoked_out, revoked_err) = texts(&revoked);
    assert_eq!(
        revoked.status.code(),
        Some(0),
        "the revoke must succeed: {revoked_out} {revoked_err}"
    );
    assert!(
        revoked_out.contains(VISIBLE_ROW_NAME),
        "the report must hold the visible name: {revoked_out}"
    );
    assert_eq!(
        revoked_out.lines().count(),
        2,
        "the report of the revoke keeps two lines: {revoked_out}"
    );
    for character in UNSAFE_NAME_CHARACTERS {
        assert!(
            !revoked_out.contains(character),
            "no {character:?} reaches the report: {revoked_out}"
        );
    }
}

// ---------------------------------------------------------------------------
// point remove
// ---------------------------------------------------------------------------

/// `point remove` drops a record with both markers and names the repair.
///
/// Each Point controls the other one, and the Controller holds a
/// Session to the Target. `point remove` on the Target removes the
/// record with both markers and closes the Session. The report holds a
/// hint that names `control request` and `grant add`.
///
/// Falsification: print no hint in `print_point_removed` of
/// `lptr/src/commands/point_remove.rs`. The hint assertion then goes
/// RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_point_remove_drops_both_markers() {
    let tmp_controller = TempDir::new().expect("the data directory must exist");
    let tmp_target = TempDir::new().expect("the data directory must exist");
    write_identity(tmp_controller.path());
    write_identity(tmp_target.path());
    let controller_id = write_trust(tmp_target.path(), &[(tmp_controller.path(), BOTH)]).remove(0);
    let target_id = write_trust(tmp_controller.path(), &[(tmp_target.path(), BOTH)]).remove(0);

    let controller = debug_service(tmp_controller.path());
    let target = debug_service(tmp_target.path());
    wait_for_discovery(&controller, &target_id);
    open_session(tmp_controller.path(), &target_id);
    assert!(
        wait_for_log_with(
            &target,
            "linked session ready",
            &controller_id,
            STATE_BUDGET
        )
        .is_some(),
        "the Target must hold the Session of the Controller"
    );

    let output = run_lptr(tmp_target.path(), &["point", "remove", &controller_id[..8]]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the remove must succeed: {stdout} {stderr}"
    );
    assert!(
        stdout.contains("point removed"),
        "the report must name the removal: {stdout}"
    );
    let hint = stdout
        .lines()
        .nth(1)
        .unwrap_or_else(|| panic!("the report must hold a hint: {stdout}"));
    assert!(
        hint.contains("lptr control request") && hint.contains("lptr grant add"),
        "the hint must name both commands: {hint}"
    );

    assert_eq!(
        record_of(tmp_target.path(), &controller_id),
        None,
        "the record with both markers must go"
    );
    assert!(
        wait_for_log_with(
            &target,
            "linked session closed",
            &controller_id,
            STATE_BUDGET
        )
        .is_some(),
        "the Target must close the Session"
    );
    assert!(
        wait_for_log_with(
            &controller,
            "linked session closed",
            &target_id,
            STATE_BUDGET
        )
        .is_some(),
        "the Controller must see the close"
    );
}
