//! CLI tests for `lptr point discover`.
//!
//! A case that starts a service carries the `lan_` prefix. A case that
//! needs a peer advert on the local network carries the `ignore` mark of
//! the other live cases. It needs a DNS-SD daemon.

mod common;

use common::seeded::{
    DISCOVERY_BUDGET, Markers, debug_service, identity_id, keys_of, log_line_with, row_of,
    run_json, run_lptr, texts, wait_for_discovery, write_trust,
};
use common::{ServiceProcess, lptr_cmd, write_identity};
use std::path::Path;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// The marker time of every seeded record (Unix seconds).
const SEEDED_AT: u64 = 1_789_000_000;

/// A record that this Point controls.
const LINK: Markers = Markers {
    grant: None,
    link: Some(SEEDED_AT),
};

/// A record that controls this Point.
const GRANT: Markers = Markers {
    grant: Some(SEEDED_AT),
    link: None,
};

/// A record with a link in both directions.
const BOTH: Markers = Markers {
    grant: Some(SEEDED_AT),
    link: Some(SEEDED_AT),
};

/// How long a case waits before it reads that no Session opened.
const SESSION_QUIET: Duration = Duration::from_secs(2);

/// The port of a peer advert that no service owns.
const ADVERT_PORT: u16 = 19_990;

/// Make the named count of data directories, each with an identity.
///
/// The call starts no service.
fn points(count: usize) -> Vec<TempDir> {
    (0..count)
        .map(|_| {
            let dir = TempDir::new().expect("the data directory must exist");
            write_identity(dir.path());
            dir
        })
        .collect()
}

/// Advertise the Point of one data directory on the local network.
///
/// The advert carries the Device ID of that Point and the target mark.
/// No service answers the port. The caller keeps the handle, because a
/// drop of the handle ends the advert.
fn advertise(data_dir: &Path, port: u16) -> lptr_transport::dnssd::RegistrationHandle {
    advertise_target(data_dir, port, true)
}

/// Advertise the Point of one data directory with a chosen target mark.
///
/// A Point that only controls sends the mark `false`. The rest of the
/// advert follows [`advertise`].
fn advertise_target(
    data_dir: &Path,
    port: u16,
    target_capable: bool,
) -> lptr_transport::dnssd::RegistrationHandle {
    let id = identity_id(data_dir).0;
    let device = lptr_identity::DeviceId::parse(&id).expect("the Device ID must parse");
    let (handle, error) = lptr_transport::dnssd::register(&device, port, target_capable)
        .expect("the advert must reach the daemon");
    assert!(error.is_none(), "the advert must start: {error:?}");
    handle
}

/// Run one command that must succeed and return its stdout.
fn run_ok(data_dir: &Path, args: &[&str]) -> String {
    let output = run_lptr(data_dir, args);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{args:?} must succeed: {stdout} {stderr}"
    );
    stdout
}

/// Return the LINK value of one row.
///
/// The LINK column is the last column of the table.
fn link_of<'a>(stdout: &'a str, peer_id: &str) -> &'a str {
    row_of(stdout, peer_id)
        .split_whitespace()
        .next_back()
        .unwrap_or_default()
}

/// Wait until one discover output holds a row of every named Point.
///
/// One browse can miss an advert that the daemon holds. The call
/// repeats until one output holds every row, or the budget ends. The
/// answer is the output of that call.
fn wait_for_rows(data_dir: &Path, peers: &[&str]) -> String {
    let shorts: Vec<&str> = peers
        .iter()
        .map(|id| &id[..lptr_identity::device_id::SHORT_LEN])
        .collect();
    let deadline = Instant::now() + DISCOVERY_BUDGET;
    loop {
        let stdout = run_ok(data_dir, &["point", "discover"]);
        if shorts
            .iter()
            .all(|short| stdout.lines().any(|line| line.starts_with(short)))
        {
            return stdout;
        }
        assert!(
            Instant::now() < deadline,
            "the list must hold {shorts:?} inside {DISCOVERY_BUDGET:?}: {stdout}"
        );
    }
}

/// Wait until one JSON discover output holds every named Point.
///
/// The rule of [`wait_for_rows`] applies to the JSON form.
fn wait_for_entries(data_dir: &Path, peers: &[&str]) -> serde_json::Value {
    let shorts: Vec<&str> = peers
        .iter()
        .map(|id| &id[..lptr_identity::device_id::SHORT_LEN])
        .collect();
    let deadline = Instant::now() + DISCOVERY_BUDGET;
    loop {
        let json = run_json(data_dir, &["point", "discover", "--json"]);
        let entries = json["points"]
            .as_array()
            .unwrap_or_else(|| panic!("the JSON must hold points: {json}"))
            .clone();
        if shorts
            .iter()
            .all(|short| entries.iter().any(|entry| entry["short_id"] == *short))
        {
            return json;
        }
        assert!(
            Instant::now() < deadline,
            "the JSON must hold {shorts:?} inside {DISCOVERY_BUDGET:?}: {json}"
        );
    }
}

/// Load the short Device ID from a data directory. The service must
/// have run at least once to generate the identity.
#[allow(dead_code)]
fn own_short_id(data_dir: &std::path::Path) -> String {
    let daemon = lptr_daemon::Daemon::load(data_dir.to_path_buf())
        .expect("load must succeed")
        .expect("identity must exist");
    daemon.identity().device_id().short()
}

/// An empty LAN gives an empty list with exit code 0.
///
/// When pre-existing adverts from other tests are visible, the output
/// may contain rows from those peers. The test asserts that the
/// command succeeds and that the output uses the message catalog.
#[test]
fn empty_list_exit_zero() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let start = Instant::now();
    let output = lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success();
    let elapsed = start.elapsed();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    let valid = stdout.contains("no points found") || stdout.contains("POINT");
    assert!(
        valid,
        "output must be the empty-list message or a table, got: {stdout}"
    );

    assert!(
        elapsed >= std::time::Duration::from_secs(3),
        "discover must browse for at least 3 seconds, took {:?}",
        elapsed
    );
}

/// Unknown network name fails with a clear error.
#[test]
fn network_flag_validation() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    // "local" must succeed (empty result is fine).
    let output = lptr_cmd(tmp.path())
        .args(["point", "discover", "--network", "local"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    assert!(
        stdout.contains("no points found") || stdout.contains("POINT"),
        "local network must succeed, got: {stdout}"
    );

    // "tailscale" must fail with a clear error.
    let output = lptr_cmd(tmp.path())
        .args(["point", "discover", "--network", "tailscale"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("tailscale"),
        "error must name the unsupported network, got: {stderr}"
    );
}

/// Output labels come from the message catalog.
#[test]
fn localized_output() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);

    let uses_catalog = stdout.contains("no points found")
        || (stdout.contains("POINT") && stdout.contains("ADDRESS") && stdout.contains("PORT"));
    assert!(
        uses_catalog,
        "output must use the message catalog, got: {stdout}"
    );
}

/// Discover window timing: the browse runs for at least 3 seconds.
///
/// When pre-existing adverts from other test services remain in
/// mDNSResponder, the resolve phase can take well beyond the browse
/// window. The test asserts only the lower bound (the browse ran)
/// and that the command completed within the 30-second timeout.
#[test]
fn window_timing() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let start = Instant::now();
    lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success();
    let elapsed = start.elapsed();

    assert!(
        elapsed >= std::time::Duration::from_secs(3),
        "discover must browse for at least 3 seconds, took {:?}",
        elapsed
    );
    // No upper-bound assertion: the resolve phase is unbounded when
    // ghost adverts from earlier tests are visible on the system
    // daemon. The 30-second command timeout is the outer cap.
}

/// A spoofed advertisement creates no trust artifact. The test
/// filters the discover output to the forged short ID so pre-existing
/// adverts from other tests do not affect the assertion.
///
/// The forged Point has no record, so its LINK value is the empty one.
#[test]
fn spoofed_advert_no_trust() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let forged_id = lptr_identity::DeviceId::from_spki(&[0xAA; 32]);

    let (_fake_reg, init_err) = lptr_transport::dnssd::register(&forged_id, 19999, true)
        .expect("forged registration must succeed");
    assert!(
        init_err.is_none(),
        "forged registration must succeed: {init_err:?}"
    );

    let output = lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);

    let forged_short = forged_id.short();
    assert!(
        stdout.contains(&forged_short),
        "the forged short ID ({forged_short}) must appear in the discover output, got: {stdout}"
    );
    assert_eq!(
        link_of(&stdout, &forged_id.full()),
        "-",
        "a Point without a record must show no link: {stdout}"
    );

    let data_contents: Vec<_> = walkdir(tmp.path());
    for entry in &data_contents {
        let name = entry
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        assert!(
            name != "trust.json" && !name.starts_with("trust_"),
            "no trust artifact must exist after discover, found: {}",
            entry.display()
        );
    }
}

/// Recursively list all files in a directory.
fn walkdir(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut result = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                result.extend(walkdir(&path));
            } else {
                result.push(path);
            }
        }
    }
    result
}

/// `point discover` without a running service fails and tells the user
/// to start the service.
#[test]
fn fails_without_service() {
    let tmp = TempDir::new().unwrap();

    let output = lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("no service") || stderr.contains("lptr service run"),
        "error must tell the user to start the service, got: {stderr}"
    );
}

/// Two instances on one host discover each other within the browse window.
/// The test filters the output to instance B's short ID.
///
/// Neither instance holds a record of the other, so the LINK value of
/// the row is the empty one.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn peer_appears_within_window() {
    let tmp_a = TempDir::new().unwrap();
    let tmp_b = TempDir::new().unwrap();

    let _svc_b = ServiceProcess::start(tmp_b.path());
    let _svc_a = ServiceProcess::start(tmp_a.path());

    let short_b = own_short_id(tmp_b.path());

    let output = lptr_cmd(tmp_a.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(15))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    assert!(
        stdout.contains(&short_b),
        "instance B ({short_b}) must appear in the discover output, got: {stdout}"
    );
    assert_eq!(
        link_of(&stdout, &short_b),
        "-",
        "an instance without a record must show no link: {stdout}"
    );
}

/// The LINK column holds the four values on one list.
///
/// Four Points are visible on the local network. My Point controls the
/// first one, and the second one controls my Point. The third one holds
/// both markers, and the fourth one has no record. The row of each
/// Point holds its direction, and the header names the four columns.
/// The list opens no Session at either end.
///
/// Falsification: return the control direction for every record in
/// `Daemon::link_directions` of `crates/lptr-daemon/src/lib.rs`. The
/// run then fails on "the Point that controls mine shows the grant
/// direction".
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_link_column_four_values() {
    let dirs = points(5);
    let (mine, controlled, controller, both, plain) = (
        dirs[0].path(),
        dirs[1].path(),
        dirs[2].path(),
        dirs[3].path(),
        dirs[4].path(),
    );
    let ids = write_trust(
        mine,
        &[(controlled, LINK), (controller, GRANT), (both, BOTH)],
    );
    // The Point with both markers runs a service and holds the grant of
    // my Point. A dial from my Point would therefore pass, and the log
    // of each end would show the Session.
    let mine_id = write_trust(both, &[(mine, BOTH)]).remove(0);
    let plain_id = identity_id(plain).0;

    let _controlled_advert = advertise(controlled, ADVERT_PORT);
    let _controller_advert = advertise(controller, ADVERT_PORT + 1);
    let _plain_advert = advertise(plain, ADVERT_PORT + 2);
    let my_service = debug_service(mine);
    let both_service = debug_service(both);
    wait_for_discovery(&my_service, &ids[2]);

    let stdout = wait_for_rows(mine, &[&ids[0], &ids[1], &ids[2], &plain_id]);
    let header = stdout.lines().next().unwrap_or_default();
    let columns: Vec<&str> = header.split_whitespace().collect();
    assert_eq!(
        columns,
        ["POINT", "ADDRESS", "PORT", "LINK"],
        "the header must name the four columns: {stdout}"
    );
    assert_eq!(
        link_of(&stdout, &ids[0]),
        "control",
        "the Point that mine controls shows the control direction: {stdout}"
    );
    assert_eq!(
        link_of(&stdout, &ids[1]),
        "grant",
        "the Point that controls mine shows the grant direction: {stdout}"
    );
    assert_eq!(
        link_of(&stdout, &ids[2]),
        "both",
        "the Point with two markers shows both directions: {stdout}"
    );
    assert_eq!(
        link_of(&stdout, &plain_id),
        "-",
        "the Point without a record shows no link: {stdout}"
    );

    // No end opened a Session. A Session writes its ready record at
    // both ends.
    std::thread::sleep(SESSION_QUIET);
    assert_eq!(
        log_line_with(&my_service, "linked session ready", &ids[2]),
        None,
        "the list must open no Session at my Point"
    );
    assert_eq!(
        log_line_with(&both_service, "linked session ready", &mine_id),
        None,
        "the list must open no Session at the linked Point"
    );
}

/// A Point that only controls stays on the list.
///
/// The advert of that Point carries the target mark `false`. My Point
/// holds no record of it. The row of that Point therefore shows the
/// empty direction, and its JSON entry holds the empty word.
///
/// Falsification: filter the browse result on `target_capable` in
/// `handle_discover` of `crates/lptr-daemon/src/router.rs`. The run
/// then fails on "the list must hold [...] inside 30s: no points
/// found".
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_control_only_point_appears() {
    let dirs = points(2);
    let (mine, control_only) = (dirs[0].path(), dirs[1].path());
    let other_id = identity_id(control_only).0;
    let short = &other_id[..lptr_identity::device_id::SHORT_LEN];

    let _advert = advertise_target(control_only, ADVERT_PORT + 6, false);
    let _service = ServiceProcess::start(mine);

    let stdout = wait_for_rows(mine, &[&other_id]);
    assert_eq!(
        link_of(&stdout, &other_id),
        "-",
        "the Point that only controls shows no link: {stdout}"
    );

    let json = wait_for_entries(mine, &[&other_id]);
    let entry = json["points"]
        .as_array()
        .and_then(|entries| entries.iter().find(|entry| entry["short_id"] == short))
        .unwrap_or_else(|| panic!("the JSON must hold {short}: {json}"))
        .clone();
    assert_eq!(
        entry["link"], "none",
        "the entry of that Point holds the empty word: {entry}"
    );
}

/// A linked Point that no network reports stays out of the list.
///
/// My Point holds one record with both markers. That Point runs no
/// service and sends no advert. `point discover` does not name it.
/// `control list` and `grant list` hold it with the offline status.
///
/// Falsification: add every record of the trust store to the result of
/// `handle_discover` in `crates/lptr-daemon/src/router.rs`. The run
/// then fails on "the list must not name the absent Point".
#[test]
fn lan_linked_point_not_reported_stays_hidden() {
    let dirs = points(2);
    let (mine, absent) = (dirs[0].path(), dirs[1].path());
    let absent_id = write_trust(mine, &[(absent, BOTH)]).remove(0);
    let short = &absent_id[..lptr_identity::device_id::SHORT_LEN];
    let _service = ServiceProcess::start(mine);

    let stdout = run_ok(mine, &["point", "discover"]);
    assert!(
        !stdout.contains(short),
        "the list must not name the absent Point: {stdout}"
    );

    let control = run_ok(mine, &["control", "list"]);
    assert!(
        row_of(&control, &absent_id).trim_end().ends_with("offline"),
        "control list must hold the absent Point as offline: {control}"
    );
    let grant = run_ok(mine, &["grant", "list"]);
    assert!(
        row_of(&grant, &absent_id).trim_end().ends_with("offline"),
        "grant list must hold the absent Point as offline: {grant}"
    );
}

/// The JSON form of `point discover` holds the link field.
///
/// Three Points are visible. My Point controls the first one, the
/// second one controls my Point, and the third one has no record. Each
/// entry holds `link` with the word of its direction, beside the
/// address fields.
///
/// Falsification: print the word of the empty direction for every entry
/// in `print_discover_result_json` of
/// `crates/lptr/src/commands/point_discover.rs`. The run then fails on
/// "the controlled Point holds the control word".
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_discover_json_link_field() {
    let dirs = points(4);
    let (mine, controlled, controller, plain) = (
        dirs[0].path(),
        dirs[1].path(),
        dirs[2].path(),
        dirs[3].path(),
    );
    let ids = write_trust(mine, &[(controlled, LINK), (controller, GRANT)]);
    let plain_id = identity_id(plain).0;

    let _controlled_advert = advertise(controlled, ADVERT_PORT + 3);
    let _controller_advert = advertise(controller, ADVERT_PORT + 4);
    let _plain_advert = advertise(plain, ADVERT_PORT + 5);
    let _service = ServiceProcess::start(mine);

    let json = wait_for_entries(mine, &[&ids[0], &ids[1], &plain_id]);
    let entries = json["points"]
        .as_array()
        .unwrap_or_else(|| panic!("the JSON must hold points: {json}"))
        .clone();
    let link_of_entry = |peer_id: &str| -> String {
        let short = &peer_id[..lptr_identity::device_id::SHORT_LEN];
        entries
            .iter()
            .find(|entry| entry["short_id"] == short)
            .unwrap_or_else(|| panic!("the JSON must hold {short}: {json}"))["link"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };
    assert_eq!(
        link_of_entry(&ids[0]),
        "control",
        "the controlled Point holds the control word: {json}"
    );
    assert_eq!(
        link_of_entry(&ids[1]),
        "grant",
        "the Point that controls mine holds the grant word: {json}"
    );
    assert_eq!(
        link_of_entry(&plain_id),
        "none",
        "the Point without a record holds the empty word: {json}"
    );

    let short = &ids[0][..lptr_identity::device_id::SHORT_LEN];
    let entry = entries
        .iter()
        .find(|entry| entry["short_id"] == short)
        .unwrap_or_else(|| panic!("the JSON must hold {short}: {json}"));
    assert_eq!(
        keys_of(entry),
        ["addrs", "device_id", "link", "port", "short_id"],
        "each entry holds the five keys: {entry}"
    );
}

/// When the DNS-SD daemon is unreachable, the service stays alive, logs the
/// error naming avahi-daemon, and `point discover` fails naming avahi-daemon.
#[cfg(target_os = "linux")]
#[test]
fn names_missing_daemon() {
    let tmp = TempDir::new().unwrap();
    // Create the identity with the real D-Bus address.
    {
        let _svc = ServiceProcess::start(tmp.path());
    }

    let fake_bus = format!("unix:path=/nonexistent-{}", std::process::id());

    // Start the service with a nonexistent D-Bus address.
    let mut svc = ServiceProcess::builder(tmp.path())
        .env("DBUS_SYSTEM_BUS_ADDRESS", &fake_bus)
        .start();

    // Give the service a moment to log the registration failure.
    std::thread::sleep(std::time::Duration::from_secs(2));

    assert!(
        svc.is_alive(),
        "the service must stay alive when the daemon is unreachable"
    );

    let stderr_lines = svc.captured_stderr();
    let stderr_text = stderr_lines.join("\n");
    assert!(
        stderr_text.contains("avahi-daemon"),
        "service stderr must name avahi-daemon, got: {stderr_text}"
    );

    // `point discover` through IPC with the running service.
    let output = lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .failure();

    let stderr_discover = String::from_utf8_lossy(&output.get_output().stderr);
    // The discover command goes through IPC now. The error may be from the
    // service (transport error) or from the client (no service).
    assert!(
        stderr_discover.contains("avahi-daemon") || stderr_discover.contains("transport"),
        "discover error must indicate the issue, got: {stderr_discover}"
    );

    assert!(
        svc.is_alive(),
        "the service must remain alive after discover completes"
    );
}

/// Unresolvable ghost peers do not block discovery of a real peer.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a running Avahi daemon; included in the VM acceptance run"]
fn ghost_peers_do_not_block_real_peer() {
    use zbus::proxy;
    use zbus::zvariant::OwnedObjectPath;

    #[proxy(
        interface = "org.freedesktop.Avahi.Server",
        default_service = "org.freedesktop.Avahi",
        default_path = "/"
    )]
    trait AvahiServer {
        #[zbus(name = "EntryGroupNew")]
        fn entry_group_new(&self) -> zbus::Result<OwnedObjectPath>;
    }

    #[proxy(
        interface = "org.freedesktop.Avahi.EntryGroup",
        default_service = "org.freedesktop.Avahi"
    )]
    trait AvahiEntryGroup {
        #[zbus(name = "AddService")]
        #[allow(clippy::too_many_arguments)]
        fn add_service(
            &self,
            interface: i32,
            protocol: i32,
            flags: u32,
            name: &str,
            r#type: &str,
            domain: &str,
            host: &str,
            port: u16,
            txt: &[&[u8]],
        ) -> zbus::Result<()>;

        #[zbus(name = "Commit")]
        fn commit(&self) -> zbus::Result<()>;

        #[zbus(name = "Free")]
        fn free(&self) -> zbus::Result<()>;
    }

    let rt = tokio::runtime::Runtime::new().expect("runtime");

    let tmp_a = TempDir::new().unwrap();
    let tmp_b = TempDir::new().unwrap();

    let _svc_b = ServiceProcess::start(tmp_b.path());
    let _svc_a = ServiceProcess::start(tmp_a.path());

    let short_b = own_short_id(tmp_b.path());

    let ghost_conn = rt
        .block_on(zbus::Connection::system())
        .expect("D-Bus connection for ghosts");

    let ghost_paths: Vec<zbus::zvariant::OwnedObjectPath> = rt.block_on(async {
        let server = AvahiServerProxy::new(&ghost_conn)
            .await
            .expect("Avahi server proxy");

        let mut paths = Vec::new();
        for i in 0u8..4 {
            let mut key = [0u8; 32];
            key[0] = 0xBB;
            key[1] = i;
            let ghost_id = lptr_identity::DeviceId::from_spki(&key);
            let ghost_name = format!("ghost-{i}");

            let group_path = server.entry_group_new().await.expect("EntryGroupNew");
            let group = AvahiEntryGroupProxy::builder(&ghost_conn)
                .path(&group_path)
                .expect("group proxy path")
                .build()
                .await
                .expect("group proxy build");

            let id_entry = format!("id={}", ghost_id.full());
            let txt: Vec<&[u8]> = vec![b"v=1", id_entry.as_bytes(), b"tgt=1"];

            group
                .add_service(
                    -1,
                    -1,
                    0,
                    &ghost_name,
                    "_looptier._tcp",
                    "",
                    "ghost-host-that-does-not-exist.local",
                    19999,
                    &txt,
                )
                .await
                .expect("AddService for ghost");

            group.commit().await.expect("Commit ghost");
            paths.push(group_path);
        }
        paths
    });

    for run in 1..=3 {
        let output = lptr_cmd(tmp_a.path())
            .args(["point", "discover"])
            .timeout(std::time::Duration::from_secs(30))
            .assert()
            .success();

        let stdout = String::from_utf8_lossy(&output.get_output().stdout);
        assert!(
            stdout.contains(&short_b),
            "run {run}: real peer ({short_b}) must appear despite ghosts, got: {stdout}"
        );
    }

    rt.block_on(async {
        for path in &ghost_paths {
            if let Ok(group) = AvahiEntryGroupProxy::builder(&ghost_conn)
                .path(path)
                .expect("group proxy path")
                .build()
                .await
            {
                let _ = group.free().await;
            }
        }
    });
}

/// The virtual address of the seed profile of the overlay case.
#[cfg(all(feature = "net-easytier", target_os = "linux"))]
const OVERLAY_SEED_ADDR: &str = "198.51.100.11";

/// The virtual address of the joiner profile of the overlay case.
#[cfg(all(feature = "net-easytier", target_os = "linux"))]
const OVERLAY_JOIN_ADDR: &str = "198.51.100.12";

/// The overlay port of a seed profile.
///
/// The value matches the listener port of the embedded stack.
#[cfg(all(feature = "net-easytier", target_os = "linux"))]
const OVERLAY_SEED_PORT: u16 = 21_010;

/// The network identifier of the overlay case.
#[cfg(all(feature = "net-easytier", target_os = "linux"))]
const OVERLAY_NETWORK_ID: &str = "discover-link-net";

/// The network secret of the overlay case.
#[cfg(all(feature = "net-easytier", target_os = "linux"))]
const OVERLAY_NETWORK_SECRET: &str = "discover-link-secret";

/// Start a service with local discovery off.
///
/// The overlay case reads the peer list of the stack alone. An invalid
/// D-Bus address keeps Avahi out of the run.
#[cfg(all(feature = "net-easytier", target_os = "linux"))]
fn overlay_service(data_dir: &Path) -> ServiceProcess {
    let fake_bus = format!("unix:path=/nonexistent-{}", std::process::id());
    ServiceProcess::builder(data_dir)
        .env("DBUS_SYSTEM_BUS_ADDRESS", &fake_bus)
        .start()
}

/// Add one EasyTier profile and check that the command succeeded.
///
/// `peer` holds the dial URL of the seed, or `None` for the seed.
#[cfg(all(feature = "net-easytier", target_os = "linux"))]
fn add_overlay_profile(data_dir: &Path, name: &str, address: &str, peer: Option<&str>) {
    let mut args = vec![
        "network",
        "add",
        "easytier",
        "--name",
        name,
        "--network-id",
        OVERLAY_NETWORK_ID,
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
        .write_stdin(format!("{OVERLAY_NETWORK_SECRET}\n"))
        .timeout(Duration::from_secs(60))
        .output()
        .expect("the profile must be added");
    assert!(
        output.status.success(),
        "the join of {name} must succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Wait until the peer list of one profile holds an address.
#[cfg(all(feature = "net-easytier", target_os = "linux"))]
fn wait_for_peer_address(data_dir: &Path, name: &str, address: &str) -> bool {
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline {
        let peers = run_lptr(data_dir, &["network", "peers", name]);
        if texts(&peers).0.contains(address) {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}

/// Return the LINK value of the row that holds one address.
#[cfg(all(feature = "net-easytier", target_os = "linux"))]
fn link_of_address<'a>(stdout: &'a str, address: &str) -> &'a str {
    stdout
        .lines()
        .find(|line| line.contains(address))
        .unwrap_or_else(|| panic!("the list must hold a row of {address}: {stdout}"))
        .split_whitespace()
        .next_back()
        .unwrap_or_default()
}

/// The overlay list shows the LINK value of every peer.
///
/// Two Points join one EasyTier network. The seed controls the joiner,
/// and a route hint of that profile names the address of the joiner.
/// `point discover --network` on the seed therefore shows the control
/// direction on that row. The joiner holds no record and no hint, so
/// its list shows no direction.
///
/// Falsification: return `None` from `resolve_overlay_device` of
/// `crates/lptr-daemon/src/ipc_server.rs`. The run then fails on "the
/// peer of the hint shows the control direction".
#[cfg(all(feature = "net-easytier", target_os = "linux"))]
#[test]
fn lan_discover_network_link_column() {
    let dirs = points(2);
    let (seed, joiner) = (dirs[0].path(), dirs[1].path());
    let joiner_id = write_trust(seed, &[(joiner, LINK)]).remove(0);

    let _seed_service = overlay_service(seed);
    let _joiner_service = overlay_service(joiner);

    add_overlay_profile(seed, "et-discover-seed", OVERLAY_SEED_ADDR, None);
    let peer_url = format!("tcp://127.0.0.1:{OVERLAY_SEED_PORT}");
    add_overlay_profile(
        joiner,
        "et-discover-join",
        OVERLAY_JOIN_ADDR,
        Some(&peer_url),
    );
    assert!(
        wait_for_peer_address(seed, "et-discover-seed", OVERLAY_JOIN_ADDR),
        "the seed must see the joiner in its peer list"
    );

    // The peer list names an address alone. The hint binds that address
    // to the Device ID of the joiner.
    let profile_id = common::profile_id_of(seed, "easytier");
    common::write_address_hint(
        seed,
        &joiner_id,
        &profile_id,
        OVERLAY_JOIN_ADDR,
        lptr_transport::DEFAULT_PORT,
    );

    let listed = run_ok(
        seed,
        &["point", "discover", "--network", "et-discover-seed"],
    );
    let header = listed.lines().next().unwrap_or_default();
    let columns: Vec<&str> = header.split_whitespace().collect();
    assert_eq!(
        columns,
        ["POINT", "ADDRESS", "PORT", "LINK"],
        "the header must name the four columns: {listed}"
    );
    assert_eq!(
        link_of_address(&listed, OVERLAY_JOIN_ADDR),
        "control",
        "the peer of the hint shows the control direction: {listed}"
    );

    let other = run_ok(
        joiner,
        &["point", "discover", "--network", "et-discover-join"],
    );
    assert_eq!(
        link_of_address(&other, OVERLAY_SEED_ADDR),
        "-",
        "a peer without a record and without a hint shows no link: {other}"
    );
}
