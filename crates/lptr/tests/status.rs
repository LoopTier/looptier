//! CLI tests for `lptr status`, `lptr status --json`, and `lptr service status`.
//!
//! A case that starts a service carries the `lan_` prefix. A case that
//! needs a peer on the local network carries the `ignore` mark of the
//! other live cases. It needs a DNS-SD daemon.

mod common;

use common::seeded::{Markers, debug_service, keys_of, run_json, run_lptr, texts, write_trust};
use common::{ServiceProcess, lptr_cmd, write_identity};
use std::path::Path;
use std::process::{Child, Command, Stdio};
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

/// How long a case waits for the inbound request of the dialer.
const REQUEST_BUDGET: Duration = Duration::from_secs(90);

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

/// Start `lptr control request` and leave it in its pending window.
///
/// The command holds the request open until the person at the peer
/// answers. The caller kills the child at the end of the case.
fn spawn_control_request(data_dir: &Path, peer: &str) -> Child {
    Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", data_dir)
        .env("LC_ALL", "C")
        .args(["control", "request", peer])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the request command must start")
}

/// Wait until `grant requests` on one Point holds a row.
fn wait_for_request(data_dir: &Path) -> bool {
    let deadline = Instant::now() + REQUEST_BUDGET;
    while Instant::now() < deadline {
        let listed = run_ok(data_dir, &["grant", "requests"]);
        if listed.lines().count() > 1 {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}

/// `lptr status` shows the Point, service, link, and discovery fields.
#[test]
fn overview_fields() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["status"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);

    assert!(stdout.contains("Point ID"), "must show Point ID: {stdout}");
    assert!(stdout.contains("service:"), "must show service: {stdout}");
    assert!(stdout.contains("links:"), "must show links: {stdout}");
    assert!(
        stdout.contains("discovery:"),
        "must show discovery: {stdout}"
    );
}

/// `lptr status` counts the links, the requests, the Sessions, and the
/// processes.
///
/// My Point controls one Point and holds the grant of another one. The
/// controlled Point runs a service and grants my Point control, so one
/// ping opens one Session. A third Point asks my Point for control and
/// waits, so one request is open. The overview holds one control link,
/// one grant, one online Point, one open request, one Session, and no
/// process.
///
/// Falsification: count the grant marker for the control direction in
/// `Daemon::link_counts` of `crates/lptr-daemon/src/lib.rs`. The run
/// then fails on "the overview must count the links per direction".
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_overview_links_requests_sessions_processes() {
    let dirs = points(4);
    let (mine, controlled, controller, dialer) = (
        dirs[0].path(),
        dirs[1].path(),
        dirs[2].path(),
        dirs[3].path(),
    );
    let ids = write_trust(mine, &[(controlled, LINK), (controller, GRANT)]);
    // The controlled Point grants my Point control, so my dial passes.
    write_trust(controlled, &[(mine, GRANT)]);
    let my_id = common::seeded::identity_id(mine).0;

    let my_service = debug_service(mine);
    let _controlled_service = ServiceProcess::start(controlled);
    let dialer_service = ServiceProcess::start(dialer);
    common::seeded::wait_for_discovery(&my_service, &ids[0]);
    common::seeded::wait_for_discovery(&dialer_service, &my_id);

    // One ping opens one Session to the controlled Point.
    let ping = run_ok(mine, &["point", "ping", &ids[0][..8]]);
    assert!(
        ping.contains("4 received"),
        "the ping must answer every probe: {ping}"
    );

    // The third Point asks for control and waits in its window.
    let mut request = spawn_control_request(dialer, &my_id[..8]);
    assert!(
        wait_for_request(mine),
        "the request of the dialer must reach my Point"
    );

    let stdout = run_ok(mine, &["status"]);
    assert!(
        stdout.contains("links: 1 control, 1 grant, 1 online"),
        "the overview must count the links per direction: {stdout}"
    );
    assert!(
        stdout.contains("requests: 1 pending"),
        "the overview must count the open request: {stdout}"
    );
    assert!(
        stdout.contains("sessions: 1"),
        "the overview must count the open Session: {stdout}"
    );
    assert!(
        stdout.contains("processes: 0"),
        "the overview must count no process: {stdout}"
    );

    let json = run_json(mine, &["status", "--json"]);
    assert_eq!(json["links"]["control"], 1, "one control link: {json}");
    assert_eq!(json["links"]["grant"], 1, "one grant: {json}");
    assert_eq!(json["links"]["online"], 1, "one online Point: {json}");
    assert_eq!(json["requests"]["pending"], 1, "one open request: {json}");
    assert_eq!(json["sessions"], 1, "one open Session: {json}");
    assert_eq!(json["processes"], 0, "no process: {json}");

    let _ = request.kill();
    let _ = request.wait();
}

/// `lptr status --json` carries the package version and the commit of
/// the Service as two keys. The commit is the commit part of the build
/// text of the Service.
///
/// Falsification: drop the `commit` key from `status_json`. The key
/// assertion goes RED.
#[test]
fn lan_status_json_carries_the_commit() {
    let tmp = TempDir::new().unwrap();
    write_identity(tmp.path());
    let _svc = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .start();

    let json = run_json(tmp.path(), &["status", "--json"]);
    assert_eq!(
        keys_of(&json["service"]),
        ["commit", "state", "uptime_seconds", "version"],
        "the service block holds the commit: {json}"
    );
    let own = lptr_build::parse(lptr_build::BUILD).expect("the own text parses");
    assert_eq!(json["service"]["version"], lptr_build::VERSION);
    assert_eq!(json["service"]["commit"].as_str(), own.commit);
}

/// `lptr status --json` prints valid JSON with the stable key set.
///
/// The keys are `point`, `service`, `links`, `requests`, `sessions`,
/// `processes`, and `discovery`. The retired peer block is gone.
///
/// Falsification: print the peer block beside the link block in
/// `print_status_json` of `crates/lptr/src/commands/status.rs`. The run
/// then fails on "the top level holds the seven keys".
#[test]
fn lan_json_shape() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let json = run_json(tmp.path(), &["status", "--json"]);

    assert_eq!(
        keys_of(&json),
        [
            "discovery",
            "links",
            "point",
            "processes",
            "requests",
            "service",
            "sessions"
        ],
        "the top level holds the seven keys: {json}"
    );
    assert!(json["point"]["id"].is_string(), "point.id must exist");
    assert!(
        json["point"]["short_id"].is_string(),
        "point.short_id must exist"
    );
    assert!(json["point"]["name"].is_string(), "point.name must exist");
    assert!(
        json["point"]["can_control"].is_boolean(),
        "point.can_control must exist"
    );
    assert!(
        json["point"]["can_be_controlled"].is_boolean(),
        "point.can_be_controlled must exist"
    );
    assert!(
        json["service"]["state"].is_string(),
        "service.state must exist"
    );
    assert!(
        json["service"]["version"].is_string(),
        "service.version must exist"
    );
    assert!(
        json["service"]["uptime_seconds"].is_number(),
        "service.uptime_seconds must exist"
    );
    assert_eq!(
        keys_of(&json["links"]),
        ["control", "grant", "online"],
        "the link block holds the three counts: {json}"
    );
    assert_eq!(
        keys_of(&json["requests"]),
        ["pending"],
        "the request block holds the pending count: {json}"
    );
    assert!(json["sessions"].is_number(), "sessions must exist");
    assert!(json["processes"].is_number(), "processes must exist");
    assert!(
        json["discovery"]["advertising"].is_boolean(),
        "discovery.advertising must exist"
    );
}

/// `lptr service status` exits 0 when running, 3 when stopped.
#[test]
fn service_status_exit_codes() {
    let tmp = TempDir::new().unwrap();

    // Stopped: exit 3.
    let output = lptr_cmd(tmp.path())
        .args(["service", "status"])
        .timeout(std::time::Duration::from_secs(10))
        .assert();

    let code = output.get_output().status.code().unwrap_or(-1);
    assert_eq!(
        code,
        lptr_ipc::EXIT_CODE_STOPPED,
        "stopped service must exit 3, got {code}"
    );

    // Running: exit 0.
    let _svc = ServiceProcess::start(tmp.path());

    lptr_cmd(tmp.path())
        .args(["service", "status"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .success();
}
