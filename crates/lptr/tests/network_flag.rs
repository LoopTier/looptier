//! Command-line tests of the network flag of the connect commands.
//!
//! One Controller and one Target run inside the test process, over the
//! loopback address. The Controller finds the Target in its discovery
//! cache, so the Local network carries the Session. A network profile
//! of a case has no running stack. No case advertises or browses on the
//! local network.

mod common;

use std::time::Instant;

use common::default_point::{config_text, run_in};
use common::log_sink::LogSink;
use common::pty::{PTY_BOUND, PtyClient};
use common::services::Fixture;
use lptr_daemon::network::NetworkType;
use lptr_daemon::network::hints::HintStore;
use lptr_secure::session::SessionId;

/// The name of the network profile with no path in these cases.
const DOWN: &str = "et-down";

/// The detach key of the attach client: `Ctrl-\` then `d`.
const DETACH: &[u8] = b"\x1cd";

/// The log line of a dial of the Service.
const DIALED: &str = "session dialed";

/// The log line of a closed unused Session.
const REPLACED: &str = "closed a session with no open stream";

/// Add a profile with no stack to the Controller, with a route hint of
/// the Target on it.
///
/// The walk then holds one candidate of the profile, and its dial
/// fails at once: no stack carries it.
fn add_down_profile(fixture: &Fixture) {
    let controller = fixture.controllers[0].daemon();
    let data_dir = {
        let mut registry = controller
            .network_registry()
            .lock()
            .expect("the registry lock");
        registry
            .add(
                "et-down-id".to_string(),
                NetworkType::Easytier,
                DOWN.to_string(),
                None,
            )
            .expect("the profile must be added");
        registry.data_dir().to_path_buf()
    };
    let mut hints = HintStore::load(&data_dir);
    let target = fixture.target.device_id().full();
    hints.put(&target, "et-down-id", "198.51.100.9", 47100, 1000, 1000);
    hints.save().expect("the hint must be saved");
}

/// The Session of the Controller with the Target, by its identifier.
fn session_of(fixture: &Fixture) -> Option<SessionId> {
    let target = fixture.target.device_id();
    fixture.controllers[0]
        .daemon()
        .sessions()
        .lock()
        .expect("the session table lock")
        .get(&target)
        .map(|session| session.id())
}

/// A named network with no path fails within the walk budget.
///
/// The Target is reachable over Local. The profile `et-down` holds one
/// route hint and no stack. `terminal list --network et-down` exits 1.
/// The message names `et-down` and lists `local` as the network with a
/// path. No Session opens at either end.
///
/// Falsification: let `dial_session_on` ignore the network (pass `None`
/// to `filter_candidates`). The list then succeeds over Local, and the
/// exit assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_path_on_network() {
    let fixture = Fixture::start(1).await;
    add_down_profile(&fixture);
    let prefix = fixture.target_prefix();

    let begun = Instant::now();
    let listed = fixture
        .controller_run(0, &["terminal", "list", &prefix, "--network", DOWN])
        .await;
    let took = begun.elapsed();
    assert_eq!(listed.code, 1, "no path: {}", listed.stderr);
    assert!(
        took < lptr_daemon::DIAL_WALK_DEADLINE,
        "the command ends within the walk budget: {took:?}"
    );
    assert!(
        listed
            .stderr
            .contains("no path to the Point on the network et-down"),
        "the message names the network: {}",
        listed.stderr
    );
    assert!(
        listed.stderr.contains("Networks with a path: local"),
        "the message lists local: {}",
        listed.stderr
    );
    assert_eq!(session_of(&fixture), None, "no Session at the Controller");
    let controller = fixture.controllers[0].device_id();
    assert!(
        fixture
            .target
            .daemon()
            .sessions()
            .lock()
            .expect("the session table lock")
            .get(&controller)
            .is_none(),
        "no Session at the Target"
    );
}

/// `point ping` dials over the named network only.
///
/// The Target is reachable over Local. `point ping --network et-down`
/// exits 1 and names `et-down`, and no Session opens.
///
/// Falsification: let `handle_ping` pass no network to `get_or_dial`.
/// The ping then reaches the Target over Local, and the exit assertion
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ping_takes_the_named_network() {
    let fixture = Fixture::start(1).await;
    add_down_profile(&fixture);
    let prefix = fixture.target_prefix();

    let pinged = fixture
        .controller_run(0, &["point", "ping", &prefix, "--network", DOWN])
        .await;
    assert_eq!(pinged.code, 1, "no path: {}", pinged.stderr);
    assert!(
        pinged
            .stderr
            .contains("no path to the Point on the network et-down"),
        "the message names the network: {}",
        pinged.stderr
    );
    assert_eq!(session_of(&fixture), None, "no Session at the Controller");
}

/// An unknown network name lists the known networks.
///
/// Falsification: let `resolve_network` map an unknown name to the
/// Local network. The ping then succeeds, and the exit assertion goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_network_lists_profiles() {
    let fixture = Fixture::start(1).await;
    add_down_profile(&fixture);
    let prefix = fixture.target_prefix();

    let pinged = fixture
        .controller_run(0, &["point", "ping", &prefix, "--network", "nosuch"])
        .await;
    assert_eq!(pinged.code, 1, "an unknown network: {}", pinged.stderr);
    assert!(
        pinged.stderr.contains("unknown network \"nosuch\""),
        "the message names the value: {}",
        pinged.stderr
    );
    assert!(
        pinged.stderr.contains("known profiles: local, et-down"),
        "the message lists local and the profile: {}",
        pinged.stderr
    );
    assert_eq!(session_of(&fixture), None, "no Session opens");
}

/// Every local command refuses the network flag with a usage error.
///
/// Falsification: give `point paths` the shared network argument in
/// `main.rs`. Its row then exits 0, and the loop goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_commands_refuse_the_flag() {
    let fixture = Fixture::start(1).await;
    let prefix = fixture.target_prefix();
    let rows: [&[&str]; 8] = [
        &["service", "status"],
        &["network", "list"],
        &["process", "list"],
        &["point", "paths", &prefix],
        &["point", "remove", &prefix],
        &["point", "use", &prefix],
        &["grant", "list"],
        &["status"],
    ];
    for row in rows {
        let mut arguments = row.to_vec();
        arguments.extend(["--network", "local"]);
        let refused = fixture.controller_run(0, &arguments).await;
        assert_eq!(refused.code, 2, "{row:?}: {}", refused.stderr);
        assert!(
            refused.stderr.contains("--network"),
            "{row:?}: the usage error names the flag: {}",
            refused.stderr
        );
    }
    assert_eq!(session_of(&fixture), None, "no Session opens");
    let target = fixture.target.device_id();
    assert!(
        fixture.controllers[0]
            .daemon()
            .trust_store()
            .lock()
            .expect("the trust store lock")
            .get(&target)
            .is_some(),
        "the refused remove kept the record"
    );
}

/// The network flag writes no config and reads no variable.
///
/// The default Point is stored. `point ping --network local` reaches it
/// over Local while `LPTR_NETWORK` names an unknown network. The config
/// file stays byte for byte, and it holds no `default_network` key. A
/// second ping with no flag and the same variable reaches the Point too.
///
/// Falsification: let the CLI read `LPTR_NETWORK` as the default of the
/// flag of `point ping`. The second ping then names an unknown network,
/// and its exit assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn writes_no_config() {
    let fixture = Fixture::start(1).await;
    let configs = tempfile::TempDir::new().expect("the config parent");
    let config = configs.path().join("main");
    let data_dir = fixture.controllers[0].dir();
    let prefix = fixture.target_prefix();
    let set = run_in(data_dir, &config, &[], &["point", "use", &prefix]).await;
    assert_eq!(set.code, 0, "point use: {}", set.stderr);
    let before = std::fs::read(config.join("config.toml")).expect("the config file");

    let pinged = run_in(
        data_dir,
        &config,
        &[("LPTR_NETWORK", "nosuch")],
        &["point", "ping", "--network", "local"],
    )
    .await;
    assert_eq!(pinged.code, 0, "the ping over local: {}", pinged.stderr);
    assert!(
        pinged.stdout_text().contains("4 received"),
        "the ping reaches the default Point: {}",
        pinged.stdout_text()
    );
    let after = std::fs::read(config.join("config.toml")).expect("the config file");
    assert_eq!(before, after, "the config stays byte for byte");
    let text = config_text(&config).unwrap_or_default();
    assert!(!text.contains("default_network"), "no network key: {text}");

    // With no flag the variable must not act as a default network.
    let unflagged = run_in(
        data_dir,
        &config,
        &[("LPTR_NETWORK", "nosuch")],
        &["point", "ping"],
    )
    .await;
    assert_eq!(
        unflagged.code, 0,
        "the ping with no flag: {}",
        unflagged.stderr
    );
    assert!(
        unflagged.stdout_text().contains("4 received"),
        "the ping with no flag reaches the default Point: {}",
        unflagged.stdout_text()
    );
}

/// The named network of the live Session reuses that Session.
///
/// An attach over Local holds the Session. `terminal list --network
/// local` lists the session on the same Session. The log holds one dial
/// and no close, and the attach still answers.
///
/// Falsification: let `LiveSessionChoice::decide` answer `Replace` for
/// the same network. The Session identifier then changes, and the
/// identifier assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_network_reuses_the_session() {
    let log = LogSink::install();
    let fixture = Fixture::start(1).await;
    let prefix = fixture.target_prefix();
    let mut shell = PtyClient::spawn(
        fixture.controllers[0].dir(),
        &[
            "terminal", "new", &prefix, "--name", "held", "--shell", "/bin/sh",
        ],
        &[],
        80,
        24,
    );
    wait_marker(&mut shell, "ready");
    let first = session_of(&fixture).expect("the attach holds a Session");
    assert_eq!(log.lines_with(DIALED).len(), 1, "one dial before the list");

    let listed = fixture
        .controller_run(0, &["terminal", "list", &prefix, "--network", "local"])
        .await;
    assert_eq!(listed.code, 0, "the list: {}", listed.stderr);
    assert!(
        listed.stdout_text().contains("held"),
        "the list names the session: {}",
        listed.stdout_text()
    );
    assert_eq!(session_of(&fixture), Some(first), "the same Session");
    let dials = log.lines_with(DIALED);
    assert_eq!(dials.len(), 1, "no new dial: {dials:?}");
    assert!(dials[0].contains("network local)"), "the dial: {dials:?}");
    assert!(log.lines_with(REPLACED).is_empty(), "no close");
    wait_marker(&mut shell, "after");

    shell.type_bytes(DETACH);
    assert_eq!(
        shell.wait_exit(PTY_BOUND).and_then(|status| status.code()),
        Some(0),
        "the detach exits with 0"
    );
    let stopped = fixture
        .controller_run(0, &["terminal", "stop", &prefix, "held"])
        .await;
    assert_eq!(stopped.code, 0, "the stop: {}", stopped.stderr);
}

/// Type a line that prints a marker, and wait until the screen shows it.
fn wait_marker(client: &mut PtyClient, tag: &str) {
    client.type_bytes(format!("echo {tag}-$((6*7))\r").as_bytes());
    assert!(
        client.wait_text(&format!("{tag}-42"), PTY_BOUND),
        "the shell must answer: {}",
        client.screen_text()
    );
}
