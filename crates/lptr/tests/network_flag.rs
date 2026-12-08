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

/// The cases of `--network` with a Tailcat network.
///
/// Each case starts the test relay server of the test process. Each
/// Tailcat profile runs its node inside the test process. No case
/// reaches a public relay server.
#[cfg(feature = "net-tailcat")]
mod tailcat {
    use super::{DIALED, Fixture, LogSink};
    use crate::common::services::Output;
    use crate::common::tailcat::{OWN_RELAY_HOST, TestRelay};
    use lptr_transport::tailcat::{set_test_map_url, set_test_relay_region};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    /// The name of the Tailcat network of each Service.
    const NETWORK: &str = "cat";

    /// The bound of the exchange of the tokens and of the peer lists.
    const EXCHANGE_WAIT: Duration = Duration::from_secs(60);

    /// The log line of each candidate of a walk.
    const CANDIDATE: &str = "dial candidate";

    /// Run one async case body on a runtime of its own, with the test
    /// relay server.
    fn run_case<Fut: std::future::Future<Output = ()>>(body: impl FnOnce() -> Fut) {
        let relay = TestRelay::start();
        set_test_relay_region(relay.region());
        set_test_map_url(relay.map_url());
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("the runtime must build")
            .block_on(body());
        drop(relay);
    }

    /// The arguments that add the Tailcat network.
    fn add_args() -> [&'static str; 7] {
        [
            "network",
            "add",
            "tailcat",
            "--name",
            NETWORK,
            "--relay",
            OWN_RELAY_HOST,
        ]
    }

    /// Assert that a command passed.
    fn passed(what: &str, output: &Output) {
        assert_eq!(output.code, 0, "{what}: {}", output.stderr);
    }

    /// The Tailcat profile folder of a data folder.
    fn profile_dir(data_dir: &Path) -> PathBuf {
        let folders: Vec<PathBuf> = std::fs::read_dir(data_dir.join("net"))
            .expect("the net folder must exist")
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.is_dir())
            .collect();
        assert_eq!(folders.len(), 1, "one profile folder: {folders:?}");
        folders.into_iter().next().expect("one profile folder")
    }

    /// The profile ID of a profile folder: the name of the folder.
    fn profile_id(dir: &Path) -> String {
        dir.file_name()
            .and_then(|name| name.to_str())
            .expect("the folder has a name")
            .to_string()
    }

    /// Whether a JSON value holds a `name` field anywhere.
    fn names_a_peer(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Object(map) => map
                .iter()
                .any(|(key, value)| (key == "name" && value.is_string()) || names_a_peer(value)),
            serde_json::Value::Array(items) => items.iter().any(names_a_peer),
            _ => false,
        }
    }

    /// Wait until both Services hold the peer file of the other, and the
    /// node of each lists a peer. The answer is false at the bound.
    async fn tokens_in_use(fixture: &Fixture) -> bool {
        let deadline = Instant::now() + EXCHANGE_WAIT;
        let (controller, target) = (&fixture.controllers[0], &fixture.target);
        loop {
            let files = lptr_daemon::network::tailcat::load_peer(
                &profile_dir(controller.dir()),
                &target.device_id(),
            )
            .is_some()
                && lptr_daemon::network::tailcat::load_peer(
                    &profile_dir(target.dir()),
                    &controller.device_id(),
                )
                .is_some();
            if files {
                let lists = [
                    fixture
                        .controller_run(0, &["network", "peers", NETWORK, "--json"])
                        .await,
                    fixture
                        .target_run(&["network", "peers", NETWORK, "--json"])
                        .await,
                ];
                if lists.iter().all(|list| {
                    list.code == 0
                        && serde_json::from_slice::<serde_json::Value>(&list.stdout)
                            .is_ok_and(|value| names_a_peer(&value))
                }) {
                    return true;
                }
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// The dial lines of the Controller toward the Target.
    fn dials_of_target(log: &LogSink, fixture: &Fixture) -> Vec<String> {
        let needle = format!("{DIALED} (peer {}, ", fixture.target.short_id());
        log.lines_with(&needle)
    }

    /// The candidate lines of the Controller toward the Target.
    fn candidates_of_target(log: &LogSink, fixture: &Fixture) -> Vec<String> {
        let needle = format!("{CANDIDATE} (peer {}, ", fixture.target.short_id());
        log.lines_with(&needle)
    }

    /// `--network` of the Tailcat network keeps its candidate only.
    ///
    /// Both Services hold a Local Path and the token of the other. A
    /// ping over Local opens a Session. `point ping --network cat`
    /// passes. Its walk tries one candidate: the Tailcat one. Its dial
    /// line names the Tailcat profile, and the new Session runs on it.
    ///
    /// `point ping` has no JSON form. The test reads the network of the
    /// Path from the dial line and from the Session.
    ///
    /// Falsification: let `filter_candidates` keep a candidate of
    /// another network. The Local candidate then comes first, the dial
    /// goes over Local, and the network assertion goes RED.
    #[test]
    fn lan_tailcat_a_tailcat_network_keeps_the_tailcat_candidate_only() {
        run_case(|| async {
            let log = LogSink::install_with("info,lptr_daemon=debug");
            let fixture = Fixture::start(1).await;
            let prefix = fixture.target_prefix();
            passed(
                "the ping over Local",
                &fixture.controller_run(0, &["point", "ping", &prefix]).await,
            );
            passed(
                "the add of the Controller",
                &fixture.controller_run(0, &add_args()).await,
            );
            passed(
                "the add of the Target",
                &fixture.target_run(&add_args()).await,
            );
            assert!(tokens_in_use(&fixture).await, "both nodes use the tokens");
            let network = profile_id(&profile_dir(fixture.controllers[0].dir()));
            let (dials, candidates) = (
                dials_of_target(&log, &fixture),
                candidates_of_target(&log, &fixture),
            );
            assert_eq!(dials.len(), 1, "one dial over Local: {dials:?}");
            assert!(dials[0].contains("network local)"), "{dials:?}");

            let pinged = fixture
                .controller_run(0, &["point", "ping", "--network", NETWORK, &prefix])
                .await;
            passed("the ping on the Tailcat network", &pinged);
            let dials = dials_of_target(&log, &fixture);
            assert_eq!(dials.len(), 2, "one new dial: {dials:?}");
            assert!(
                dials[1].contains(&format!("network {network})")),
                "the dial names the Tailcat profile: {dials:?}"
            );
            let walk = candidates_of_target(&log, &fixture).split_off(candidates.len());
            assert_eq!(walk.len(), 1, "one candidate: {walk:?}");
            assert!(
                walk[0].contains("source tailcat,")
                    && walk[0].contains(&format!("network {network})")),
                "the Tailcat candidate: {walk:?}"
            );
            let target = fixture.target.device_id();
            let table = fixture.controllers[0]
                .daemon()
                .sessions()
                .lock()
                .expect("the session table lock");
            let session = table.get(&target).expect("the Session of the ping");
            assert_eq!(session.connected_profile(), Some(network.as_str()));
        });
    }

    /// `--network` of a Tailcat network with no token fails with no
    /// path.
    ///
    /// Only the Controller has a Tailcat profile, so it holds no token
    /// of the Target. The Target is reachable over Local. The node start
    /// of the Controller dials the Target one time over Local, for the
    /// new offer. The Session of that dial opens the path exchange, and
    /// the Target answers with no offer. The ping comes after the end of
    /// that exchange.
    /// `point ping --network cat` exits 1 with the no-path message. The
    /// ping adds no dial and no Local candidate to the log of the
    /// Controller. It closes the Local Session, and no Session opens.
    ///
    /// Falsification: let a named walk with no candidate fall back to
    /// every candidate in `dial_session_on`. The ping then passes over
    /// Local, and the exit assertion goes RED.
    #[test]
    fn lan_tailcat_a_tailcat_network_with_no_token_fails_with_no_path() {
        run_case(|| async {
            let log = LogSink::install_with("info,lptr_daemon=debug");
            let fixture = Fixture::start(1).await;
            let prefix = fixture.target_prefix();
            passed(
                "the add of the Controller",
                &fixture.controller_run(0, &add_args()).await,
            );
            let ready = Instant::now() + EXCHANGE_WAIT;
            while dials_of_target(&log, &fixture).is_empty() && Instant::now() < ready {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            let offer_dials = dials_of_target(&log, &fixture);
            assert_eq!(
                offer_dials.len(),
                1,
                "the dial of the offer: {offer_dials:?}"
            );
            assert!(offer_dials[0].contains("network local)"), "{offer_dials:?}");
            // The Session of that dial opens the path exchange. The Target
            // has no Tailcat profile, so its answer holds no offer. The ping
            // comes after the end of that exchange.
            let no_offer = format!(
                "the peer {} answered with no offer of this network",
                fixture.target.short_id()
            );
            let ended = Instant::now() + EXCHANGE_WAIT;
            while log.lines_with(&no_offer).is_empty() && Instant::now() < ended {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            assert!(
                !log.lines_with(&no_offer).is_empty(),
                "the exchange of the Session start ends with no offer"
            );
            let before = candidates_of_target(&log, &fixture).len();

            let pinged = fixture
                .controller_run(0, &["point", "ping", "--network", NETWORK, &prefix])
                .await;
            assert_eq!(pinged.code, 1, "no path: {}", pinged.stderr);
            assert!(
                pinged
                    .stderr
                    .contains(&format!("no path to the Point on the network {NETWORK}")),
                "the message names the network: {}",
                pinged.stderr
            );
            assert!(
                pinged.stderr.contains("Networks with a path: local"),
                "the message lists local: {}",
                pinged.stderr
            );
            let dials = dials_of_target(&log, &fixture);
            assert_eq!(dials, offer_dials, "the ping adds no dial");
            let local: Vec<String> = candidates_of_target(&log, &fixture)
                .split_off(before)
                .into_iter()
                .filter(|line| line.contains("source local,"))
                .collect();
            assert_eq!(local, Vec::<String>::new(), "no Local candidate");
            let target = fixture.target.device_id();
            assert!(
                fixture.controllers[0]
                    .daemon()
                    .sessions()
                    .lock()
                    .expect("the session table lock")
                    .get(&target)
                    .is_none(),
                "no Session at the Controller"
            );
        });
    }
}

/// The name of the Tailcat profile with no stack in these cases.
const CAT: &str = "cat";

/// Add a Tailcat profile with no stack to the Controller.
fn add_tailcat_profile(fixture: &Fixture) {
    fixture.controllers[0]
        .daemon()
        .network_registry()
        .lock()
        .expect("the registry lock")
        .add(
            "cat-id".to_string(),
            NetworkType::Tailcat,
            CAT.to_string(),
            None,
        )
        .expect("the profile must be added");
}

/// Send one request to the Service of `dir` over its socket, and give
/// the error of its final reply. A final reply with no error gives
/// `None`.
fn raw_request(dir: &std::path::Path, cmd: &str, params: Vec<u8>) -> Option<lptr_ipc::IpcError> {
    use std::io::{Read, Write};
    let request = lptr_ipc::encode_frame(&lptr_ipc::ClientMsg::Request {
        v: lptr_ipc::PROTOCOL_VERSION,
        cmd: cmd.to_string(),
        params,
    })
    .expect("the request encodes");
    let mut socket = std::os::unix::net::UnixStream::connect(dir.join("lptr.sock"))
        .expect("the socket of the Service must accept");
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(20)))
        .expect("the read bound");
    socket.write_all(&request).expect("the request goes out");
    socket
        .shutdown(std::net::Shutdown::Write)
        .expect("the write side closes");
    let mut reply = Vec::new();
    socket.read_to_end(&mut reply).expect("the reply comes");
    let mut offset = 0;
    while offset < reply.len() {
        let (message, used) = lptr_ipc::decode_frame::<lptr_ipc::ServerMsg>(&reply[offset..])
            .expect("each frame decodes");
        offset += used;
        if let lptr_ipc::ServerMsg::Final { error, .. } = message {
            return error;
        }
    }
    panic!("the Service must send a final reply");
}

/// A link command over a Tailcat network fails before any dial.
///
/// The Controller holds a Tailcat profile `cat` with no stack.
/// `control request --network cat` and `grant add --network cat` each
/// exit 1. The message names the network and the other networks as the
/// place of a link. Each request over the socket gets the code
/// `network_type_unsupported`. No Session opens at either end.
///
/// Falsification: let `refuse_tailcat_link` give `Ok(())`. The resolve
/// then finds no stack and answers `unknown_network`. The code
/// assertion and the message assertion go RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_a_link_command_refuses_a_tailcat_network() {
    let fixture = Fixture::start(1).await;
    add_tailcat_profile(&fixture);
    let prefix = fixture.target_prefix();
    let refusal = "the network cat is a Tailcat network, and a link does not run over it. \
                   Link the Points over Local, Tailscale, or EasyTier.";

    for command in ["control request", "grant add"] {
        let mut arguments: Vec<&str> = command.split(' ').collect();
        arguments.extend([prefix.as_str(), "--network", CAT]);
        let output = fixture.controller_run(0, &arguments).await;
        assert_eq!(output.code, 1, "{command}: {}", output.stderr);
        assert!(
            output.stderr.contains(refusal),
            "{command} names the other networks: {}",
            output.stderr
        );
    }

    let dir = fixture.controllers[0].dir();
    let control = lptr_ipc::encode_body(&lptr_ipc::ControlRequestParams {
        point: prefix.clone(),
        network: Some(CAT.to_string()),
        peer: Some(prefix.clone()),
    })
    .expect("the params encode");
    let grant = lptr_ipc::encode_body(&lptr_ipc::GrantAddParams {
        point: prefix.clone(),
        network: Some(CAT.to_string()),
        peer: Some(prefix.clone()),
    })
    .expect("the params encode");
    for (cmd, params) in [
        (lptr_ipc::CMD_CONTROL_REQUEST, control),
        (lptr_ipc::CMD_GRANT_ADD, grant),
    ] {
        let dir = dir.to_path_buf();
        let error = tokio::task::spawn_blocking(move || raw_request(&dir, cmd, params))
            .await
            .expect("the request task ends")
            .unwrap_or_else(|| panic!("{cmd} must fail"));
        assert_eq!(error.code, lptr_ipc::ERR_NETWORK_TYPE_UNSUPPORTED, "{cmd}");
        assert_eq!(
            error.args.get("name").map(String::as_str),
            Some(CAT),
            "{cmd}"
        );
    }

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
