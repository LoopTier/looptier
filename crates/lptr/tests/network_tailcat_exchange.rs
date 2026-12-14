#![allow(missing_docs)]
#![cfg(feature = "net-tailcat")]
//! CLI tests of the token exchange of two linked Points.
//!
//! Point A is a Service in the test process. Point B runs as its own
//! `lptr service run` process. A knows the loopback address of B, so the
//! two link over a Local Path with no discovery daemon. Neither Service
//! advertises on the local network.
//!
//! Each test starts the test relay server in the test process. Both
//! Services read its region through the test variable of the test
//! build, so no test reaches a public relay server.

mod common;

use common::log_sink::LogSink;
use common::pty::{PTY_BOUND, PtyClient};
use common::seeded::{Markers, SEEDED_NAME, write_trust};
use common::services::Service;
use common::tailcat::{OWN_RELAY_HOST, TestRelay, peer_names};
use common::threads::named_threads;
use common::{ServiceProcess, detail_field, lptr_cmd, write_identity};
use lptr::i18n::Catalog;
use lptr_daemon::network::hints::HintStore;
use lptr_daemon::network::tailcat::{
    PathStop, PeerFile, load_peer, offer_mark, read_keys, save_region,
};
use lptr_daemon::{StreamEvent, StreamHandle};
use lptr_identity::{DeviceId, DeviceSigner, SoftwareSigner};
use lptr_proto::{PATH_BODY_MAX_BYTES, PATH_NETWORK_TAILCAT, PathMsg, encode_path_msg};
use lptr_secure::{ClientPolicy, DialKind};
use lptr_transport::DEFAULT_PORT;
use lptr_transport::stack::{ConnResult, NetworkStack};
use lptr_transport::tailcat::{
    DIAL_BOUND, NO_PATH_PURPOSE_VAR, TailcatConfig, TailcatNode, TailcatPeer, TailcatRelay,
    client_public_key, new_keys, set_test_force_relay, set_test_map_url, set_test_relay_region,
};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The bound of one CLI command. It holds the join deadline of an add.
const COMMAND_BOUND: Duration = Duration::from_secs(60);

/// The bound of an exchange: both peer files exist inside it.
const EXCHANGE_WAIT: Duration = Duration::from_secs(60);

/// The debug line of A when B answers with no Tailcat offer.
const NO_OFFER_LINE: &str = "answered with no offer of this network";

/// The debug line of A when B closes the path stream with no answer.
const NO_ANSWER_LINE: &str = "the peer gave no answer";

/// The debug line of the gate of B for each path stream that it admits.
const GATE_LINE: &str = "the path stream goes to the path exchange";

/// The text of the warning of B about the blocked discovery daemon.
const BLOCKED_DISCOVERY: &str = "the DNS-SD daemon is not available";

/// The name of the Tailcat network of each Service.
const NETWORK: &str = "cat";

/// The detach key of a terminal session: Ctrl-\ and then d.
const DETACH: &[u8] = b"\x1cd";

/// The log filter of both Services: the lines of the exchange and of
/// the gate are at the `debug` level.
const LOG_FILTER: &str = "info,lptr_daemon=debug";

/// Run one async case body on a runtime of its own.
///
/// The call starts the test relay server. The setter of the test build
/// gives its region to the Service of the test process. The call writes
/// nothing into the environment of the process. B gets the region in
/// the environment of its command.
fn run_case<F, Fut>(body: F)
where
    F: FnOnce(TestRelay) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    run_on(TestRelay::start(), body);
}

/// Run one async case body with a relay map of two regions.
///
/// The setters of the test build give the region and the map address to
/// the Service of the test process.
fn run_public_case<F, Fut>(body: F)
where
    F: FnOnce(TestRelay) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    run_on(TestRelay::start_two_regions(), body);
}

/// Run one async case body on a runtime of its own with `relay`.
fn run_on<F, Fut>(relay: TestRelay, body: F)
where
    F: FnOnce(TestRelay) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    set_test_relay_region(relay.region());
    set_test_map_url(relay.map_url());
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("the runtime must build")
        .block_on(body(relay));
}

/// Two Services that know each other, and the log of the first one.
///
/// The fields drop in this order: B stops before its folder goes.
struct Services {
    /// Point B, its own process.
    b: ServiceProcess,
    /// The data folder of B.
    b_dir: tempfile::TempDir,
    /// The Device of B.
    b_id: DeviceId,
    /// Point A, in the test process.
    a: Service,
    /// The log of A.
    log: LogSink,
    /// The holders of both data folders. The field drops last, after
    /// both Services.
    _holders: NoHolderLeft,
}

/// The end of the session holders of the data folders of one test.
///
/// A `terminal exec` on a Point starts a session holder. The holder
/// outlives the Service of the test. The drop ends each holder of the
/// folders, and then checks that no holder of the folders is left. A
/// holder is a process of the `lptr` binary with the exact holder
/// arguments. No other process gets a signal.
struct NoHolderLeft(Vec<PathBuf>);

impl Drop for NoHolderLeft {
    fn drop(&mut self) {
        for dir in &self.0 {
            common::holders::end_own_holders(dir);
        }
        let left: Vec<i32> = self
            .0
            .iter()
            .flat_map(|dir| common::holders::own_holder_pids(dir))
            .collect();
        if !std::thread::panicking() {
            assert!(left.is_empty(), "no holder of the test is left: {left:?}");
        }
    }
}

/// The arguments of a wrapper process end with the holder text of a data
/// folder. The wrapper stays alive after the cleanup of that folder. The cleanup ends
/// only a process of the `lptr` binary with the exact holder arguments.
///
/// Falsification: let the cleanup select its holders by the end of the
/// command text. It then ends the wrapper, and the test goes RED.
#[test]
fn the_holder_cleanup_leaves_a_wrapper_with_the_holder_text_alive() {
    let dir = tempfile::TempDir::new().expect("the data folder must exist");
    let binary = assert_cmd::cargo::cargo_bin("lptr");
    // The wrapper leads a process group of its own, so the test ends its
    // child too.
    let mut wrapper = std::process::Command::new("sh");
    std::os::unix::process::CommandExt::process_group(&mut wrapper, 0);
    let mut wrapper = wrapper
        .arg("-c")
        .arg("sleep 30; :")
        .arg(&binary)
        .arg("--data-dir")
        .arg(dir.path())
        .arg("holder")
        .spawn()
        .expect("the wrapper must start");
    let pid = i32::try_from(wrapper.id()).expect("the process ID fits");
    let seen = common::holders::wait_until(Duration::from_secs(5), || {
        common::holders::holder_pids(dir.path()).contains(&pid)
    });
    let cleanup = std::panic::catch_unwind(|| drop(NoHolderLeft(vec![dir.path().to_path_buf()])));
    let alive = common::holders::alive(pid);
    common::holders::send_signal(-pid, libc::SIGKILL);
    let _ = wrapper.wait();
    assert!(
        seen,
        "the command text of the wrapper ends with the holder text"
    );
    assert!(cleanup.is_ok(), "the cleanup finds no holder of the folder");
    assert!(alive, "the wrapper stays alive");
}

impl Services {
    /// Start A and B. A controls B, and B holds no grant on A.
    ///
    /// The record of A in B also holds a control link. A command of B
    /// toward A therefore leaves B and meets the gate of A.
    ///
    /// `older` removes the `path` purpose from the stream table of B, as
    /// in a build before the exchange.
    fn start(relay: &TestRelay, older: bool) -> Self {
        Self::start_with_log(relay, older, LOG_FILTER)
    }

    /// Start A and B as [`Services::start`] does, with the log filter
    /// `filter` for both Services.
    fn start_with_log(relay: &TestRelay, older: bool, filter: &str) -> Self {
        Self::start_on(relay, older, filter, Some(1_789_000_000))
    }

    /// Start A and B as [`Services::start`] does, but the record of A in
    /// B holds no control link. Only A controls the other Point.
    fn start_one_way(relay: &TestRelay) -> Self {
        Self::start_on(relay, false, LOG_FILTER, None)
    }

    /// Start A and B. `b_link` is the control link time of the record of
    /// A in B. `None` gives a record with no control link.
    fn start_on(relay: &TestRelay, older: bool, filter: &str, b_link: Option<u64>) -> Self {
        let log = LogSink::install_with(filter);
        let mut a = Service::start();
        a.serve_ipc();
        let b_dir = tempfile::TempDir::new().expect("the data folder of B must exist");
        write_identity(b_dir.path());
        write_trust(
            b_dir.path(),
            &[(
                a.dir(),
                Markers {
                    grant: Some(1_789_000_000),
                    link: b_link,
                },
            )],
        );
        let b = start_b(relay, b_dir.path(), older, filter);
        a.seed_peer_process(b_dir.path(), "b", b.port);
        let b_id = a.seed_peer_record(b_dir.path(), "b");
        let holders = NoHolderLeft(vec![b_dir.path().to_path_buf(), a.dir().to_path_buf()]);
        Self {
            b,
            b_dir,
            b_id,
            a,
            log,
            _holders: holders,
        }
    }

    /// Open one linked Session from A to B. Give the ID of the Session.
    async fn open_session(&self) -> String {
        let request = lptr_daemon::dial_session_by_id(self.a.daemon(), &self.b_id)
            .await
            .expect("the linked dial of A must pass");
        format!("{:?}", request.id())
    }

    /// The ID of the Session of A with B, or nothing.
    fn session_id(&self) -> Option<String> {
        let table = self
            .a
            .daemon()
            .sessions()
            .lock()
            .expect("the session table lock must hold");
        table
            .get(&self.b_id)
            .map(|session| format!("{:?}", session.id()))
    }

    /// The Tailcat profile folder of A.
    fn a_profile(&self) -> PathBuf {
        profile_dir(self.a.dir())
    }

    /// The Tailcat profile folder of B.
    fn b_profile(&self) -> PathBuf {
        profile_dir(self.b_dir.path())
    }

    /// The peer file of A for B.
    fn a_file(&self) -> PathBuf {
        lptr_daemon::network::tailcat::peer_path(&self.a_profile(), &self.b_id)
    }

    /// The peer file of B for A.
    fn b_file(&self) -> PathBuf {
        lptr_daemon::network::tailcat::peer_path(&self.b_profile(), &self.a.device_id())
    }

    /// Wait until both peer files parse. Give both, or nothing at the
    /// bound.
    async fn both_files(&self, bound: Duration) -> Option<(PeerFile, PeerFile)> {
        let deadline = Instant::now() + bound;
        let (a_profile, b_profile) = (self.a_profile(), self.b_profile());
        let a_id = self.a.device_id();
        loop {
            let a_file = lptr_daemon::network::tailcat::peer_path(&a_profile, &self.b_id);
            let b_file = lptr_daemon::network::tailcat::peer_path(&b_profile, &a_id);
            if a_file.exists() && b_file.exists() {
                let a = load_peer(&a_profile, &self.b_id);
                let b = load_peer(&b_profile, &a_id);
                if let (Some(a), Some(b)) = (a, b) {
                    return Some((a, b));
                }
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Wait until the peer file of B holds a mark. Give both peer files
    /// then, or nothing at the bound. B opens an exchange after the start
    /// of its node, so B, the opener, sets its mark.
    async fn b_marked(&self, bound: Duration) -> Option<(PeerFile, PeerFile)> {
        let deadline = Instant::now() + bound;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let files = self.both_files(left).await?;
            if files.1.confirmed_offer().is_some() {
                return Some(files);
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// The count of the open data streams on the Session of A with B.
    fn a_streams(&self) -> usize {
        let table = self
            .a
            .daemon()
            .sessions()
            .lock()
            .expect("the session table lock must hold");
        table
            .get(&self.b_id)
            .map_or(0, |session| session.mux().data_stream_count())
    }

    /// The count of the lines of B that hold `text`.
    fn b_lines_with(&self, text: &str) -> usize {
        self.b
            .captured_stderr()
            .iter()
            .filter(|line| line.contains(text))
            .count()
    }

    /// The lines of A and B at the `warn` and `error` levels.
    ///
    /// The fixture keeps B away from the discovery daemon, and B warns
    /// about that once. The list leaves that line out.
    fn warnings(&self) -> Vec<String> {
        let mut lines = self.log.lines_with(" WARN ");
        lines.extend(self.log.lines_with(" ERROR "));
        lines.extend(
            self.b
                .captured_stderr()
                .into_iter()
                .filter(|line| line.contains(" WARN ") || line.contains(" ERROR "))
                .filter(|line| !line.contains(BLOCKED_DISCOVERY)),
        );
        lines
    }
}

/// Wait until `condition` holds. The answer is false at the bound.
async fn wait_until(bound: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + bound;
    while !condition() {
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    true
}

/// Read the events of a path stream up to its close. Give the message
/// bodies, or nothing at the bound.
async fn read_to_close(stream: &mut StreamHandle) -> Option<Vec<Vec<u8>>> {
    let mut bodies = Vec::new();
    loop {
        match tokio::time::timeout(COMMAND_BOUND, stream.recv()).await {
            Ok(Some(StreamEvent::Data(body))) => bodies.push(body),
            Ok(Some(StreamEvent::Credit(_))) => {}
            Ok(Some(StreamEvent::Closed) | None) => return Some(bodies),
            Err(_) => return None,
        }
    }
}

/// Start B with the region of the test relay server.
fn start_b(relay: &TestRelay, dir: &Path, older: bool, filter: &str) -> ServiceProcess {
    let mut builder = relay.service(dir).env("RUST_LOG", filter);
    if older {
        builder = builder.env(NO_PATH_PURPOSE_VAR, "1");
    }
    builder.start()
}

/// The Tailcat profile folder of one data folder.
///
/// The call reads the folder `net` on the disk and runs no command. A
/// held task can then hold the Service, and the call still answers. Each
/// Service of these tests holds one profile, so `net` holds one folder.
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

/// Run one `lptr` command against a data folder, off the runtime.
async fn lptr(dir: &Path, args: &[&str]) -> std::process::Output {
    let dir = dir.to_path_buf();
    let args: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        lptr_cmd(&dir)
            .env("LC_ALL", "C")
            .args(&args)
            .timeout(COMMAND_BOUND)
            .output()
            .expect("the command must run")
    })
    .await
    .expect("the command task must end")
}

/// Add the Tailcat network on the relay server of the user. The add
/// must pass.
async fn add_tailcat(dir: &Path) {
    add_tailcat_on(dir, OWN_RELAY_HOST).await;
}

/// Add the Tailcat network with the relay source `relay`. The add must
/// pass.
async fn add_tailcat_on(dir: &Path, relay: &str) {
    let output = lptr(
        dir,
        &[
            "network", "add", "tailcat", "--name", NETWORK, "--relay", relay,
        ],
    )
    .await;
    assert!(
        output.status.success(),
        "the add must pass: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The mode bits of one path.
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .expect("the path must exist")
        .permissions()
        .mode()
        & 0o777
}

/// Assert that `file` holds the offer that `other` confirmed.
///
/// The mark of the other side names the token and the client key that
/// the other side sent. This side holds both values. The two values
/// match the mark only when this side holds the token of the other.
fn assert_holds_offer_of(file: &PeerFile, other: &PeerFile, side: &str) {
    let mark = offer_mark(file.peer_token(), file.peer_client_key());
    assert_eq!(
        other.confirmed_offer(),
        Some(mark.as_str()),
        "{side} holds the token and the client key of the other side"
    );
}

/// Assert that the mark of `other`, if any, is true. `file` then holds
/// the token and the client key that `other` sent. Only an opener sets a
/// mark, so an end that was only the Target holds none.
fn assert_mark_is_true(file: &PeerFile, other: &PeerFile, side: &str) {
    if other.confirmed_offer().is_some() {
        assert_holds_offer_of(file, other, side);
    }
}

/// The rows of `point paths --json` of the Service of `dir` for `peer`
/// on the profile `profile`. The command must pass.
async fn profile_rows(dir: &Path, peer: &str, profile: &str) -> Vec<serde_json::Value> {
    let output = lptr(dir, &["point", "paths", peer, "--json"]).await;
    assert!(
        output.status.success(),
        "the path list: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("the path list is JSON");
    value["paths"]
        .as_array()
        .expect("the path list holds an array")
        .iter()
        .filter(|row| row["network"] == profile)
        .cloned()
        .collect()
}

/// The tunnel address of the own node of the Service of `dir`, as
/// `network show --json` prints it.
async fn own_tunnel_address(dir: &Path) -> String {
    let output = lptr(dir, &["network", "show", NETWORK, "--json"]).await;
    assert!(output.status.success(), "the network show must pass");
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("the show is JSON");
    value["address"]
        .as_str()
        .expect("the show holds the tunnel address")
        .to_string()
}

/// Assert that `point paths` of the Service of `dir` holds one row of
/// the profile `profile` for `peer`. The address of the row is
/// `address`, and its port is the service port.
async fn assert_one_tailcat_row(dir: &Path, peer: &str, profile: &str, address: &str) {
    let rows = profile_rows(dir, peer, profile).await;
    assert_eq!(rows.len(), 1, "one row of the Tailcat network: {rows:?}");
    assert_eq!(
        rows[0]["address"], address,
        "the tunnel address of the peer"
    );
    assert_eq!(rows[0]["port"], lptr_transport::DEFAULT_PORT);
}

/// Two linked Points each add a Tailcat network. Each Service then
/// holds the peer file of the other within 60 s. Each file has mode
/// 0600. B opens an exchange after the start of its node, so it holds a
/// mark. Each mark names the values that the other side holds. No log
/// line holds a token or a client key.
///
/// `point paths` of A has no row of the Tailcat network while A holds
/// no token of B. After the exchange, `point paths` of each Service
/// holds one row of its Tailcat network. The address of that row is
/// the tunnel address that the other Service shows for its own node.
///
/// Falsification: let `Daemon::offer_path` return at once. No Service
/// then opens a path stream, and the wait for the files goes RED. Let
/// `PathsModel::read` give no Tailcat row. The row count goes RED. Let
/// the Service keep its number file in another folder. The check of the
/// data folder then goes RED.
#[test]
fn lan_tailcat_two_linked_points_hold_the_token_of_each_other() {
    run_case(|relay| async move {
        let mut two = Services::start(&relay, false);
        two.open_session().await;

        add_tailcat(two.a.dir()).await;
        let a_net = profile_id(&two.a_profile());
        let (a_full, b_full) = (two.a.device_id().full(), two.b_id.full());
        // B holds no Tailcat network yet, so A holds no token of B.
        assert!(
            load_peer(&two.a_profile(), &two.b_id).is_none(),
            "A holds no token of B"
        );
        let rows = profile_rows(two.a.dir(), &b_full, &a_net).await;
        assert!(rows.is_empty(), "no row with no token: {rows:?}");
        let clock = Instant::now();
        add_tailcat(two.b_dir.path()).await;
        let (a_file, b_file) = two
            .b_marked(EXCHANGE_WAIT.saturating_sub(clock.elapsed()))
            .await
            .expect("both peer files exist within 60 s");
        assert!(clock.elapsed() <= EXCHANGE_WAIT, "{:?}", clock.elapsed());

        assert_eq!(mode_of(&two.a_file()), 0o600, "the peer file of A");
        assert_eq!(mode_of(&two.b_file()), 0o600, "the peer file of B");
        // Each Service keeps the start value of its numbers in its data
        // folder.
        for dir in [two.a.dir(), two.b_dir.path()] {
            let number = dir.join(lptr_daemon::network::tailcat::NUMBER_FILE);
            assert_eq!(mode_of(&number), 0o600, "the number file of a Service");
        }
        assert_holds_offer_of(&a_file, &b_file, "A");
        assert_mark_is_true(&b_file, &a_file, "B");
        assert_ne!(
            **a_file.peer_token(),
            **b_file.peer_token(),
            "each side holds the token of the other, not its own"
        );
        // The node of A takes B in its peer list after the save.
        let clock = Instant::now();
        let mut names = Vec::new();
        while clock.elapsed() < Duration::from_secs(10) {
            let output = lptr(two.a.dir(), &["network", "peers", NETWORK, "--json"]).await;
            assert!(output.status.success(), "the peer list of A");
            let value: serde_json::Value =
                serde_json::from_slice(&output.stdout).expect("the peer list is JSON");
            names = peer_names(&value);
            if !names.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert_eq!(names, ["b"], "the node of A lists B");

        // The row of each Service names the tunnel address of the other.
        let b_net = profile_id(&two.b_profile());
        let (a_address, b_address) = (
            own_tunnel_address(two.a.dir()).await,
            own_tunnel_address(two.b_dir.path()).await,
        );
        assert_one_tailcat_row(two.a.dir(), &b_full, &a_net, &b_address).await;
        assert_one_tailcat_row(two.b_dir.path(), &a_full, &b_net, &a_address).await;

        let capture = two.b.stop_and_collect();
        let b_log = String::from_utf8_lossy(&capture.stderr).into_owned();
        for file in [&a_file, &b_file] {
            for secret in [file.peer_token().as_str(), file.own_client_key().as_str()] {
                assert!(
                    two.log.lines_with(secret).is_empty(),
                    "the log of A holds no secret"
                );
                assert!(!b_log.contains(secret), "the log of B holds no secret");
            }
        }
    });
}

/// Two Points with the relay source `public` hold the token of each
/// other. The test relay map holds two regions of one server, so each
/// Point can start on either region. Each Point reads the map one time
/// at the start of its node.
///
/// Falsification: let check two of the source `public` take the nodes of
/// the region of the own server only. A Point on the other region is then
/// refused. The wait for the files then goes RED.
#[test]
fn lan_tailcat_two_points_of_the_public_source_hold_the_token_of_each_other() {
    run_public_case(|relay| async move {
        let two = Services::start(&relay, false);
        two.open_session().await;

        add_tailcat_on(two.a.dir(), "public").await;
        add_tailcat_on(two.b_dir.path(), "public").await;
        let (a_file, b_file) = two
            .b_marked(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");
        assert_holds_offer_of(&a_file, &b_file, "A");
        assert_mark_is_true(&b_file, &a_file, "B");
        let regions = [two.a_profile(), two.b_profile()]
            .map(|dir| lptr_daemon::network::tailcat::read_region(&dir));
        assert!(
            regions.iter().all(Option::is_some),
            "each Point saved its region"
        );
        eprintln!("the regions of A and B: {regions:?}");
        assert!(relay.map_fetches() >= 2, "each Point read the map");
    });
}

/// The discover list of a Tailcat network holds each linked Point with
/// a saved token, with its LINK column.
///
/// A and B exchange their tokens over a linked Session. A controls B,
/// and B does not control A. A third Service C adds a Tailcat network
/// too, and holds no link with A. The folder of A also holds a peer file
/// of C. `point discover --network cat` of A lists B only: its Device ID,
/// its tunnel address, the service port, and the LINK value `control`.
/// The text table holds the same row.
///
/// Each node runs and lists the other Point. `control request --network
/// cat` of B and `grant add --network cat` of A each name the tunnel
/// address of the other Point. The node therefore resolves the peer. Each
/// command exits 1. The message names the other networks as the place of
/// a link. Neither command dials, and the Session stays. A network name
/// that no profile has gets the unknown-network error, not the refusal.
///
/// Then the Local Path goes away, and the Session closes. `grant add` of
/// A with no `--network` passes over the Tailcat Path. Each Service then
/// holds both link directions.
///
/// Falsification: drop the link filter of `tailcat_discover` in
/// `lptr-daemon/src/router.rs`. C then shows in the list, and the count
/// goes RED. Let the refusal of `control request` come after the resolve
/// of the peer. The request of B then runs, and its exit code goes RED.
#[test]
fn lan_tailcat_a_tailcat_network_lists_linked_points_with_a_token() {
    run_case(|relay| async move {
        let mut two = Services::start_one_way(&relay);
        // The listener gives A the values of the handshake, so the node
        // of A accepts a dial of B.
        two.a.listen().await;
        two.open_session().await;
        let c_dir = tempfile::TempDir::new().expect("the data folder of C");
        write_identity(c_dir.path());
        let _c = relay.service(c_dir.path()).start();
        add_tailcat(c_dir.path()).await;

        add_tailcat(two.a.dir()).await;
        add_tailcat(two.b_dir.path()).await;
        two.b_marked(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");
        // A peer file of C, with no link of A with C.
        let (c_full, _) = common::seeded::identity_id(c_dir.path());
        let c_id = DeviceId::parse(&c_full).expect("the Device ID of C");
        std::fs::copy(
            two.a_file(),
            lptr_daemon::network::tailcat::peer_path(&two.a_profile(), &c_id),
        )
        .expect("the peer file of C");

        let b_address = own_tunnel_address(two.b_dir.path()).await;
        let output = lptr(
            two.a.dir(),
            &["point", "discover", "--network", NETWORK, "--json"],
        )
        .await;
        assert!(output.status.success(), "the discover must pass");
        let value: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("the list is JSON");
        let points = value["points"].as_array().expect("the list of Points");
        assert_eq!(points.len(), 1, "B only, and not C: {points:?}");
        assert_eq!(points[0]["device_id"], two.b_id.full());
        assert_eq!(points[0]["addrs"], serde_json::json!([b_address]));
        assert_eq!(points[0]["port"], lptr_transport::DEFAULT_PORT);
        assert_eq!(points[0]["link"], "control", "the LINK value of B");

        let output = lptr(two.a.dir(), &["point", "discover", "--network", NETWORK]).await;
        let text = String::from_utf8_lossy(&output.stdout).to_string();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "the header and one row: {text}");
        assert!(lines[0].trim_end().ends_with("LINK"), "{text}");
        assert!(lines[1].starts_with(&two.b_id.short()), "{text}");
        assert!(lines[1].contains(&b_address), "{text}");
        assert!(lines[1].trim_end().ends_with("control"), "{text}");
        assert!(!text.contains(&c_id.short()), "no row of C: {text}");

        // A link command over the live Tailcat network fails.
        assert!(
            node_lists_a_peer(two.a.dir()).await,
            "the node of A lists B"
        );
        assert!(
            node_lists_a_peer(two.b_dir.path()).await,
            "the node of B lists A"
        );
        let (a_full, b_full) = (two.a.device_id().full(), two.b_id.full());
        let a_address = own_tunnel_address(two.a.dir()).await;
        let refusal = "the network cat is a Tailcat network, and a link does not run over it. \
                       Link the Points over Local, Tailscale, or EasyTier.";
        let (a_walks, b_dials) = (
            two.a.daemon().dial_count(),
            two.b_lines_with("session dialed"),
        );
        let session = two.session_id();
        assert!(session.is_some(), "the Session of A with B is open");
        for (dir, args) in [
            (
                two.b_dir.path(),
                [
                    "control",
                    "request",
                    a_address.as_str(),
                    "--network",
                    NETWORK,
                ],
            ),
            (
                two.a.dir(),
                ["grant", "add", b_address.as_str(), "--network", NETWORK],
            ),
        ] {
            let output = lptr(dir, &args).await;
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(1), "{args:?}: {stderr}");
            assert!(
                stderr.contains(refusal),
                "{args:?} names the other networks: {stderr}"
            );
        }
        let output = lptr(
            two.b_dir.path(),
            &["control", "request", &a_address, "--network", "nosuch"],
        )
        .await;
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "the unknown name: {stderr}");
        assert!(
            stderr.contains("unknown network \"nosuch\"") && !stderr.contains(refusal),
            "an unknown name gets the unknown-network error: {stderr}"
        );
        assert_eq!(two.a.daemon().dial_count(), a_walks, "A dialed nothing");
        assert_eq!(
            two.b_lines_with("session dialed"),
            b_dials,
            "B dialed nothing"
        );
        assert_eq!(two.session_id(), session, "the Session stays");

        // A link command with no network passes over the Tailcat Path.
        assert_eq!(
            link_directions(two.b_dir.path(), &a_full),
            (true, false),
            "B holds the grant of A and no link to A"
        );
        let a_closed = || two.log.lines_with("linked session closed").len();
        let b_closed = || two.b_lines_with("linked session closed");
        two.a
            .daemon()
            .discovery_cache()
            .lock()
            .expect("the discovery cache lock")
            .remove(&two.b_id);
        let (a_before, b_before) = (a_closed(), b_closed());
        close_session(&two);
        assert!(
            wait_until(EXCHANGE_WAIT, || a_closed() > a_before
                && b_closed() > b_before)
            .await,
            "both ends remove the Session before the grant"
        );
        let output = lptr(two.a.dir(), &["grant", "add", &b_full]).await;
        assert_eq!(
            output.status.code(),
            Some(0),
            "the grant of A: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            a_session_profile(&two),
            Some(profile_id(&two.a_profile())),
            "the Session of the grant runs over the Tailcat profile of A"
        );
        {
            let store = two
                .a
                .daemon()
                .trust_store()
                .lock()
                .expect("the trust store lock");
            let record = store.get(&two.b_id).expect("the record of B in A");
            assert!(
                record.control_link.is_some() && record.control_grant.is_some(),
                "A holds both link directions with B"
            );
        }
        assert!(
            wait_until(EXCHANGE_WAIT, || link_directions(two.b_dir.path(), &a_full)
                == (true, true))
            .await,
            "B holds both link directions with A"
        );
    });
}

/// Read the link directions of the record of `peer` in the trust file
/// of the data folder `dir`. The first value tells whether the record
/// holds a control grant. The second value tells whether the record
/// holds a control link.
fn link_directions(dir: &Path, peer: &str) -> (bool, bool) {
    let text = std::fs::read_to_string(dir.join("trust.json")).unwrap_or_default();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    value["peers"]
        .as_array()
        .and_then(|peers| peers.iter().find(|record| record["device_id"] == peer))
        .map_or((false, false), |record| {
            (
                !record["control_grant"].is_null(),
                !record["control_link"].is_null(),
            )
        })
}

/// Watch the profile folder of A for 2 s after a removal. Give the first
/// thing that came back: the folder, or the slot of the node.
async fn watch_removed(two: &Services, profile: &Path) -> Option<String> {
    let clock = Instant::now();
    while clock.elapsed() < Duration::from_secs(2) {
        if profile.exists() {
            return Some("the profile folder".to_string());
        }
        if let Some(id) = two.a.daemon().tailcat_paths().node_profile_for_test() {
            return Some(format!("the node slot of {id}"));
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    None
}

/// Remove the Tailcat network of A. The removal must pass.
async fn remove_a(two: &Services) {
    let output = lptr(two.a.dir(), &["network", "remove", NETWORK]).await;
    assert!(
        output.status.success(),
        "the removal must pass: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A Target exchange of A stops before its save. `network remove` of A
/// ends, and the exchange then goes on. No folder and no file of the
/// profile come back within 2 s, and the node slot stays empty.
///
/// Falsification: let `write_peer` make each missing folder, and let
/// `PathOffers::take_offer` skip the check of the life of the profile.
/// The save then makes the folder again, and the test goes RED. The check
/// of the life alone does not turn this test RED. `write_peer` never
/// makes the profile folder, so it refuses the write too. The unit test
/// `a_profile_that_ended_takes_no_file` catches a missing check of the
/// life.
#[test]
fn lan_tailcat_a_held_save_writes_nothing_after_the_removal() {
    run_case(|relay| async move {
        let two = Services::start(&relay, false);
        two.open_session().await;
        add_tailcat(two.a.dir()).await;
        let profile = two.a_profile();
        let hold = two
            .a
            .daemon()
            .tailcat_paths()
            .offers()
            .hold_for_test(PathStop::Save);
        add_tailcat(two.b_dir.path()).await;
        assert!(
            wait_until(EXCHANGE_WAIT, || hold.is_reached()).await,
            "the exchange of B with A reaches the save of A"
        );
        let clock = Instant::now();
        remove_a(&two).await;
        assert!(!profile.exists(), "the removal deletes the folder");
        eprintln!("the hold at the save: released after {:?}", clock.elapsed());
        hold.release();
        assert_eq!(
            watch_removed(&two, &profile).await,
            None,
            "nothing comes back"
        );
    });
}

/// The install task of the node of A stops before its first step.
/// `network remove` of A ends, and the task then goes on. The node slot
/// stays empty, and no folder of the profile comes back within 2 s.
///
/// Falsification: let the install task set the node slot. The slot then
/// holds the removed profile, and the test goes RED.
#[test]
fn lan_tailcat_a_held_install_leaves_no_node_after_the_removal() {
    run_case(|relay| async move {
        let two = Services::start(&relay, false);
        let hold = two
            .a
            .daemon()
            .tailcat_paths()
            .offers()
            .hold_for_test(PathStop::Install);
        add_tailcat(two.a.dir()).await;
        assert!(
            wait_until(EXCHANGE_WAIT, || hold.is_reached()).await,
            "the install task of A reaches its stop"
        );
        let profile = two.a_profile();
        let clock = Instant::now();
        remove_a(&two).await;
        eprintln!(
            "the hold at the install: released after {:?}",
            clock.elapsed()
        );
        hold.release();
        assert_eq!(
            watch_removed(&two, &profile).await,
            None,
            "nothing comes back"
        );
    });
}

/// Give A a new token: its key file goes, and `network reconnect` starts
/// its node again.
async fn give_a_new_token(two: &Services) {
    std::fs::remove_file(two.a_profile().join("keys.json")).expect("the key file of A goes");
    let output = lptr(two.a.dir(), &["network", "reconnect", NETWORK]).await;
    assert!(
        output.status.success(),
        "the reconnect must pass: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Wait until B holds a token of A other than `old`. Then wait until A
/// holds the mark of the offer that B holds. Give both answers.
async fn b_holds_a_new_token(two: &Services, old: &PeerFile) -> (bool, bool) {
    let changed = wait_until(EXCHANGE_WAIT, || {
        load_peer(&two.b_profile(), &two.a.device_id())
            .is_some_and(|file| **file.peer_token() != **old.peer_token())
    })
    .await;
    let marked = wait_until(EXCHANGE_WAIT, || {
        let (Some(a_file), Some(b_file)) = (
            load_peer(&two.a_profile(), &two.b_id),
            load_peer(&two.b_profile(), &two.a.device_id()),
        ) else {
            return false;
        };
        a_file.confirmed_offer()
            == Some(offer_mark(b_file.peer_token(), b_file.peer_client_key()).as_str())
    })
    .await;
    (changed, marked)
}

/// Both Points hold the token of each other. The next exchange of A then
/// holds the answer of the gate of B. A gets a new token, and its exchange
/// with B opens. The gate answer of that exchange stops. A gets a second
/// new token. The trigger of that token meets the open exchange. The held
/// open then fails. The end of the failed exchange opens one more
/// exchange, and B holds the newest token of A.
///
/// Falsification: let the end of a failed open drop the wanted mark. B
/// then keeps the first token of A, and the test goes RED.
#[test]
fn lan_tailcat_a_failed_open_keeps_a_new_token_for_one_more_exchange() {
    run_case(|relay| async move {
        let two = Services::start(&relay, false);
        let session = two.open_session().await;
        add_tailcat(two.a.dir()).await;
        add_tailcat(two.b_dir.path()).await;
        let (_, first) = two
            .both_files(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");
        let hold = two
            .a
            .daemon()
            .tailcat_paths()
            .offers()
            .hold_for_test(PathStop::Open);
        let clock = Instant::now();
        give_a_new_token(&two).await;
        assert!(
            wait_until(EXCHANGE_WAIT, || hold.is_reached()).await,
            "the exchange of A holds the answer of the gate of B"
        );
        let reached = clock.elapsed();
        give_a_new_token(&two).await;
        eprintln!(
            "the hold at the open: reached after {reached:?}, failed after {:?}",
            clock.elapsed()
        );
        hold.fail();
        let (changed, marked) = b_holds_a_new_token(&two, &first).await;
        assert!(changed, "B holds the newest token of A");
        assert!(marked, "A holds the mark of the offer that B holds");
        assert_eq!(two.session_id(), Some(session), "no new Session");
    });
}

/// Both Points hold the token of each other. A gets a new token, and its
/// exchange with B opens. The gate answer of that exchange stops. B then
/// starts again, so the Session of the exchange ends. A opens a new
/// Session, and its trigger meets the open exchange. The held exchange
/// then goes on and ends with no save. Its end opens one more exchange on
/// the new Session, and B holds the new token of A.
///
/// Falsification: let the end of an exchange with an open stream drop the
/// wanted mark. B then keeps the first token of A, and the test goes RED.
#[test]
fn lan_tailcat_a_new_session_during_an_exchange_gets_one_more_exchange() {
    run_case(|relay| async move {
        let mut two = Services::start(&relay, false);
        two.open_session().await;
        add_tailcat(two.a.dir()).await;
        add_tailcat(two.b_dir.path()).await;
        let (_, first) = two
            .both_files(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");
        let hold = two
            .a
            .daemon()
            .tailcat_paths()
            .offers()
            .hold_for_test(PathStop::Open);
        let clock = Instant::now();
        give_a_new_token(&two).await;
        assert!(
            wait_until(EXCHANGE_WAIT, || hold.is_reached()).await,
            "the exchange of A holds the answer of the gate of B"
        );
        let reached = clock.elapsed();
        two.b.stop_and_collect();
        two.b = start_b(&relay, two.b_dir.path(), false, LOG_FILTER);
        two.a.seed_peer_process(two.b_dir.path(), "b", two.b.port);
        let second = two.open_session().await;
        eprintln!(
            "the hold at the open: reached after {reached:?}, released after {:?}",
            clock.elapsed()
        );
        hold.release();
        let (changed, marked) = b_holds_a_new_token(&two, &first).await;
        assert!(changed, "B holds the new token of A");
        assert!(marked, "A holds the mark of the offer that B holds");
        assert_eq!(two.session_id(), Some(second), "the new Session stays");
    });
}

/// A holds its exchange with B before its save. A then gets a new token:
/// its key file goes, and `network reconnect` starts its node again. The
/// release ends the held exchange. A then opens one more exchange on the
/// same Session, and B holds the new token of A.
///
/// Falsification: let the end of an exchange of A drop the wanted mark. B
/// then keeps the old token, and the test goes RED.
#[test]
fn lan_tailcat_a_new_token_during_an_exchange_reaches_the_peer() {
    run_case(|relay| async move {
        let two = Services::start(&relay, false);
        let session = two.open_session().await;
        add_tailcat(two.b_dir.path()).await;
        let hold = two
            .a
            .daemon()
            .tailcat_paths()
            .offers()
            .hold_for_test(PathStop::Save);
        add_tailcat(two.a.dir()).await;
        assert!(
            wait_until(EXCHANGE_WAIT, || hold.is_reached()).await,
            "the exchange of A reaches its save"
        );
        let old = load_peer(&two.b_profile(), &two.a.device_id())
            .expect("B saved the first token of A before its answer");
        let clock = Instant::now();
        give_a_new_token(&two).await;
        eprintln!("the hold at the save: released after {:?}", clock.elapsed());
        hold.release();
        let (changed, marked) = b_holds_a_new_token(&two, &old).await;
        assert!(changed, "B holds the new token of A");
        assert!(marked, "A holds the mark of the offer that B holds");
        assert_eq!(two.session_id(), Some(session), "no new Session");
    });
}

/// The exchange runs on the Session that was open before the adds. The
/// Session keeps its ID, and B keeps running. A adds its network first
/// and gets `path_none`. B then opens, so A is only the Target and holds
/// no mark. At its next trigger, a new start of its node, A opens one
/// exchange. That exchange writes only the mark of A, and no further
/// exchange follows.
///
/// Falsification: let the save of a Target write the mark of its own
/// offer. A then holds its mark, opens no exchange at its new node, and
/// the count of the streams goes RED.
#[test]
fn lan_tailcat_the_exchange_runs_on_an_open_session() {
    run_case(|relay| async move {
        let mut two = Services::start(&relay, false);
        let session = two.open_session().await;

        add_tailcat(two.a.dir()).await;
        assert!(
            wait_until(EXCHANGE_WAIT, || !two
                .log
                .lines_with(NO_OFFER_LINE)
                .is_empty())
            .await,
            "A reads the path_none answer of B"
        );
        add_tailcat(two.b_dir.path()).await;
        let (a_file, b_file) = two
            .b_marked(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");
        assert_eq!(a_file.confirmed_offer(), None, "A was only the Target");
        assert_holds_offer_of(&a_file, &b_file, "A");

        assert_eq!(
            two.session_id(),
            Some(session.clone()),
            "the exchange keeps the Session of the start"
        );
        // The child of the start still runs, so B kept its process ID.
        // A runs in the test process.
        assert!(two.b.is_alive(), "B did not restart");

        // A new start of the node of A keeps the token. A holds no mark,
        // so it opens one exchange. B already holds the values of A.
        let streams = two.b_lines_with(GATE_LINE);
        let b_bytes = std::fs::read(two.b_file()).expect("the file of B");
        let output = lptr(two.a.dir(), &["network", "reconnect", NETWORK]).await;
        assert!(output.status.success(), "the reconnect must pass");
        assert!(
            wait_until(EXCHANGE_WAIT, || load_peer(&two.a_profile(), &two.b_id)
                .is_some_and(|file| file.confirmed_offer().is_some()))
            .await,
            "A holds its mark after one exchange"
        );
        let a_after = load_peer(&two.a_profile(), &two.b_id).expect("the file of A");
        assert_eq!(
            **a_after.peer_token(),
            **a_file.peer_token(),
            "A writes only its mark"
        );
        assert_eq!(a_after.peer_client_key(), a_file.peer_client_key());
        assert_eq!(**a_after.own_client_key(), **a_file.own_client_key());
        let b_after = load_peer(&two.b_profile(), &two.a.device_id()).expect("the file of B");
        assert_holds_offer_of(&b_after, &a_after, "B");
        assert!(
            std::fs::read(two.b_file()).expect("the file of B") == b_bytes,
            "B writes nothing"
        );
        assert_eq!(two.b_lines_with(GATE_LINE), streams + 1, "one exchange");
        // The wait proves that nothing more happens. No state marks the
        // end of a trigger that finds the confirmed offer. So no poll can
        // end the wait early.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(
            two.b_lines_with(GATE_LINE),
            streams + 1,
            "no further exchange follows"
        );
        assert_eq!(two.session_id(), Some(session), "the Session stays");
    });
}

/// End the linked Session of A with B, and open a new one from A. No
/// node starts, and no offer changes. A dialed both Sessions, so B
/// replaces its old Session at once. Give the ID of the new Session.
async fn new_session(two: &Services) -> String {
    let old = two.session_id().expect("an open Session");
    let request = two
        .a
        .daemon()
        .session_request(&two.b_id)
        .expect("the admission lock")
        .expect("the open Session");
    two.a
        .daemon()
        .invalidate_session(&request)
        .expect("the Session ends");
    let new = two.open_session().await;
    assert_ne!(new, old, "a new Session");
    new
}

/// B adds its network first and gets `path_none`. A then opens the
/// exchange, so B is only the Target: B holds the values of A and no
/// mark. A new linked Session starts with no node start and no change of
/// an offer. B then opens exactly one exchange, and B holds its mark. The
/// token and the client keys of both peer files stay. One more linked
/// Session opens no exchange.
///
/// The gate of A writes one line for each path stream that B opens. The
/// count of those lines is the count of the exchanges of B.
///
/// Falsification: let the start of a linked Session open no path
/// exchange. B then holds no mark after the new Session, and the test
/// goes RED.
#[test]
fn lan_tailcat_a_new_session_gives_the_mark_to_an_end_that_was_only_the_target() {
    run_case(|relay| async move {
        let two = Services::start(&relay, false);
        two.open_session().await;

        add_tailcat(two.b_dir.path()).await;
        assert!(
            wait_until(EXCHANGE_WAIT, || two.b_lines_with(NO_OFFER_LINE) > 0).await,
            "B reads the path_none answer of A"
        );
        add_tailcat(two.a.dir()).await;
        assert!(
            wait_until(EXCHANGE_WAIT, || load_peer(&two.a_profile(), &two.b_id)
                .is_some_and(|file| file.confirmed_offer().is_some()))
            .await,
            "A, the opener, holds its mark"
        );
        let (a_file, b_file) = two
            .both_files(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");
        assert_holds_offer_of(&b_file, &a_file, "B");
        assert_eq!(b_file.confirmed_offer(), None, "B was only the Target");
        let a_bytes = std::fs::read(two.a_file()).expect("the file of A");

        // The streams of B to A, and the streams of A to B.
        let b_opens = || two.log.lines_with(GATE_LINE).len();
        let a_opens = || two.b_lines_with(GATE_LINE);
        // A reader thread fills the log of B, so a gate line can come after the files.
        assert!(
            wait_until(EXCHANGE_WAIT, || b_opens() >= 1).await,
            "the gate of A logs the stream of B after the add of B"
        );
        assert!(
            wait_until(EXCHANGE_WAIT, || a_opens() >= 1).await,
            "the gate of B logs the stream of A after the add of A"
        );
        let (b_before, a_before) = (b_opens(), a_opens());
        let b_marked = || {
            load_peer(&two.b_profile(), &two.a.device_id())
                .is_some_and(|file| file.confirmed_offer().is_some())
        };
        new_session(&two).await;
        assert!(
            wait_until(EXCHANGE_WAIT, b_marked).await,
            "B holds its mark after the new Session"
        );
        assert!(
            wait_until(EXCHANGE_WAIT, || b_opens() > b_before).await,
            "the gate of A admits the stream of B"
        );
        assert_eq!(b_opens(), b_before + 1, "B opens one exchange");
        assert_eq!(a_opens(), a_before, "A holds its mark and opens none");
        let (a_after, b_after) = two
            .both_files(EXCHANGE_WAIT)
            .await
            .expect("both peer files");
        assert_holds_offer_of(&a_after, &b_after, "A");
        assert_holds_offer_of(&b_after, &a_after, "B");
        for (side, before, after) in [("A", &a_file, &a_after), ("B", &b_file, &b_after)] {
            assert_eq!(
                **after.peer_token(),
                **before.peer_token(),
                "{side} keeps the token of the peer"
            );
            assert_eq!(
                after.peer_client_key(),
                before.peer_client_key(),
                "{side} keeps the client key of the peer"
            );
            assert_eq!(
                **after.own_client_key(),
                **before.own_client_key(),
                "{side} keeps its own client key"
            );
        }
        assert!(
            std::fs::read(two.a_file()).expect("the file of A") == a_bytes,
            "A writes nothing"
        );

        new_session(&two).await;
        // The wait proves that nothing more happens. A trigger that finds
        // the confirmed offer leaves no state, so no poll can end the
        // wait early.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(
            (b_opens(), a_opens()),
            (b_before + 1, a_before),
            "no further exchange follows"
        );
    });
}

/// Only A has a Tailcat network. B answers `path_none`, and A reads it
/// within the wait. A saves nothing. No log holds a warning or an error.
/// The profile of A reads `joined` with no cause, and the Session stays.
///
/// Falsification: let B close the stream with no answer in
/// `PathOffers::answer` when it has no Tailcat profile. A then reads no
/// answer, and the wait for its line goes RED.
/// A second falsification: let the end of the exchange open one more
/// exchange with an unchanged token. A then reads a second answer, and
/// the count goes RED.
#[test]
fn lan_tailcat_a_peer_with_no_tailcat_network_answers_path_none() {
    run_case(|relay| async move {
        let two = Services::start(&relay, false);
        let session = two.open_session().await;

        add_tailcat(two.a.dir()).await;
        assert!(
            wait_until(EXCHANGE_WAIT, || !two
                .log
                .lines_with(NO_OFFER_LINE)
                .is_empty())
            .await,
            "A reads the path_none answer of B"
        );
        // The own offer of A did not change, so the end of the exchange
        // opens no second exchange. The wait proves that nothing happens.
        // No state marks the end of the exchange, so no poll can end it
        // early.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(
            two.log.lines_with(NO_OFFER_LINE).len(),
            1,
            "one exchange only"
        );

        let peers = lptr_daemon::network::tailcat::peers_dir(&two.a_profile());
        assert!(
            std::fs::read_dir(&peers).map_or(true, |mut entries| entries.next().is_none()),
            "A holds no peer file"
        );
        assert!(
            two.b
                .captured_stderr()
                .iter()
                .any(|line| line.contains("the path stream goes to the path exchange")),
            "the offer of A reached the exchange of B"
        );
        assert_eq!(two.warnings(), Vec::<String>::new(), "no warning");
        let show = lptr(two.a.dir(), &["network", "show", NETWORK]).await;
        let text = String::from_utf8_lossy(&show.stdout).into_owned();
        assert_eq!(detail_field(&text, "State").as_deref(), Some("joined"));
        assert_eq!(detail_field(&text, "Cause"), None, "{text}");
        assert_eq!(two.session_id(), Some(session), "the Session stays");
    });
}

/// A peer file that does not parse is deleted at its read. A new
/// Session then writes a good file again within 60 s.
///
/// The Service of the test process keeps its folder only while it runs.
/// B is therefore the Point that stops and holds the broken file.
///
/// Falsification: drop the delete of a broken file in `load_path`. The
/// broken file then stays. B finds no confirmation of A, and no good
/// file comes. The wait goes RED.
#[test]
fn lan_tailcat_a_broken_peer_file_is_deleted_and_written_again() {
    run_case(|relay| async move {
        let mut two = Services::start(&relay, false);
        two.open_session().await;
        add_tailcat(two.a.dir()).await;
        add_tailcat(two.b_dir.path()).await;
        two.both_files(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");

        // The path comes from the list of B, so it needs the running B.
        let b_path = two.b_file();
        two.b.stop_and_collect();
        std::fs::write(&b_path, "{").expect("the broken file must be written");
        two.b = start_b(&relay, two.b_dir.path(), false, LOG_FILTER);
        two.a.seed_peer_process(two.b_dir.path(), "b", two.b.port);
        assert!(two.b.is_alive(), "B starts with the broken file");
        two.open_session().await;

        let (a_file, b_file) = two
            .b_marked(EXCHANGE_WAIT)
            .await
            .expect("B writes a good peer file again within 60 s");
        assert_holds_offer_of(&a_file, &b_file, "A");
        assert_eq!(mode_of(&b_path), 0o600);
        assert!(
            two.b
                .captured_stderr()
                .iter()
                .all(|line| !line.contains(" ERROR ")),
            "B starts with no error"
        );
    });
}

/// B is an older build with no `path` purpose. B closes the path stream
/// of A with no answer. A saves nothing and shows no error. The Session
/// stays, and so does a command stream that was open over the exchange.
/// That stream still carries the output of its command. A ping over the
/// Local Path passes. The log of B names the purpose outside the table.
///
/// Falsification: let B close the Session when a stream names a purpose
/// outside its table. The command stream then ends with the Session,
/// and the test goes RED.
#[test]
fn lan_tailcat_an_older_peer_closes_the_stream_and_nothing_breaks() {
    run_case(|relay| async move {
        let two = Services::start(&relay, true);
        let session = two.open_session().await;

        // A runs a command on B. The command holds its stream until the
        // test makes the file `go`, and it then prints its word.
        let marks = tempfile::TempDir::new().expect("the folder of the marks must exist");
        let started = marks.path().join("started");
        let go = marks.path().join("go");
        let script = format!(
            "touch {s}; i=0; while [ ! -e {g} ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i+1)); done; [ -e {g} ] && echo alive",
            s = started.display(),
            g = go.display()
        );
        let prefix = two.b_id.full()[..12].to_string();
        let dir = two.a.dir().to_path_buf();
        let words = [
            "terminal".to_string(),
            "exec".to_string(),
            prefix.clone(),
            "--".to_string(),
            script,
        ];
        let command = tokio::spawn(async move {
            let args: Vec<&str> = words.iter().map(String::as_str).collect();
            lptr(&dir, &args).await
        });
        assert!(
            wait_until(COMMAND_BOUND, || started.exists() && two.a_streams() >= 1).await,
            "the command of A holds a stream on the Session"
        );

        add_tailcat(two.a.dir()).await;
        assert!(
            wait_until(EXCHANGE_WAIT, || !two
                .log
                .lines_with(NO_ANSWER_LINE)
                .is_empty())
            .await,
            "B closes the path stream of A with no answer"
        );
        assert!(two.a_streams() >= 1, "the command stream stays");
        std::fs::write(&go, b"").expect("the file go must be written");
        let output = command.await.expect("the command task must end");
        assert!(
            output.status.success(),
            "the command ends: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).trim(),
            "alive",
            "the command stream carries the output after the exchange"
        );

        assert!(!two.a_file().exists(), "A saves nothing from an older peer");
        assert_eq!(two.warnings(), Vec::<String>::new(), "no warning");
        let show = lptr(two.a.dir(), &["network", "show", NETWORK]).await;
        let text = String::from_utf8_lossy(&show.stdout).into_owned();
        assert_eq!(detail_field(&text, "State").as_deref(), Some("joined"));
        assert_eq!(detail_field(&text, "Cause"), None, "{text}");

        let ping = lptr(two.a.dir(), &["point", "ping", &prefix]).await;
        assert!(
            ping.status.success(),
            "the ping passes: {}",
            String::from_utf8_lossy(&ping.stderr)
        );
        assert_eq!(two.session_id(), Some(session), "the Session stays");
        assert!(
            two.b
                .captured_stderr()
                .iter()
                .any(|line| line.contains("the purpose is outside the table")),
            "the log of B names the purpose outside the table"
        );
    });
}

/// A controls B, and B holds no grant on A. Both sides still hold the
/// peer file of the other. A command of B toward A gets the grant
/// error.
///
/// Falsification: let the gate ask for a grant on the path stream in
/// `StreamGate::answer`. A then refuses the stream of B, B gets no
/// answer, and the wait for the files goes RED.
#[test]
fn lan_tailcat_a_point_with_no_grant_takes_part_in_the_exchange() {
    run_case(|relay| async move {
        let two = Services::start(&relay, false);
        two.open_session().await;
        add_tailcat(two.a.dir()).await;
        add_tailcat(two.b_dir.path()).await;
        two.both_files(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");

        let english = Catalog::load(&["en".parse().expect("a valid language tag")]);
        let prefix = two.a.device_id().full()[..12].to_string();
        let exec = lptr(
            two.b_dir.path(),
            &["terminal", "exec", &prefix, "--", "true"],
        )
        .await;
        let stderr = String::from_utf8_lossy(&exec.stderr).into_owned();
        assert_eq!(exec.status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains(&english.get("error-no-grant")),
            "the line names the missing grant: {stderr}"
        );
    });
}

/// Three faults each end their path stream at B. They are a body that
/// does not parse, a body over the bound, and a second message. The
/// linked Session stays. A new path stream on it passes the gate of B
/// and carries the answer of B. The log of B names each fault.
///
/// Falsification: let the close of a path stream at B report a
/// violation of the Session. The Session then ends at the first fault,
/// and the test goes RED.
#[test]
fn lan_tailcat_a_broken_path_message_leaves_the_session_open() {
    run_case(|relay| async move {
        let two = Services::start(&relay, false);
        let session = two.open_session().await;
        let none = encode_path_msg(&PathMsg::None {
            network: PATH_NETWORK_TAILCAT.to_string(),
        })
        .expect("path_none encodes")
        .to_vec();
        let faults = [
            ("a body that does not parse", vec![b"{".to_vec()], 0),
            (
                "a body over the bound",
                vec![vec![0u8; PATH_BODY_MAX_BYTES + 1]],
                0,
            ),
            ("a second message", vec![none.clone(), none.clone()], 1),
        ];
        for (what, bodies, answers) in faults {
            let mut stream = two
                .a
                .daemon()
                .open_path_stream_for_test(&two.b_id)
                .await
                .unwrap_or_else(|end| panic!("{what}: B admits the stream: {end:?}"));
            for body in bodies {
                stream
                    .send(body)
                    .await
                    .unwrap_or_else(|e| panic!("{what}: the body leaves A: {e}"));
            }
            let read = read_to_close(&mut stream)
                .await
                .unwrap_or_else(|| panic!("{what}: B closes the stream"));
            assert_eq!(read.len(), answers, "{what}: the answers of B");

            // A new stream on the same Session passes the gate of B and
            // carries a whole answer.
            let mut probe = two
                .a
                .daemon()
                .open_path_stream_for_test(&two.b_id)
                .await
                .unwrap_or_else(|end| panic!("{what}: the Session takes a new stream: {end:?}"));
            probe
                .send(none.clone())
                .await
                .unwrap_or_else(|e| panic!("{what}: the probe leaves A: {e}"));
            let answer = tokio::time::timeout(COMMAND_BOUND, probe.recv()).await;
            let Ok(Some(StreamEvent::Data(body))) = &answer else {
                panic!("{what}: B answers the probe: {answer:?}");
            };
            assert_eq!(
                lptr_proto::decode_path_msg(body),
                Ok(PathMsg::None {
                    network: PATH_NETWORK_TAILCAT.to_string()
                }),
                "{what}: the answer of B"
            );
            probe.close().await;
            assert_eq!(
                two.session_id(),
                Some(session.clone()),
                "{what}: the Session stays"
            );
        }
        assert!(
            wait_until(COMMAND_BOUND, || {
                two.b_lines_with("message_form") >= 2 && two.b_lines_with("broke its order") >= 3
            })
            .await,
            "the log of B names each fault"
        );
    });
}

/// Wait until the node of the Service of `dir` lists a peer. The answer
/// is false at the bound.
async fn node_lists_a_peer(dir: &Path) -> bool {
    let deadline = Instant::now() + EXCHANGE_WAIT;
    loop {
        let output = lptr(dir, &["network", "peers", NETWORK, "--json"]).await;
        if output.status.success()
            && serde_json::from_slice::<serde_json::Value>(&output.stdout)
                .is_ok_and(|value| !peer_names(&value).is_empty())
        {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// End the open linked Session of A with B. No new Session opens.
fn close_session(two: &Services) {
    let request = two
        .a
        .daemon()
        .session_request(&two.b_id)
        .expect("the admission lock")
        .expect("an open Session");
    two.a
        .daemon()
        .invalidate_session(&request)
        .expect("the Session ends");
}

/// Whether no task of A holds the dial gate of B.
///
/// A dial walk counts in `dial_count` after the take of the gate. The
/// task of the walk holds the gate to the end of the walk. A free gate
/// after a higher count therefore marks the end of that walk.
fn dial_gate_is_free(two: &Services) -> bool {
    two.a.daemon().dial_gate(&two.b_id).try_lock().is_ok()
}

/// The profile ID of a Tailcat profile folder: the name of the folder.
fn profile_id(dir: &Path) -> String {
    dir.file_name()
        .and_then(|name| name.to_str())
        .expect("the folder has a name")
        .to_string()
}

/// The lines of `lines` that name a dial candidate of the Tailcat
/// source on the network `network`.
fn tailcat_candidates<'a>(lines: &'a [String], network: &str) -> Vec<&'a String> {
    let network = format!("network {network})");
    lines
        .iter()
        .filter(|line| {
            line.contains("dial candidate")
                && line.contains("source tailcat,")
                && line.contains(&network)
        })
        .collect()
}

/// Two linked Points hold the token of each other. The Local Path of A
/// to B goes away, and the open Session closes. B never had a Local
/// Path to A. A `point ping` of B and then of A passes over the Tailcat
/// Path. The Session closes again before the ping of A, so each Service
/// dials once. Each dial line names the Tailcat profile of the dialer,
/// and each dial tries the Tailcat candidate. The new Session of A is a
/// linked Session with B that A dialed over its Tailcat profile. No
/// `paths.json` holds a route of the peer.
///
/// `point ping` has no JSON form. The test reads the network of the Path
/// from the dial line and from the Session of A.
///
/// Falsification: let `walk_plan` give no Tailcat candidate. B then has
/// no candidate, and the ping of B goes RED.
#[test]
fn lan_tailcat_a_ping_passes_with_the_other_path_gone() {
    run_case(|relay| async move {
        let mut two = Services::start(&relay, false);
        // The listener gives A the values of the handshake, so the node
        // of A accepts the dial of B. B knows no address of the listener.
        two.a.listen().await;
        two.open_session().await;
        add_tailcat(two.a.dir()).await;
        add_tailcat(two.b_dir.path()).await;
        two.b_marked(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");
        assert!(
            node_lists_a_peer(two.a.dir()).await,
            "the node of A lists B"
        );
        assert!(
            node_lists_a_peer(two.b_dir.path()).await,
            "the node of B lists A"
        );
        let (a_net, b_net) = (profile_id(&two.a_profile()), profile_id(&two.b_profile()));
        let (a_full, b_full) = (two.a.device_id().full(), two.b_id.full());
        // Each end writes this line after it removes its Session.
        let a_closed = || two.log.lines_with("linked session closed").len();
        let b_closed = || two.b_lines_with("linked session closed");

        // The Local Path goes away, and the open Session closes.
        two.a
            .daemon()
            .discovery_cache()
            .lock()
            .expect("the discovery cache lock")
            .remove(&two.b_id);
        let (a_before, b_before) = (a_closed(), b_closed());
        close_session(&two);
        assert!(
            wait_until(EXCHANGE_WAIT, || a_closed() > a_before
                && b_closed() > b_before)
            .await,
            "both ends remove the Session before the ping of B"
        );

        let pinged = lptr(two.b_dir.path(), &["point", "ping", &a_full]).await;
        assert!(
            pinged.status.success(),
            "the ping of B: {}",
            String::from_utf8_lossy(&pinged.stderr)
        );
        let b_tailcat_line = format!(
            "session dialed (peer {}, network {b_net})",
            two.a.short_id()
        );
        // A reader thread fills the log of B, so the lines can come late.
        assert!(
            wait_until(EXCHANGE_WAIT, || two.b_lines_with(&b_tailcat_line) >= 1
                && !tailcat_candidates(&two.b.captured_stderr(), &b_net).is_empty())
            .await,
            "B logs its dial and its Tailcat candidate"
        );
        let b_dials = two.b_lines_with("session dialed");
        let b_tailcat = two.b_lines_with(&b_tailcat_line);
        assert_eq!((b_dials, b_tailcat), (1, 1), "B dialed once, over Tailcat");
        assert_eq!(
            tailcat_candidates(&two.b.captured_stderr(), &b_net).len(),
            1,
            "B tried the Tailcat candidate"
        );

        let (a_before, b_before) = (a_closed(), b_closed());
        close_session(&two);
        assert!(
            wait_until(EXCHANGE_WAIT, || a_closed() > a_before
                && b_closed() > b_before)
            .await,
            "both ends remove the Session before the ping of A"
        );
        let pinged = lptr(two.a.dir(), &["point", "ping", &b_full]).await;
        assert!(
            pinged.status.success(),
            "the ping of A: {}",
            String::from_utf8_lossy(&pinged.stderr)
        );
        let a_dials = two.log.lines_with("session dialed");
        assert_eq!(a_dials.len(), 2, "the first dial and the ping: {a_dials:?}");
        assert!(
            a_dials[1].contains(&format!("(peer {}, network {a_net})", two.b_id.short())),
            "A dialed over Tailcat: {a_dials:?}"
        );
        assert_eq!(
            tailcat_candidates(&two.log.lines_with("dial candidate"), &a_net).len(),
            1,
            "A tried the Tailcat candidate once"
        );
        {
            let table = two
                .a
                .daemon()
                .sessions()
                .lock()
                .expect("the session table lock must hold");
            let session = table.get(&two.b_id).expect("the Session of the ping");
            assert_eq!(session.mode(), lptr_secure::SessionMode::Linked);
            assert_eq!(session.peer(), &two.b_id, "the handshake proved B");
            assert!(session.is_initiator(), "A dialed the Session");
            assert_eq!(session.connected_profile(), Some(a_net.as_str()));
        }

        for (dir, peer) in [(two.a.dir(), &b_full), (two.b_dir.path(), &a_full)] {
            let hints = HintStore::load(dir);
            let routes = hints.hints_for_device(peer);
            assert!(routes.is_empty(), "no route in paths.json: {routes:?}");
        }
    });
}

/// Two entries of the node of A hold the token of B, so they have one
/// tunnel address. The entry of a third linked Point C comes first in
/// the peer list. That entry holds its own client key. The server of B
/// admits only the key of the entry of B. The Local Path of A to B goes
/// away, and the open Session closes. A `point ping` of A passes over
/// the Tailcat Path. The dial takes the entry of B by its token and its
/// own client key.
///
/// Falsification: let the dial of a Point take the first entry with the
/// tunnel address. The dial of B then uses the client key of C. The
/// server of B refuses it, and the ping goes RED.
#[test]
fn lan_tailcat_a_ping_takes_the_entry_of_the_point_when_two_entries_share_an_address() {
    run_case(|relay| async move {
        let mut two = Services::start(&relay, false);
        two.a.listen().await;
        two.open_session().await;
        add_tailcat(two.a.dir()).await;
        add_tailcat(two.b_dir.path()).await;
        let (a_file, _) = two
            .b_marked(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");
        assert!(
            node_lists_a_peer(two.a.dir()).await,
            "the node of A lists B"
        );
        let (a_net, b_full) = (profile_id(&two.a_profile()), two.b_id.full());

        // C is a linked Point of A whose Device ID sorts before that of
        // B. The peer list of the node then holds the entry of C first.
        // The IDs are random. The ID of B sorts before all 4096 tries in
        // about one run of 4097.
        let c_dir = (0..4096)
            .map(|_| {
                let dir = tempfile::TempDir::new().expect("the data folder of C must exist");
                write_identity(dir.path());
                dir
            })
            .find(|dir| common::seeded::identity_id(dir.path()).0 < b_full)
            .expect("one of 4096 new Device IDs sorts before that of B");
        let c_id = two.a.seed_peer_record(c_dir.path(), "c");
        let mut c_file: serde_json::Value =
            serde_json::from_slice(&std::fs::read(two.a_file()).expect("the peer file of A for B"))
                .expect("the peer file is JSON");
        let (c_key, _) = lptr_transport::tailcat::new_keys().expect("a new client key");
        c_file["own_client_key"] = serde_json::Value::String(c_key.to_string());
        c_file
            .as_object_mut()
            .expect("the peer file is an object")
            .remove("confirmed_offer");
        let c_path = lptr_daemon::network::tailcat::peer_path(&two.a_profile(), &c_id);
        std::fs::write(
            &c_path,
            serde_json::to_vec(&c_file).expect("the peer file of C serializes"),
        )
        .expect("the peer file of C is written");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&c_path, std::fs::Permissions::from_mode(0o600))
            .expect("the peer file of C takes mode 0600");
        let c_loaded = load_peer(&two.a_profile(), &c_id).expect("the peer file of C parses");
        assert!(
            c_loaded.tunnel_address().is_some()
                && c_loaded.tunnel_address() == a_file.tunnel_address(),
            "the entries of B and C have one tunnel address"
        );
        assert!(
            c_loaded.own_client_key() != a_file.own_client_key(),
            "the entries of B and C have two client keys"
        );
        let paths = std::sync::Arc::clone(two.a.daemon().tailcat_paths());
        let applied = tokio::task::spawn_blocking(move || paths.apply_peers())
            .await
            .expect("the peer list task ends");
        assert!(applied, "the node of A takes the entries of B and C");

        let a_closed = || two.log.lines_with("linked session closed").len();
        let b_closed = || two.b_lines_with("linked session closed");
        two.a
            .daemon()
            .discovery_cache()
            .lock()
            .expect("the discovery cache lock")
            .remove(&two.b_id);
        let (a_before, b_before) = (a_closed(), b_closed());
        close_session(&two);
        assert!(
            wait_until(EXCHANGE_WAIT, || a_closed() > a_before
                && b_closed() > b_before)
            .await,
            "both ends remove the Session before the ping of A"
        );

        let pinged = lptr(two.a.dir(), &["point", "ping", &b_full]).await;
        assert_eq!(pinged.status.code(), Some(0), "the ping of A passes");
        assert_eq!(
            a_session_profile(&two),
            Some(a_net),
            "A dialed B over its Tailcat profile"
        );
    });
}

/// The profile of the Session of A with B, or nothing.
fn a_session_profile(two: &Services) -> Option<String> {
    let table = two
        .a
        .daemon()
        .sessions()
        .lock()
        .expect("the session table lock must hold");
    table
        .get(&two.b_id)
        .and_then(|session| session.connected_profile().map(str::to_string))
}

/// The SHA-256 value of the bytes of one file.
fn sha256_of(path: &Path) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(std::fs::read(path).expect("the file must read")).to_vec()
}

/// Two linked Points hold the token of each other. The Local Path of A
/// to B goes away, and the open Session closes. A then runs one command
/// on B and types one line in a terminal session on B. A also copies a
/// file of 1 MiB to B and back. Each step gives the result of a Local
/// Path. The copy back has the SHA-256 value of the file of A. Each dial
/// of A after the close names the Tailcat profile of A. The Session of A
/// uses that profile.
///
/// Falsification: let `walk_plan` give no Tailcat candidate. A then has
/// no Path to B, and the command of A goes RED.
#[test]
fn lan_tailcat_a_terminal_session_and_a_file_copy_work_over_the_tunnel() {
    run_case(|relay| async move {
        let mut two = Services::start(&relay, false);
        // The listener gives A the values of the handshake, so the node
        // of A accepts the dial of B.
        two.a.listen().await;
        two.open_session().await;
        add_tailcat(two.a.dir()).await;
        add_tailcat(two.b_dir.path()).await;
        two.b_marked(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");
        assert!(
            node_lists_a_peer(two.a.dir()).await,
            "the node of A lists B"
        );
        assert!(
            node_lists_a_peer(two.b_dir.path()).await,
            "the node of B lists A"
        );
        let a_net = profile_id(&two.a_profile());
        let prefix = two.b_id.full()[..12].to_string();
        let a_closed = || two.log.lines_with("linked session closed").len();
        let b_closed = || two.b_lines_with("linked session closed");

        // The Local Path goes away, and the open Session closes.
        two.a
            .daemon()
            .discovery_cache()
            .lock()
            .expect("the discovery cache lock")
            .remove(&two.b_id);
        let (a_before, b_before) = (a_closed(), b_closed());
        close_session(&two);
        assert!(
            wait_until(EXCHANGE_WAIT, || a_closed() > a_before
                && b_closed() > b_before)
            .await,
            "both ends remove the Session before the command"
        );
        let dials_before = two.log.lines_with("session dialed").len();
        // The shell of B starts in a folder of the data folder of B. It
        // does not start in the home folder of the user.
        let work = two.b_dir.path().join("work");
        std::fs::create_dir(&work).expect("the work folder of B must exist");
        let work = work.display().to_string();

        // One command. The shell of B computes the word, so only a run of
        // the command on B prints it.
        let exec = lptr(
            two.a.dir(),
            &[
                "terminal",
                "exec",
                &prefix,
                "--cwd",
                &work,
                "--",
                "echo tunnel-$((6*7))",
            ],
        )
        .await;
        assert_eq!(
            exec.status.code(),
            Some(0),
            "the command passes: {}",
            String::from_utf8_lossy(&exec.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&exec.stdout), "tunnel-42\n");
        assert_eq!(
            a_session_profile(&two).as_deref(),
            Some(a_net.as_str()),
            "the command uses the Tailcat Path"
        );

        // One terminal session with one typed line.
        let (dir, target) = (two.a.dir().to_path_buf(), prefix.clone());
        let (seen, screen, exit) = tokio::task::spawn_blocking(move || {
            let mut shell = PtyClient::spawn(
                &dir,
                &[
                    "terminal", "new", &target, "--name", "tunnel", "--cwd", &work, "--shell",
                    "/bin/sh",
                ],
                &[],
                80,
                24,
            );
            shell.type_bytes(b"echo line-$((6*7))\r");
            let seen = shell.wait_text("line-42", COMMAND_BOUND);
            let screen = shell.screen_text();
            shell.type_bytes(DETACH);
            let exit = shell.wait_exit(PTY_BOUND).and_then(|status| status.code());
            (seen, screen, exit)
        })
        .await
        .expect("the terminal task must end");
        assert!(seen, "the shell of B answers the typed line: {screen}");
        assert_eq!(exit, Some(0), "the detach exits with 0: {screen}");
        assert_eq!(
            a_session_profile(&two).as_deref(),
            Some(a_net.as_str()),
            "the terminal session uses the Tailcat Path"
        );

        // A file of 1 MiB to B and back.
        let local = tempfile::TempDir::new().expect("the local folder must exist");
        let (sent, back) = (local.path().join("sent.bin"), local.path().join("back.bin"));
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let bytes: Vec<u8> = (0..(1 << 20))
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state.to_le_bytes()[0]
            })
            .collect();
        std::fs::write(&sent, &bytes).expect("the file must be written");
        let far = two.b_dir.path().join("far.bin");
        let remote = format!("{prefix}:{}", far.display());
        let sent_text = sent.display().to_string();
        let put = lptr(two.a.dir(), &["file", "put", &sent_text, &remote]).await;
        assert_eq!(
            put.status.code(),
            Some(0),
            "the copy to B passes: {}",
            String::from_utf8_lossy(&put.stderr)
        );
        let back_text = back.display().to_string();
        let get = lptr(two.a.dir(), &["file", "get", &remote, &back_text]).await;
        assert_eq!(
            get.status.code(),
            Some(0),
            "the copy back passes: {}",
            String::from_utf8_lossy(&get.stderr)
        );
        assert_eq!(
            std::fs::metadata(&back).map(|meta| meta.len()).ok(),
            Some(1 << 20)
        );
        assert_eq!(sha256_of(&far), sha256_of(&sent), "B holds the same bytes");
        assert_eq!(
            sha256_of(&back),
            sha256_of(&sent),
            "the two SHA-256 values are equal"
        );
        assert_eq!(
            a_session_profile(&two).as_deref(),
            Some(a_net.as_str()),
            "the copy uses the Tailcat Path"
        );

        let dials = two.log.lines_with("session dialed");
        assert!(dials.len() > dials_before, "A dialed B after the close");
        let tailcat = format!("(peer {}, network {a_net})", two.b_id.short());
        assert!(
            dials[dials_before..]
                .iter()
                .all(|line| line.contains(&tailcat)),
            "each dial after the close goes over Tailcat: {dials:?}"
        );
    });
}

/// The name prefix of the threads that read or write the log of a tunnel
/// server.
///
/// The log reader of a route and its sink thread carry these names. The
/// reader ends at the close of its route. The sink ends after it wrote
/// the last line of the reader. A count of zero therefore shows that each
/// line of a closed route is in the log of the process.
const TUNNEL_LOG_PREFIX: &str = "tailcat-log";

/// The texts to search for one secret value: the whole value and its
/// last 24 characters. A part of the value then counts too.
fn needles(value: &str) -> [String; 2] {
    let tail = value
        .char_indices()
        .rev()
        .nth(23)
        .map_or(value, |(at, _)| &value[at..]);
    [value.to_string(), tail.to_string()]
}

/// Two linked Points exchange their tokens, and both Services log at the
/// level `trace`. The Local Path then goes away, and A pings B over the
/// tunnel. The test reads both tokens and the four client keys
/// from the peer files. Each Service runs `network show`, `network
/// peers`, `point paths`, and `status` with `--json`. It also runs
/// `network list`, which has a text form only. No
/// output, no log of A or B, and no `networks.json` holds a value or its
/// end. B stops before the search, so the search reads its whole log.
/// A removes its network before the search. The search of the log of A
/// starts after the end of each log thread of the tunnel of A.
/// The help of `network add tailcat` and `network set` names no token,
/// on stdout and on stderr. No failure message prints a value.
///
/// A then removes B. The next apply of the peer list of A takes the
/// client key of B from its allow list. B still holds the token of
/// A, so its ping knocks at the server of A, which refuses B. The line
/// of the refusal names the client key of B. The ping of B fails, and
/// then the search of the logs runs.
///
/// Falsification: let the save of a peer file log the token of the peer
/// at the level `trace`. The log of a Service then holds the token, and
/// the test goes RED.
#[test]
fn lan_tailcat_no_log_and_no_output_holds_a_token() {
    run_case(|relay| async move {
        let mut two = Services::start_with_log(&relay, false, "trace");
        // The listener gives A the values of the handshake, as in the
        // other tests of the tunnel.
        two.a.listen().await;
        two.open_session().await;
        add_tailcat(two.a.dir()).await;
        add_tailcat(two.b_dir.path()).await;
        let (a_file, b_file) = two
            .b_marked(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");
        assert!(
            node_lists_a_peer(two.a.dir()).await,
            "the node of A lists B"
        );
        assert!(
            node_lists_a_peer(two.b_dir.path()).await,
            "the node of B lists A"
        );
        {
            // The Local Path goes away, and A pings B over the tunnel.
            // The client of A and the server of B then log the keys of
            // the tunnel at the level `trace`.
            let a_closed = || two.log.lines_with("linked session closed").len();
            let b_closed = || two.b_lines_with("linked session closed");
            two.a
                .daemon()
                .discovery_cache()
                .lock()
                .expect("the discovery cache lock")
                .remove(&two.b_id);
            let (a_before, b_before) = (a_closed(), b_closed());
            close_session(&two);
            assert!(
                wait_until(EXCHANGE_WAIT, || a_closed() > a_before
                    && b_closed() > b_before)
                .await,
                "both ends remove the Session before the ping"
            );
            let pinged = lptr(two.a.dir(), &["point", "ping", &two.b_id.full()]).await;
            assert_eq!(pinged.status.code(), Some(0), "the ping of A passes");
            let a_net = profile_id(&two.a_profile());
            assert_eq!(
                a_session_profile(&two).as_deref(),
                Some(a_net.as_str()),
                "the ping uses the Tailcat Path"
            );
        }
        let mut secrets = Vec::new();
        for file in [&a_file, &b_file] {
            secrets.extend(needles(file.peer_token().as_str()));
            secrets.extend(needles(file.peer_client_key()));
            secrets.extend(needles(file.own_client_key().as_str()));
        }
        assert!(
            secrets.iter().all(|value| value.len() >= 24),
            "each value has its full length"
        );
        let holds_a_secret = |text: &str| -> Vec<&String> {
            secrets
                .iter()
                .filter(|value| text.contains(value.as_str()))
                .collect()
        };

        let a_prefix = two.a.device_id().full()[..12].to_string();
        let b_prefix = two.b_id.full()[..12].to_string();
        for (dir, peer) in [(two.a.dir(), &b_prefix), (two.b_dir.path(), &a_prefix)] {
            let commands: [&[&str]; 5] = [
                &["network", "show", NETWORK, "--json"],
                &["network", "peers", NETWORK, "--json"],
                // `network list` has no JSON form, so its text form runs.
                &["network", "list"],
                &["point", "paths", peer, "--json"],
                &["status", "--json"],
            ];
            for args in commands {
                let output = lptr(dir, args).await;
                // The message names the command and its status only. An
                // error text can hold a secret value.
                assert_eq!(output.status.code(), Some(0), "{args:?} passes");
                for stream in [&output.stdout, &output.stderr] {
                    let text = String::from_utf8_lossy(stream);
                    assert!(
                        holds_a_secret(&text).is_empty(),
                        "the output of {args:?} holds no secret value"
                    );
                }
            }
            let networks = std::fs::read_to_string(dir.join("networks.json"))
                .expect("the networks file must read");
            assert!(
                holds_a_secret(&networks).is_empty(),
                "networks.json holds no secret value"
            );
        }

        for args in [
            &["network", "add", "tailcat", "--help"][..],
            &["network", "set", "--help"][..],
        ] {
            let help = lptr(two.a.dir(), args).await;
            assert_eq!(help.status.code(), Some(0), "{args:?} passes");
            let mut text = String::from_utf8_lossy(&help.stdout).to_lowercase();
            text.push_str(&String::from_utf8_lossy(&help.stderr).to_lowercase());
            assert!(!text.is_empty(), "{args:?} prints its help");
            assert!(!text.contains("token"), "{args:?} names no token");
        }

        {
            // A removes B. The next apply of the peer list takes the
            // client key of B from the allow list of A. B still holds the
            // token of A, so its ping knocks at the server of A.
            let b_closed = || two.b_lines_with("linked session closed");
            let b_before = b_closed();
            let removed = lptr(two.a.dir(), &["point", "remove", &two.b_id.full()]).await;
            assert_eq!(
                removed.status.code(),
                Some(0),
                "the removal of B on A passes"
            );
            assert!(
                wait_until(EXCHANGE_WAIT, || b_closed() > b_before).await,
                "B removes its Session with A"
            );
            let paths = std::sync::Arc::clone(two.a.daemon().tailcat_paths());
            let applied = tokio::task::spawn_blocking(move || paths.apply_peers())
                .await
                .expect("the peer list task ends");
            assert!(applied, "the node of A takes the peer list without B");
            let b_net = profile_id(&two.b_profile());
            let b_tries = || tailcat_candidates(&two.b.captured_stderr(), &b_net).len();
            let tried = b_tries();
            let a_full = two.a.device_id().full();
            let pinged = lptr(two.b_dir.path(), &["point", "ping", &a_full]).await;
            assert_ne!(
                pinged.status.code(),
                Some(0),
                "the ping of B fails: A removed B"
            );
            assert!(
                wait_until(EXCHANGE_WAIT, || b_tries() > tried).await,
                "the ping of B tries the Tailcat candidate of A"
            );
        }

        // B stops first, so its capture holds the whole log, also its
        // last lines. The search reads the raw bytes of both streams of B.
        let capture = two.b.stop_and_collect();
        assert!(
            capture.stdout_read_error.is_none() && capture.stderr_read_error.is_none(),
            "the capture of B is complete"
        );
        // A removes its network, so its node closes the log route of its
        // tunnel server. The reader and the sink of the route then end.
        // After that, no line of the tunnel can still reach the log of A.
        let this_pid = i32::try_from(std::process::id()).expect("the process ID fits an i32");
        let log_threads = || named_threads(this_pid, TUNNEL_LOG_PREFIX);
        assert!(
            log_threads() >= 2,
            "the node of A runs the reader and the sink of its log route"
        );
        remove_a(&two).await;
        assert!(
            wait_until(EXCHANGE_WAIT, || log_threads() == 0).await,
            "the log threads of the tunnel of A end"
        );
        let a_log = two.log.lines_with("").join("\n");
        let b_log = String::from_utf8_lossy(&capture.stderr);
        assert!(a_log.contains(" TRACE "), "the log of A holds trace lines");
        assert!(b_log.contains(" TRACE "), "the log of B holds trace lines");
        let holds_bytes = |bytes: &[u8], value: &str| {
            bytes
                .windows(value.len())
                .any(|window| window == value.as_bytes())
        };
        // The messages give counts only, never a value.
        let a_hits = secrets
            .iter()
            .filter(|value| holds_bytes(a_log.as_bytes(), value))
            .count();
        assert_eq!(a_hits, 0, "the log of A holds no secret value");
        let b_hits = secrets
            .iter()
            .filter(|value| {
                holds_bytes(&capture.stderr, value) || holds_bytes(&capture.stdout, value)
            })
            .count();
        assert_eq!(b_hits, 0, "the log of B holds no secret value");
    });
}

/// Two linked Services hold a Local Path and no open Session. B holds a
/// Tailcat profile. A adds its Tailcat network, and no other command
/// runs. The node start of A dials B one time, over Local. The Session of
/// that dial opens the exchange, so both peer files exist within 60 s. A,
/// the opener, holds its mark, and B holds the offer of A.
///
/// The count of the Session requests of A is the count of its dial
/// walks. Each dial that passes writes one dial line.
///
/// The repeat runs with the Local Path gone. A removes and adds its
/// network, so its offer is new again. Its one walk then fails, and no
/// other walk and no dial follow.
///
/// Falsification: let the node start dial no Point. A then opens no
/// Session, no peer file comes, and the wait for the files goes RED.
#[test]
fn lan_tailcat_a_new_offer_dials_the_peer_one_time() {
    run_case(|relay| async move {
        let two = Services::start(&relay, false);
        add_tailcat(two.b_dir.path()).await;
        assert_eq!(two.session_id(), None, "no open Session before the add");
        let walks = two.a.daemon().dial_count();

        add_tailcat(two.a.dir()).await;
        assert!(
            wait_until(EXCHANGE_WAIT, || load_peer(&two.a_profile(), &two.b_id)
                .is_some_and(|file| file.confirmed_offer().is_some()))
            .await,
            "A, the opener, holds its mark within 60 s"
        );
        let (a_file, b_file) = two
            .both_files(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");
        assert_holds_offer_of(&b_file, &a_file, "B");
        assert_mark_is_true(&a_file, &b_file, "A");

        let dialed = format!("session dialed (peer {}, ", two.b_id.short());
        // The dial task writes its line after the admission. The exchange
        // of the Session can save its mark before that line.
        assert!(
            wait_until(EXCHANGE_WAIT, || !two.log.lines_with(&dialed).is_empty()).await,
            "A logs its dial"
        );
        let dials = two.log.lines_with(&dialed);
        assert_eq!(dials.len(), 1, "one dial of A: {dials:?}");
        assert!(dials[0].contains("network local)"), "over Local: {dials:?}");
        assert_eq!(two.a.daemon().dial_count(), walks + 1, "one dial walk of A");
        {
            let table = two
                .a
                .daemon()
                .sessions()
                .lock()
                .expect("the session table lock must hold");
            let session = table.get(&two.b_id).expect("the Session of the dial");
            assert_eq!(session.mode(), lptr_secure::SessionMode::Linked);
            assert!(session.is_initiator(), "A dialed the Session");
        }

        // The repeat: the Local Path goes away, and the Session closes at
        // both ends. A removes and adds its network, so its offer is new.
        // A holds no token of B then, so the walk of A has no candidate.
        two.a
            .daemon()
            .discovery_cache()
            .lock()
            .expect("the discovery cache lock")
            .remove(&two.b_id);
        let a_closed = || two.log.lines_with("linked session closed").len();
        let b_closed = || two.b_lines_with("linked session closed");
        let (a_before, b_before) = (a_closed(), b_closed());
        close_session(&two);
        assert!(
            wait_until(EXCHANGE_WAIT, || a_closed() > a_before
                && b_closed() > b_before)
            .await,
            "both ends remove the Session before the repeat"
        );
        remove_a(&two).await;
        let walks = two.a.daemon().dial_count();
        add_tailcat(two.a.dir()).await;
        assert!(
            wait_until(EXCHANGE_WAIT, || two.a.daemon().dial_count() > walks).await,
            "the new offer starts one dial walk of A"
        );
        // The walk counts after the take of the dial gate of B. The task
        // holds that gate until its walk ends. A free gate therefore marks
        // the end of the failed walk.
        assert!(
            wait_until(EXCHANGE_WAIT, || dial_gate_is_free(&two)).await,
            "the failed walk of A ends"
        );
        // The case reads the dial records after 2 minutes. A walk with no
        // candidate fails at once, and a retry on a short timer comes
        // within 3 s. So the test reads one fixed window of 3 s. The unit
        // test of a failed dial reads one hour on a paused clock.
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert_eq!(
            two.a.daemon().dial_count(),
            walks + 1,
            "one dial walk of A, and no other"
        );
        let dials = two.log.lines_with(&dialed);
        assert_eq!(dials.len(), 1, "the failed walk gives no dial: {dials:?}");
        assert_eq!(
            two.session_id(),
            None,
            "A waits for the next linked Session"
        );
    });
}

/// Two linked Services hold a Local Path and no open Session. Only A
/// adds a Tailcat network. Its node start dials B one time. The Session of
/// that dial opens the exchange, and the exchange stops after the answer
/// of the gate of B. The dial task of A ends while the exchange stops.
/// The exchange then goes on, and B answers `path_none`. B admits one
/// path stream only, and A reads one answer.
///
/// Falsification: let the dial task of the offer ask for the exchange
/// after its dial. The exchange that stops keeps that call as wanted. A
/// `path_none` answer sets no mark, so the end of the exchange opens a
/// second one. The count of the path streams of B then goes RED.
#[test]
fn lan_tailcat_the_dial_for_a_new_offer_opens_no_exchange_of_its_own() {
    run_case(|relay| async move {
        let two = Services::start(&relay, false);
        assert_eq!(two.session_id(), None, "no open Session before the add");
        let hold = two
            .a
            .daemon()
            .tailcat_paths()
            .offers()
            .hold_for_test(PathStop::Open);
        let walks = two.a.daemon().dial_count();

        add_tailcat(two.a.dir()).await;
        assert!(
            wait_until(EXCHANGE_WAIT, || hold.is_reached()).await,
            "the exchange of the Session of the dial holds the answer of the gate of B"
        );
        assert!(
            wait_until(EXCHANGE_WAIT, || two.a.daemon().dial_count() > walks
                && dial_gate_is_free(&two))
            .await,
            "the dial task of A ends while the exchange stops"
        );
        assert_eq!(two.a.daemon().dial_count(), walks + 1, "one dial walk of A");
        hold.release();
        assert!(
            wait_until(EXCHANGE_WAIT, || !two
                .log
                .lines_with(NO_OFFER_LINE)
                .is_empty())
            .await,
            "A reads the path_none answer of B"
        );
        // A reader thread fills the log of B, so its gate line can come late.
        assert!(
            wait_until(EXCHANGE_WAIT, || two.b_lines_with(GATE_LINE) >= 1).await,
            "B admits the path stream of A"
        );
        // No state marks the end of an exchange that gives no mark. The
        // bounded wait of 3 s therefore reads a second exchange.
        let second = wait_until(Duration::from_secs(3), || {
            two.b_lines_with(GATE_LINE) > 1 || two.log.lines_with(NO_OFFER_LINE).len() > 1
        })
        .await;
        assert!(!second, "no second exchange follows");
        assert_eq!(two.b_lines_with(GATE_LINE), 1, "B admits one path stream");
        assert_eq!(
            two.log.lines_with(NO_OFFER_LINE).len(),
            1,
            "A reads one answer"
        );
        assert!(two.session_id().is_some(), "the Session of the dial stays");
        let peers = lptr_daemon::network::tailcat::peers_dir(&two.a_profile());
        assert!(
            std::fs::read_dir(&peers).map_or(true, |mut entries| entries.next().is_none()),
            "A holds no peer file"
        );
    });
}

/// Two linked Services hold no open Session. The Local entry of B in A
/// points at a listener of the test, which never answers. Only A adds a
/// Tailcat network, and its node start dials B for the new offer. That
/// dial connects to the listener and waits in its handshake. It holds
/// the dial gate of B. The entry then points at B again. The test sends
/// a ping of A to B to the router of A, and it polls that call itself.
/// The call stays pending until it waits at the gate, and it does not
/// dial. The test closes the held connection, so the dial for the offer
/// fails and frees the gate. The ping then dials B and passes.
///
/// A caller that waits at the gate holds one more reference to the gate.
/// The test reads that count, so it knows when the ping reached the gate.
///
/// Falsification: let the dial for the offer run outside the dial gate.
/// The gate of B is then free during the held handshake, and the check
/// of the hold goes RED. Let the ping take no dial gate. The ping then
/// dials B and ends during the hold, and the pending check goes RED.
#[test]
fn lan_tailcat_a_ping_waits_at_the_gate_while_the_dial_for_an_offer_holds_it() {
    run_case(|relay| async move {
        let two = Services::start(&relay, false);
        assert_eq!(two.session_id(), None, "no open Session before the add");
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("the listener of the test binds");
        let held_port = listener
            .local_addr()
            .expect("the listener has an address")
            .port();
        let point_at = |port: u16| {
            let mut cache = two
                .a
                .daemon()
                .discovery_cache()
                .lock()
                .expect("the discovery cache lock");
            let mut point = cache
                .get(&two.b_id)
                .expect("A holds a Local entry of B")
                .clone();
            point.port = port;
            cache.insert(point);
        };
        point_at(held_port);
        let walks = two.a.daemon().dial_count();

        add_tailcat(two.a.dir()).await;
        let (held, _) = tokio::time::timeout(EXCHANGE_WAIT, listener.accept())
            .await
            .expect("the dial for the offer reaches the listener within 60 s")
            .expect("the listener takes the connection");
        assert_eq!(two.a.daemon().dial_count(), walks + 1, "one dial walk of A");
        assert!(
            !dial_gate_is_free(&two),
            "the dial for the offer holds the dial gate of B"
        );

        point_at(two.b.port);
        let gate = two.a.daemon().dial_gate(&two.b_id);
        let holders = std::sync::Arc::strong_count(&gate);
        let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
            point: two.b_id.full(),
            network: None,
        })
        .expect("the params of the ping encode");
        let mut ping = std::pin::pin!(lptr_daemon::router::route(
            two.a.daemon(),
            lptr_ipc::CMD_PING,
            &params
        ));
        // The test polls the ping until it waits at the gate. The ping must
        // stay pending for each poll. A ping beside the gate dials B and
        // ends within a few seconds.
        let deadline = Instant::now() + EXCHANGE_WAIT;
        while std::sync::Arc::strong_count(&gate) == holders && Instant::now() < deadline {
            let polled = tokio::time::timeout(Duration::from_millis(100), ping.as_mut()).await;
            assert!(
                polled.is_err(),
                "the ping is pending while the dial for the offer holds the gate"
            );
        }
        assert_eq!(
            std::sync::Arc::strong_count(&gate),
            holders + 1,
            "the ping waits at the dial gate of B"
        );
        drop(gate);
        let polled = tokio::time::timeout(Duration::ZERO, ping.as_mut()).await;
        assert!(
            polled.is_err(),
            "the ping is pending at the gate before the release"
        );
        assert_eq!(
            two.a.daemon().dial_count(),
            walks + 1,
            "the ping does not dial while the gate holds it"
        );
        assert_eq!(two.session_id(), None, "no Session opens during the hold");

        drop(held);
        let reply = tokio::time::timeout(COMMAND_BOUND, ping)
            .await
            .expect("the ping ends within 60 s after the release");
        let lptr_ipc::ServerMsg::Final { ok, error, .. } = reply else {
            panic!("the ping gives a final reply");
        };
        assert!(
            ok,
            "the ping of A passes after the dial for the offer: {:?}",
            error.map(|error| error.code)
        );
        assert_eq!(
            two.a.daemon().dial_count(),
            walks + 2,
            "the ping dials after the dial for the offer"
        );
        assert!(
            two.session_id().is_some(),
            "the Session of the ping is open"
        );
    });
}

/// Two linked Points hold the token of each other, and a Tailcat Path is
/// their only Path. B of this fixture is the Point with the new token.
/// B runs in its own process, so it can start again.
///
/// B stops, its key file goes, and B starts from its saved profile with
/// new keys. Its node start dials A one time, over Tailcat, with the
/// saved token of A. The Session of that dial sends the new offer of B.
/// A holds the new token within 60 s. A runs no walk and no command
/// before that. The ping of A to B then passes.
///
/// Falsification: let the node start dial no Point. B then opens no
/// Session, and the wait for the new token goes RED.
#[test]
fn lan_tailcat_a_new_token_reaches_the_peer_over_the_tunnel() {
    run_case(|relay| async move {
        let mut two = Services::start(&relay, false);
        // The listener gives A the values of the handshake, so the node
        // of A accepts the dial of B. B knows no address of the listener.
        two.a.listen().await;
        two.open_session().await;
        add_tailcat(two.a.dir()).await;
        add_tailcat(two.b_dir.path()).await;
        two.b_marked(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");
        // The node of A takes the client key of B after the save, in a
        // task of its own. The node of A then admits the dial of B.
        assert!(
            node_lists_a_peer(two.a.dir()).await,
            "the node of A lists B"
        );
        let (b_profile, b_net) = (two.b_profile(), profile_id(&two.b_profile()));
        let a_closed = || two.log.lines_with("linked session closed").len();
        let b_closed = || two.b_lines_with("linked session closed");

        // The Local Path goes away, and the open Session closes.
        two.a
            .daemon()
            .discovery_cache()
            .lock()
            .expect("the discovery cache lock")
            .remove(&two.b_id);
        let (a_before, b_before) = (a_closed(), b_closed());
        close_session(&two);
        assert!(
            wait_until(EXCHANGE_WAIT, || a_closed() > a_before
                && b_closed() > b_before)
            .await,
            "both ends remove the Session before the stop of B"
        );

        // Step 1: the token of B that A holds, and the token of A that B
        // holds.
        let old = load_peer(&two.a_profile(), &two.b_id).expect("A holds a token of B");
        let saved = load_peer(&b_profile, &two.a.device_id()).expect("B holds a token of A");

        // Step 2: B starts with new keys, so its token is new.
        two.b.stop_and_collect();
        std::fs::remove_file(b_profile.join("keys.json")).expect("the key file of B goes");
        let walks = two.a.daemon().dial_count();
        two.b = start_b(&relay, two.b_dir.path(), false, LOG_FILTER);

        // Step 3: A holds the new token of B, and B marks the new offer.
        assert!(
            wait_until(EXCHANGE_WAIT, || load_peer(&two.a_profile(), &two.b_id)
                .is_some_and(|file| **file.peer_token() != **old.peer_token()))
            .await,
            "A holds the new token of B within 60 s"
        );
        two.b_marked(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");
        assert!(
            wait_until(EXCHANGE_WAIT, || load_peer(&b_profile, &two.a.device_id())
                .and_then(|file| file.confirmed_offer().map(str::to_string))
                == load_peer(&two.a_profile(), &two.b_id).map(|file| offer_mark(
                    file.peer_token(),
                    file.peer_client_key()
                )))
            .await,
            "B marks the new offer that A holds"
        );
        let b_file = load_peer(&b_profile, &two.a.device_id()).expect("the peer file of B");
        // The assertion prints no token.
        assert!(
            **b_file.peer_token() == **saved.peer_token(),
            "B dialed with the saved token of A"
        );
        assert_eq!(two.a.daemon().dial_count(), walks, "A ran no walk");

        // B dialed A one time, over Tailcat, and no other network helped.
        let b_line = format!(
            "session dialed (peer {}, network {b_net})",
            two.a.short_id()
        );
        assert!(
            wait_until(EXCHANGE_WAIT, || two.b_lines_with(&b_line) >= 1).await,
            "B logs its dial over Tailcat"
        );
        let b_dials = two.b_lines_with("session dialed");
        assert_eq!(
            (b_dials, two.b_lines_with(&b_line)),
            (1, 1),
            "one dial of B"
        );
        let b_lines = two.b.captured_stderr();
        let candidates = b_lines
            .iter()
            .filter(|line| line.contains("dial candidate"));
        assert_eq!(
            (
                candidates.count(),
                tailcat_candidates(&b_lines, &b_net).len()
            ),
            (1, 1),
            "the one candidate of B is the Tailcat candidate"
        );

        // Step 4: the ping of A to the new B passes.
        let pinged = lptr(two.a.dir(), &["point", "ping", &two.b_id.full()]).await;
        assert!(
            pinged.status.success(),
            "the ping of A: {}",
            String::from_utf8_lossy(&pinged.stderr)
        );
    });
}

/// The wait for a row change of `network peers`: two path reads of 5 s.
const ROW_WAIT: Duration = Duration::from_secs(10);

/// The JSON rows of `network peers cat --json` on the Service of `dir`.
async fn peer_rows(dir: &Path) -> Vec<serde_json::Value> {
    let output = lptr(dir, &["network", "peers", NETWORK, "--json"]).await;
    assert!(
        output.status.success(),
        "the peers command must pass: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("the peers output is JSON");
    value["peers"].as_array().cloned().unwrap_or_default()
}

/// The one JSON row of the Service of `dir`.
async fn only_row(dir: &Path) -> serde_json::Value {
    let rows = peer_rows(dir).await;
    assert_eq!(rows.len(), 1, "one row: {rows:?}");
    rows[0].clone()
}

/// The cells of the table row of `address` after the ADDRESS cell, on
/// the Service of `dir`. The first cells of the row are `name` and
/// `address`.
async fn table_tail(dir: &Path, name: &str, address: &str) -> Vec<String> {
    let output = lptr(dir, &["network", "peers", NETWORK]).await;
    let text = String::from_utf8_lossy(&output.stdout).to_string();
    assert!(output.status.success(), "the peers table: {text}");
    let lines: Vec<&str> = text.lines().collect();
    let header = lines
        .iter()
        .find(|line| line.starts_with("NAME"))
        .unwrap_or_else(|| panic!("the header row: {text}"));
    let heads: Vec<&str> = header.split_whitespace().collect();
    assert_eq!(
        heads,
        ["NAME", "ADDRESS", "PRESENCE", "PATH", "LATENCY"],
        "{text}"
    );
    let row = lines
        .iter()
        .find(|line| line.contains(address))
        .unwrap_or_else(|| panic!("the row of {address}: {text}"));
    let (head, tail) = row
        .split_once(address)
        .unwrap_or_else(|| panic!("the address cell: {text}"));
    assert_eq!(head.trim(), name, "the NAME cell: {text}");
    tail.split_whitespace().map(str::to_string).collect()
}

/// Whether the one row of the Service of `dir` reads `presence` and
/// `path`, and the relay `relay`.
async fn row_reads(dir: &Path, presence: &str, path: &str, relay: Option<&str>) -> bool {
    let rows = peer_rows(dir).await;
    rows.len() == 1
        && rows[0]["presence"] == presence
        && rows[0]["path"] == path
        && rows[0]["relay"].as_str() == relay
}

/// Wait until the one row of the Service of `dir` reads `presence`,
/// `path`, and `relay`. Give whether it did inside `bound`.
async fn wait_row(
    dir: &Path,
    bound: Duration,
    presence: &str,
    path: &str,
    relay: Option<&str>,
) -> bool {
    let deadline = Instant::now() + bound;
    loop {
        if row_reads(dir, presence, path, relay).await {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Two linked Services after an exchange, with the Local Path as the
/// Path of the open Session. Each node lists the other Point.
async fn exchanged(relay: &TestRelay) -> Services {
    let mut two = Services::start(relay, false);
    // The listener gives A the values of the handshake, so the node of A
    // accepts the dial of B.
    two.a.listen().await;
    two.open_session().await;
    add_tailcat(two.a.dir()).await;
    add_tailcat(two.b_dir.path()).await;
    two.b_marked(EXCHANGE_WAIT)
        .await
        .expect("both peer files exist within 60 s");
    assert!(
        node_lists_a_peer(two.a.dir()).await,
        "the node of A lists B"
    );
    assert!(
        node_lists_a_peer(two.b_dir.path()).await,
        "the node of B lists A"
    );
    two
}

/// Each Service lists the other Point with its name and its tunnel
/// address. With no tunnel up, PRESENCE reads `unknown` and PATH reads
/// `-`. The JSON row has `path`, `relay`, and `latency_ms`, each null. A
/// `point ping` of A over the Tailcat network dials the tunnel. Within
/// 10 s, each Service then reads `online` and `direct`.
///
/// Falsification: let `overlay_peers` give `online` with no tunnel. The
/// first PRESENCE check goes RED. Let the path read of the node run only
/// once. The wait for `online` goes RED.
#[test]
fn lan_tailcat_peers_lists_each_linked_point_and_a_ping_reads_direct() {
    run_case(|relay| async move {
        let two = exchanged(&relay).await;
        let a_address = own_tunnel_address(two.a.dir()).await;
        let b_address = own_tunnel_address(two.b_dir.path()).await;
        let ends = [
            (two.a.dir(), "b", b_address.as_str()),
            (two.b_dir.path(), SEEDED_NAME, a_address.as_str()),
        ];
        for (dir, name, address) in ends {
            let row = only_row(dir).await;
            assert_eq!(row["name"], name, "{row}");
            assert_eq!(row["address"], address, "{row}");
            assert_eq!(row["presence"], "unknown", "no tunnel is up: {row}");
            for field in ["path", "relay", "latency_ms"] {
                assert!(
                    row.get(field).is_some_and(serde_json::Value::is_null),
                    "the row has a null {field}: {row}"
                );
            }
            assert_eq!(
                table_tail(dir, name, address).await,
                ["unknown", "-", "-"],
                "the PRESENCE, PATH, and LATENCY cells"
            );
        }

        let pinged = lptr(
            two.a.dir(),
            &["point", "ping", "--network", NETWORK, &two.b_id.full()],
        )
        .await;
        assert!(
            pinged.status.success(),
            "the ping of A: {}",
            String::from_utf8_lossy(&pinged.stderr)
        );
        let pinged_at = Instant::now();
        for (dir, name, address) in ends {
            let left = ROW_WAIT.saturating_sub(pinged_at.elapsed());
            assert!(
                wait_row(dir, left, "online", "direct", None).await,
                "{name} reads online and direct within 10 s: {:?}",
                peer_rows(dir).await
            );
            assert_eq!(
                table_tail(dir, name, address).await[..2],
                ["online".to_string(), "direct".to_string()],
                "the PRESENCE and PATH cells"
            );
        }
    });
}

/// The test knob holds each tunnel of the test process on the relay
/// server. The drop lifts the knob.
struct ForceRelay;

impl ForceRelay {
    /// Hold each tunnel of the test process on the relay server.
    fn on() -> Self {
        set_test_force_relay(true);
        Self
    }
}

impl Drop for ForceRelay {
    fn drop(&mut self) {
        set_test_force_relay(false);
    }
}

/// The code of the region of the test relay server.
fn region_code(relay: &TestRelay) -> String {
    let region: serde_json::Value =
        serde_json::from_str(relay.region()).expect("the region is JSON");
    region["RegionCode"]
        .as_str()
        .expect("the region has a code")
        .to_string()
}

/// Two linked Services with a Tailcat Path as the only Path, and the
/// knob on. A opens a terminal session on B over the Tailcat Path, and
/// types one line. The shell of B answers the line.
async fn relayed(relay: &TestRelay) -> (Services, ForceRelay) {
    let two = exchanged(relay).await;
    let knob = ForceRelay::on();
    let a_net = profile_id(&two.a_profile());
    let a_closed = || two.log.lines_with("linked session closed").len();
    let b_closed = || two.b_lines_with("linked session closed");
    // The Local Path goes away, and the open Session closes.
    two.a
        .daemon()
        .discovery_cache()
        .lock()
        .expect("the discovery cache lock")
        .remove(&two.b_id);
    let (a_before, b_before) = (a_closed(), b_closed());
    close_session(&two);
    assert!(
        wait_until(EXCHANGE_WAIT, || a_closed() > a_before
            && b_closed() > b_before)
        .await,
        "both ends remove the Session before the terminal session"
    );
    let work = two.b_dir.path().join("work");
    std::fs::create_dir(&work).expect("the work folder of B must exist");
    let work = work.display().to_string();
    let (dir, target) = (two.a.dir().to_path_buf(), two.b_id.full()[..12].to_string());
    let (seen, screen, exit) = tokio::task::spawn_blocking(move || {
        let mut shell = PtyClient::spawn(
            &dir,
            &[
                "terminal", "new", &target, "--name", "relayed", "--cwd", &work, "--shell",
                "/bin/sh",
            ],
            &[],
            80,
            24,
        );
        shell.type_bytes(b"echo line-$((6*7))\r");
        let seen = shell.wait_text("line-42", COMMAND_BOUND);
        let screen = shell.screen_text();
        shell.type_bytes(DETACH);
        let exit = shell.wait_exit(PTY_BOUND).and_then(|status| status.code());
        (seen, screen, exit)
    })
    .await
    .expect("the terminal task must end");
    assert!(seen, "the shell of B answers the typed line: {screen}");
    assert_eq!(exit, Some(0), "the detach exits with 0: {screen}");
    assert_eq!(
        a_session_profile(&two).as_deref(),
        Some(a_net.as_str()),
        "the terminal session uses the Tailcat Path"
    );
    (two, knob)
}

/// The test knob holds the tunnel on the test relay server. A terminal
/// session over the Tailcat Path works. After 10 s, the row of each
/// Service reads `relay` with the code of the test relay region. A, the
/// dialer, names the region of its token. B, the server end, reads the
/// region from the empty current address of its client. The row of B
/// has no latency, so it is the row of the server end.
///
/// Falsification: let the path read give `direct` for a relayed tunnel.
/// The relay check goes RED. Build the knob as a call with no effect.
/// The tunnel then goes direct, and the relay check goes RED.
#[test]
fn lan_tailcat_a_forced_relay_reads_relay_and_carries_a_session() {
    run_case(|relay| async move {
        let (two, _knob) = relayed(&relay).await;
        let code = region_code(&relay);
        tokio::time::sleep(ROW_WAIT).await;
        for (dir, side) in [(two.a.dir(), "A"), (two.b_dir.path(), "B")] {
            let row = only_row(dir).await;
            assert_eq!(row["presence"], "online", "{side}: {row}");
            assert_eq!(row["path"], "relay", "{side}: {row}");
            assert_eq!(row["relay"], code.as_str(), "{side}: {row}");
        }
        // Only a tunnel in has no latency, so the row of B is that of
        // its server end.
        let b_row = only_row(two.b_dir.path()).await;
        assert!(b_row["latency_ms"].is_null(), "the server end: {b_row}");
        let a_address = own_tunnel_address(two.a.dir()).await;
        let b_address = own_tunnel_address(two.b_dir.path()).await;
        for (dir, name, address) in [
            (two.a.dir(), "b", b_address.as_str()),
            (two.b_dir.path(), SEEDED_NAME, a_address.as_str()),
        ] {
            assert_eq!(
                table_tail(dir, name, address).await[..3],
                ["online".to_string(), "relay".to_string(), code.to_string()],
                "the PATH cell of {name} reads the region"
            );
        }
    });
}

/// The bound of a relayed row after the ping: four path reads.
const RELAY_ROW_WAIT: Duration = Duration::from_secs(20);

/// Two Points of the relay source `public` hold a tunnel on the relay.
/// The row of each Service names the region code of the relay map.
///
/// The map of the fixture holds two regions of one server. Each Point
/// can start on either region. The test then moves A to the region that
/// B does not use. A stops its network, saves that region, and starts
/// its network again. So the two Points always sit on two regions. The
/// knob holds the tunnel on the relay. After the Session closes, a ping
/// of A dials B over the tunnel. A, the dialer, takes the code of the
/// region of the token of B from its own map. B, the server end, reads
/// the code of its own region. So within 20 s, both rows read `relay`
/// with the code of the region of B. The table rows hold the same code.
///
/// Falsification: let a relayed tunnel out keep the relay text of the
/// client. The client numbers the region by its place in the token. So
/// the row of A reads a number, and the wait of A goes RED. Let
/// `set_peers` give each token the own region. The row of A then reads
/// the code of the region of A, and the wait of A goes RED.
#[test]
fn lan_tailcat_a_relayed_row_of_the_public_source_names_the_region_code() {
    run_public_case(|relay| async move {
        let mut two = Services::start(&relay, false);
        two.a.listen().await;
        two.open_session().await;
        add_tailcat_on(two.a.dir(), "public").await;
        add_tailcat_on(two.b_dir.path(), "public").await;
        two.b_marked(EXCHANGE_WAIT)
            .await
            .expect("both peer files exist within 60 s");
        assert!(
            node_lists_a_peer(two.a.dir()).await,
            "the node of A lists B"
        );
        assert!(
            node_lists_a_peer(two.b_dir.path()).await,
            "the node of B lists A"
        );
        let first: serde_json::Value =
            serde_json::from_str(relay.region()).expect("the region is JSON");
        let first_id = first["RegionID"].as_i64().unwrap_or_default();
        let b_region = lptr_daemon::network::tailcat::read_region(&two.b_profile())
            .expect("B saved its region");
        let (code, a_region) = if i64::from(b_region) == first_id {
            (region_code(&relay), first_id + 1)
        } else {
            ("other".to_string(), first_id)
        };
        let a_region = i32::try_from(a_region).expect("a region number");
        let a_profile = two.a_profile();
        let down = lptr(two.a.dir(), &["network", "down", NETWORK]).await;
        assert!(
            down.status.success(),
            "the down of A: {}",
            String::from_utf8_lossy(&down.stderr)
        );
        let mut keys = read_keys(&a_profile).expect("A has its key file");
        save_region(&a_profile, &mut keys, a_region).expect("A saves the other region");
        drop(keys);
        let up = lptr(two.a.dir(), &["network", "up", NETWORK]).await;
        assert!(
            up.status.success(),
            "the up of A: {}",
            String::from_utf8_lossy(&up.stderr)
        );
        assert_eq!(
            lptr_daemon::network::tailcat::read_region(&a_profile),
            Some(a_region),
            "A starts on the region that B does not use"
        );
        assert!(
            node_lists_a_peer(two.a.dir()).await,
            "the node of A lists B after its start"
        );
        let _knob = ForceRelay::on();
        let a_closed = || two.log.lines_with("linked session closed").len();
        let b_closed = || two.b_lines_with("linked session closed");
        two.a
            .daemon()
            .discovery_cache()
            .lock()
            .expect("the discovery cache lock")
            .remove(&two.b_id);
        let (a_before, b_before) = (a_closed(), b_closed());
        close_session(&two);
        assert!(
            wait_until(EXCHANGE_WAIT, || a_closed() > a_before
                && b_closed() > b_before)
            .await,
            "both ends remove the Session before the ping"
        );
        let pinged = lptr(
            two.a.dir(),
            &["point", "ping", "--network", NETWORK, &two.b_id.full()],
        )
        .await;
        assert!(
            pinged.status.success(),
            "the ping of A: {}",
            String::from_utf8_lossy(&pinged.stderr)
        );
        let pinged_at = Instant::now();
        let a_address = own_tunnel_address(two.a.dir()).await;
        let b_address = own_tunnel_address(two.b_dir.path()).await;
        for (dir, name, address) in [
            (two.a.dir(), "b", b_address.as_str()),
            (two.b_dir.path(), SEEDED_NAME, a_address.as_str()),
        ] {
            let left = RELAY_ROW_WAIT.saturating_sub(pinged_at.elapsed());
            assert!(
                wait_row(dir, left, "online", "relay", Some(code.as_str())).await,
                "{name} reads relay {code} within 20 s: {:?}",
                peer_rows(dir).await
            );
            assert_eq!(
                table_tail(dir, name, address).await[..3],
                ["online".to_string(), "relay".to_string(), code.clone()],
                "the PATH cell of {name} names the region"
            );
        }
    });
}

/// The count of dual dials in one run of the dual dial test.
///
/// A row that follows the last connection can pass one dual dial. It
/// shows the tunnel of the Session in some runs. Each further dual dial
/// gives that row one more chance to go wrong.
const DUAL_DIALS: usize = 6;

/// Two Points ping each other at the same moment with no open Session.
/// The row of each Service then shows the tunnel of the Session that
/// stays after the tie-break.
///
/// Each ping dials a tunnel, so each node holds a tunnel in each
/// direction. The tie-break keeps one Session. Its initiator carries it
/// on its tunnel out, and the other end on its tunnel in. Only a tunnel
/// out has a latency. So within 20 s, the row of the initiator has a
/// latency. The row of the other end has none. The test runs the dual
/// dial six times with the same two Services. Each Session ends before
/// the next dual dial, and each dual dial checks both rows.
///
/// Falsification: let the row show the tunnel of the last connection.
/// The order of the two dials then decides the rows. In the runs of the
/// gate lane, a row then had the wrong latency, and the wait goes RED.
/// Let the admission of a Session not name its tunnel to the node. The
/// rows then follow the last connection, and a wait goes RED.
#[test]
fn lan_tailcat_after_a_dual_dial_the_rows_show_the_tunnel_of_the_session() {
    run_case(|relay| async move {
        let two = exchanged(&relay).await;
        let a_closed = || two.log.lines_with("linked session closed").len();
        let b_closed = || two.b_lines_with("linked session closed");
        let (b_full, a_full) = (two.b_id.full(), two.a.device_id().full());
        let a_args = ["point", "ping", "--network", NETWORK, b_full.as_str()];
        let b_args = ["point", "ping", "--network", NETWORK, a_full.as_str()];
        let a_initiator = || {
            two.a
                .daemon()
                .sessions()
                .lock()
                .expect("the session table lock")
                .get(&two.b_id)
                .filter(|session| session.connected_profile().is_some())
                .map(|session| session.is_initiator())
        };
        for round in 1..=DUAL_DIALS {
            two.a
                .daemon()
                .discovery_cache()
                .lock()
                .expect("the discovery cache lock")
                .remove(&two.b_id);
            let (a_before, b_before) = (a_closed(), b_closed());
            close_session(&two);
            assert!(
                wait_until(EXCHANGE_WAIT, || a_closed() > a_before
                    && b_closed() > b_before)
                .await,
                "dual dial {round}: both ends remove the Session before the pings"
            );
            let (a_pinged, b_pinged) =
                tokio::join!(lptr(two.a.dir(), &a_args), lptr(two.b_dir.path(), &b_args),);
            assert!(
                a_pinged.status.success() || b_pinged.status.success(),
                "dual dial {round}: one ping passes: {} {}",
                String::from_utf8_lossy(&a_pinged.stderr),
                String::from_utf8_lossy(&b_pinged.stderr)
            );
            let pinged_at = Instant::now();
            assert!(
                wait_until(ROW_WAIT, || a_initiator().is_some()).await,
                "dual dial {round}: A holds a Session over the Tailcat Path"
            );
            let a_dials = a_initiator() == Some(true);
            let deadline = pinged_at + RELAY_ROW_WAIT;
            let (mut a_row, mut b_row);
            loop {
                a_row = only_row(two.a.dir()).await;
                b_row = only_row(two.b_dir.path()).await;
                let (out_row, in_row) = if a_dials {
                    (&a_row, &b_row)
                } else {
                    (&b_row, &a_row)
                };
                let shown = out_row["presence"] == "online"
                    && in_row["presence"] == "online"
                    && !out_row["latency_ms"].is_null()
                    && in_row["latency_ms"].is_null();
                if shown || Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            assert_eq!(
                a_initiator(),
                Some(a_dials),
                "dual dial {round}: the Session of A stays the same"
            );
            let (out_row, in_row) = if a_dials {
                (&a_row, &b_row)
            } else {
                (&b_row, &a_row)
            };
            assert_eq!(
                out_row["presence"], "online",
                "dual dial {round}: {out_row}"
            );
            assert_eq!(in_row["presence"], "online", "dual dial {round}: {in_row}");
            assert!(
                !out_row["latency_ms"].is_null(),
                "dual dial {round}: the initiator shows its tunnel out (A dials: {a_dials}): {out_row}"
            );
            assert!(
                in_row["latency_ms"].is_null(),
                "dual dial {round}: the other end shows its tunnel in (A dials: {a_dials}): {in_row}"
            );
        }
    });
}

/// Read the watch from `start` to `start + window`. The watch must print
/// exactly one row in that time, inside `within` after `start`, and the
/// row must meet `expected`. Any other row fails the test at once.
fn one_row_in(
    watch: &mut common::watch::WatchChild,
    start: Instant,
    window: Duration,
    within: Duration,
    expected: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    let deadline = start + window;
    let mut found: Option<serde_json::Value> = None;
    while let Some((at, line)) = watch.try_next(deadline.saturating_duration_since(Instant::now()))
    {
        let row: serde_json::Value = serde_json::from_str(&line)
            .unwrap_or_else(|_| panic!("each line of the watch is JSON: {line}"));
        assert!(
            found.is_none() && expected(&row),
            "a row that the step does not expect: {row}; seen {:?}",
            watch.seen
        );
        let after = at.saturating_duration_since(start);
        assert!(after <= within, "the row came after {after:?}: {row}");
        found = Some(row);
    }
    found.unwrap_or_else(|| {
        panic!(
            "one row inside {within:?}; seen {:?}; stderr {}",
            watch.seen,
            watch.stderr_text()
        )
    })
}

/// A runs the watch of `network peers`, and the test lifts the knob.
/// Within 10 s, the watch prints one `updated` row with the `direct`
/// path. Until 30 s after the lift, only the latency of the tunnel
/// changes, and the watch prints no other row. The test then sets the
/// knob again. Within
/// 15 s, the watch prints one `updated` row with the `relay` path and
/// the code of the test region. In 20 s, it prints no other row, so no
/// row with `unknown`. The watch still runs at the end.
///
/// Falsification: let the watch view count the latency as a change.
/// The read of the direct step goes RED. Let the node send no report
/// after a path read. The wait for the first `updated` row goes RED.
/// Let a tunnel out leave at the first failed read. The move back to
/// the relay can then print an `unknown` row, and the last step goes
/// RED.
#[test]
fn lan_tailcat_the_watch_prints_a_move_from_relay_to_direct() {
    run_case(|relay| async move {
        let (two, knob) = relayed(&relay).await;
        let code = region_code(&relay);
        assert!(
            wait_row(two.a.dir(), ROW_WAIT, "online", "relay", Some(&code)).await,
            "A reads the relay before the watch: {:?}",
            peer_rows(two.a.dir()).await
        );
        let dir = two.a.dir().to_path_buf();
        let relay_code = code.clone();
        let (snapshot, direct, relayed, running) = tokio::task::spawn_blocking(move || {
            let mut watch = common::watch::WatchChild::spawn(
                &dir,
                &["network", "peers", NETWORK, "--watch", "--json"],
                "C",
            );
            let snapshot = watch.next(COMMAND_BOUND).1;
            // Steps 1 to 3: the lift, then 30 s with one row.
            drop(knob);
            let direct = one_row_in(
                &mut watch,
                Instant::now(),
                Duration::from_secs(30),
                ROW_WAIT,
                |row| {
                    row["kind"] == "updated"
                        && row["row"]["presence"] == "online"
                        && row["row"]["path"] == "direct"
                },
            );
            // Step 4: the knob again, then 20 s with one row.
            let _again = ForceRelay::on();
            let relayed = one_row_in(
                &mut watch,
                Instant::now(),
                Duration::from_secs(20),
                Duration::from_secs(15),
                |row| {
                    row["kind"] == "updated"
                        && row["row"]["presence"] == "online"
                        && row["row"]["path"] == "relay"
                        && row["row"]["relay"] == relay_code.as_str()
                },
            );
            (snapshot, direct, relayed, watch.running())
        })
        .await
        .expect("the watch task must end");
        let snapshot: serde_json::Value =
            serde_json::from_str(&snapshot).expect("the snapshot is JSON");
        assert_eq!(snapshot["event"], "snapshot", "{snapshot}");
        assert_eq!(snapshot["peers"][0]["path"], "relay", "{snapshot}");
        assert!(direct["row"]["relay"].is_null(), "{direct}");
        assert_eq!(relayed["row"]["relay"], code.as_str(), "{relayed}");
        assert!(running, "the watch still runs at the end");
    });
}

/// The bound of the return of a Path after a restart.
const RESTART_PING_BOUND: Duration = Duration::from_secs(120);

/// The time between two pings after a restart.
const PING_STEP: Duration = Duration::from_secs(5);

/// The `network show --json` answer of the Service of `dir`.
async fn shown(dir: &Path) -> serde_json::Value {
    let output = lptr(dir, &["network", "show", NETWORK, "--json"]).await;
    assert!(
        output.status.success(),
        "the network show must pass: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("the show is JSON")
}

/// Wait until the Tailcat network of `dir` reads `joined`. Give the last
/// answer of `network show`.
async fn wait_shown_joined(dir: &Path) -> serde_json::Value {
    let deadline = Instant::now() + EXCHANGE_WAIT;
    loop {
        let value = shown(dir).await;
        if value["state"] == "joined" || Instant::now() >= deadline {
            return value;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Run `point ping peer` on the Service of `dir` every 5 s until it
/// passes. Give the time from `since` to the pass. Give nothing when no
/// ping passes within 2 minutes of `since`.
async fn ping_until_pass(dir: &Path, peer: &str, since: Instant) -> Option<Duration> {
    loop {
        let output = lptr(dir, &["point", "ping", peer]).await;
        if output.status.success() {
            return Some(since.elapsed());
        }
        if since.elapsed() + PING_STEP > RESTART_PING_BOUND {
            return None;
        }
        tokio::time::sleep(PING_STEP).await;
    }
}

/// The count of the overlay networks in `network list` of `dir`.
async fn overlay_count(dir: &Path) -> usize {
    let output = lptr(dir, &["network", "list"]).await;
    assert!(output.status.success(), "the network list must pass");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| {
            matches!(
                line.split_whitespace().nth(1),
                Some("tailscale" | "easytier" | "tailcat")
            )
        })
        .count()
}

/// Start A and B, and let each hold the token of the other. The Local
/// Path of A to B then goes away, and the open Session closes. B never
/// had a Local Path to A. The Tailcat Path is then the only Path.
///
/// The listener gives A the values of the handshake, so the node of A
/// accepts the dial of B.
async fn tailcat_only(relay: &TestRelay) -> Services {
    tailcat_only_with(Services::start(relay, false)).await
}

/// Give `two` the Tailcat Path as its only Path, as [`tailcat_only`]
/// does.
async fn tailcat_only_with(mut two: Services) -> Services {
    two.a.listen().await;
    two.open_session().await;
    add_tailcat(two.a.dir()).await;
    add_tailcat(two.b_dir.path()).await;
    two.b_marked(EXCHANGE_WAIT)
        .await
        .expect("both peer files exist within 60 s");
    assert!(
        node_lists_a_peer(two.a.dir()).await,
        "the node of A lists B"
    );
    assert!(
        node_lists_a_peer(two.b_dir.path()).await,
        "the node of B lists A"
    );
    two.a
        .daemon()
        .discovery_cache()
        .lock()
        .expect("the discovery cache lock")
        .remove(&two.b_id);
    let a_closed = || two.log.lines_with("linked session closed").len();
    let b_closed = || two.b_lines_with("linked session closed");
    let (a_before, b_before) = (a_closed(), b_closed());
    close_session(&two);
    assert!(
        wait_until(EXCHANGE_WAIT, || a_closed() > a_before
            && b_closed() > b_before)
        .await,
        "both ends remove the Session"
    );
    two
}

/// The bytes of the profile file `networks.json` of `dir`. A network
/// command that changes a profile writes this file.
fn profile_file(dir: &Path) -> Vec<u8> {
    std::fs::read(dir.join("networks.json")).expect("the profile file is readable")
}

/// Whether the discovery cache of A holds an entry of B.
fn a_finds_b_on_the_local_network(two: &Services) -> bool {
    two.a
        .daemon()
        .discovery_cache()
        .lock()
        .expect("the discovery cache lock")
        .contains(&two.b_id)
}

/// The Tailcat Path is the only Path of A to B. The Service of B stops
/// and starts again from its saved files. A runs no command between the
/// stop and the first ping. A `point ping` of A passes within 2 minutes
/// of the restart. The Session of the ping uses the Tailcat profile of
/// A, and A has no Local Path to B. The Service of A did not restart, so
/// its node keeps its tunnel address. B keeps its tunnel address too.
/// Each Service has one overlay network.
///
/// A runs in the test process. The test reads the process ID of A, and
/// keeps the daemon of A, before the restart of B. After the ping, A has
/// the same process ID and the same daemon.
///
/// Falsification: let the start of a saved profile in
/// `rejoin_saved_profiles` skip the Tailcat type. B then has no node,
/// and the ping goes RED.
#[test]
fn lan_tailcat_the_path_returns_after_a_restart_of_the_far_service() {
    run_case(|relay| async move {
        let mut two = tailcat_only(&relay).await;
        let a_net = profile_id(&two.a_profile());
        let (a_address, b_address) = (
            own_tunnel_address(two.a.dir()).await,
            own_tunnel_address(two.b_dir.path()).await,
        );
        let (a_pid, a_daemon) = (std::process::id(), std::sync::Arc::clone(two.a.daemon()));

        two.b.stop_and_collect();
        let restart = Instant::now();
        two.b = start_b(&relay, two.b_dir.path(), false, LOG_FILTER);
        let passed = ping_until_pass(two.a.dir(), &two.b_id.full(), restart).await;
        assert!(
            passed.is_some_and(|time| time <= RESTART_PING_BOUND),
            "a ping of A passes within 2 minutes of the restart of B: {passed:?}"
        );
        assert_eq!(std::process::id(), a_pid, "the process ID of A is the same");
        assert!(
            std::sync::Arc::ptr_eq(two.a.daemon(), &a_daemon),
            "the daemon of A did not restart"
        );
        assert_eq!(
            a_session_profile(&two),
            Some(a_net),
            "the Session of the ping uses the Tailcat Path"
        );
        assert!(!a_finds_b_on_the_local_network(&two), "no Local Path");
        assert_eq!(own_tunnel_address(two.a.dir()).await, a_address);
        assert_eq!(own_tunnel_address(two.b_dir.path()).await, b_address);
        for dir in [two.a.dir(), two.b_dir.path()] {
            assert_eq!(overlay_count(dir).await, 1, "one overlay network");
        }
    });
}

/// The Tailcat Path is the only Path between A and B. The Service of B
/// stops and starts again. B reads the token of A from its saved peer
/// file and dials A with it. A `point ping` of B passes within 2 minutes
/// of the restart. The dial line of B names its Tailcat profile.
/// No network command ran after the restart: the profile file of each
/// Service keeps its bytes. Each Service has one overlay network.
///
/// The Service of A runs in the test process and keeps its folder only
/// while it runs. B is therefore the near Service that restarts.
///
/// Falsification: let the start of a node take no saved peer file. The
/// node of B then knows no token of A, and the ping goes RED.
#[test]
fn lan_tailcat_the_near_service_dials_with_its_saved_token() {
    run_case(|relay| async move {
        let mut two = tailcat_only(&relay).await;
        let b_net = profile_id(&two.b_profile());
        let files = [profile_file(two.a.dir()), profile_file(two.b_dir.path())];

        two.b.stop_and_collect();
        let restart = Instant::now();
        two.b = start_b(&relay, two.b_dir.path(), false, LOG_FILTER);
        let passed = ping_until_pass(two.b_dir.path(), &two.a.device_id().full(), restart).await;
        assert!(
            passed.is_some_and(|time| time <= RESTART_PING_BOUND),
            "a ping of B passes within 2 minutes of its restart: {passed:?}"
        );
        let line = format!(
            "session dialed (peer {}, network {b_net})",
            two.a.short_id()
        );
        assert!(
            wait_until(EXCHANGE_WAIT, || two.b_lines_with(&line) >= 1).await,
            "B dialed A over its Tailcat profile"
        );
        assert_eq!(
            [profile_file(two.a.dir()), profile_file(two.b_dir.path())],
            files,
            "no network command changed a profile"
        );
        assert!(!a_finds_b_on_the_local_network(&two), "no Local Path");
        for dir in [two.a.dir(), two.b_dir.path()] {
            assert_eq!(overlay_count(dir).await, 1, "one overlay network");
        }
    });
}

/// The Tailcat Path is the only Path between A and B. Both Services stop.
/// A starts again first, and B starts after it. Each Service starts its
/// profile from its saved files. A `point ping` of A and then of B
/// passes within 2 minutes of the restart. The Session of A uses its
/// Tailcat profile. No network command ran after the restart: the
/// profile file of each Service keeps its bytes. Each Service has one
/// overlay network.
///
/// The Service of A runs in the test process. Its restart stops the
/// daemon of A and starts a new one on the same data folder. The new
/// daemon has an empty discovery cache.
///
/// Falsification: let the start of a saved profile in
/// `rejoin_saved_profiles` skip the Tailcat type. A then has no node, and
/// the ping of A goes RED.
#[test]
fn lan_tailcat_the_path_returns_after_both_services_restart() {
    run_case(|relay| async move {
        let mut two = tailcat_only(&relay).await;
        let a_net = profile_id(&two.a_profile());
        let (a_full, b_full) = (two.a.device_id().full(), two.b_id.full());
        let files = [profile_file(two.a.dir()), profile_file(two.b_dir.path())];

        two.b.stop_and_collect();
        let restart = Instant::now();
        two.a.restart().await;
        two.b = start_b(&relay, two.b_dir.path(), false, LOG_FILTER);
        let passed = ping_until_pass(two.a.dir(), &b_full, restart).await;
        assert!(
            passed.is_some_and(|time| time <= RESTART_PING_BOUND),
            "a ping of A passes within 2 minutes of the restart: {passed:?}"
        );
        assert_eq!(
            a_session_profile(&two),
            Some(a_net),
            "the Session of A uses the Tailcat Path"
        );
        let passed = ping_until_pass(two.b_dir.path(), &a_full, restart).await;
        assert!(
            passed.is_some_and(|time| time <= RESTART_PING_BOUND),
            "a ping of B passes within 2 minutes of the restart: {passed:?}"
        );
        assert_eq!(
            [profile_file(two.a.dir()), profile_file(two.b_dir.path())],
            files,
            "no network command changed a profile"
        );
        assert!(!a_finds_b_on_the_local_network(&two), "no Local Path");
        for dir in [two.a.dir(), two.b_dir.path()] {
            assert_eq!(overlay_count(dir).await, 1, "one overlay network");
        }
    });
}

/// A and B hold the token of each other. The Service of B stops, and
/// `damage` changes its key file. B then starts on new keys. B reads
/// `joined` with a new tunnel address and no cause of an error. A linked
/// Session opens, and A holds the new token of B within 60 s of it. The
/// mark of B names the new values that A holds.
async fn new_keys_case(relay: &TestRelay, damage: impl FnOnce(&Path)) {
    let mut two = Services::start(relay, false);
    two.open_session().await;
    add_tailcat(two.a.dir()).await;
    add_tailcat(two.b_dir.path()).await;
    let (old, _) = two
        .b_marked(EXCHANGE_WAIT)
        .await
        .expect("both peer files exist within 60 s");
    let old_address = own_tunnel_address(two.b_dir.path()).await;

    let keys = two.b_profile().join("keys.json");
    two.b.stop_and_collect();
    damage(&keys);
    two.b = start_b(relay, two.b_dir.path(), false, LOG_FILTER);
    two.a.seed_peer_process(two.b_dir.path(), "b", two.b.port);
    let shown = wait_shown_joined(two.b_dir.path()).await;
    assert_eq!(shown["state"], "joined", "B starts on new keys: {shown}");
    assert!(shown["cause"].is_null(), "no error: {shown}");
    let new_address = shown["address"]
        .as_str()
        .expect("the show holds the address");
    assert_ne!(new_address, old_address, "B has a new tunnel address");

    let clock = Instant::now();
    two.open_session().await;
    let changed = wait_until(EXCHANGE_WAIT, || {
        load_peer(&two.a_profile(), &two.b_id)
            .is_some_and(|file| **file.peer_token() != **old.peer_token())
    })
    .await;
    assert!(changed, "A holds a new token of B");
    assert!(clock.elapsed() <= EXCHANGE_WAIT, "{:?}", clock.elapsed());
    let (a_file, _) = two
        .b_marked(EXCHANGE_WAIT)
        .await
        .expect("both peer files parse");
    assert_eq!(
        a_file.tunnel_address().as_deref(),
        Some(new_address),
        "the token of A names the new address of B"
    );
    assert!(
        wait_until(EXCHANGE_WAIT, || load_peer(
            &two.b_profile(),
            &two.a.device_id()
        )
        .is_some_and(|file| file.confirmed_offer()
            == Some(
                offer_mark(a_file.peer_token(), a_file.peer_client_key()).as_str()
            )))
        .await,
        "the mark of B names the new values that A holds"
    );
}

/// The key file of B is gone at its start. B makes new keys, and A gets
/// the new token of B through the next exchange.
///
/// Falsification: let `load_or_create` fail on a missing key file. The
/// node of B then does not start, and the state assertion goes RED.
#[test]
fn lan_tailcat_a_missing_key_file_gives_new_keys_and_a_new_offer() {
    run_case(|relay| async move {
        new_keys_case(&relay, |keys| {
            std::fs::remove_file(keys).expect("the key file of B goes");
        })
        .await;
    });
}

/// The key file of B holds the text `{` at its start. B makes new keys,
/// and A gets the new token of B through the next exchange.
///
/// Falsification: let `load_or_create` return the parse error of a
/// broken key file. The node of B then does not start, and the state
/// assertion goes RED.
#[test]
fn lan_tailcat_a_broken_key_file_gives_new_keys_and_a_new_offer() {
    run_case(|relay| async move {
        new_keys_case(&relay, |keys| {
            std::fs::write(keys, "{").expect("the broken key file is written");
        })
        .await;
    });
}

/// A is linked with B and with C, and all three hold a Tailcat network.
/// A then holds two peer files with mode 0600 in a folder with mode
/// 0700. Each file of A holds the peer token, the peer client key, the
/// own client key, and the confirmed mark. No log of the three Services
/// holds a saved token, a client key, or the end of one.
///
/// A adds its network last, so A opens the exchange with each peer and
/// sets the mark. The search reads the log of A after the end of the log
/// threads of its tunnel.
///
/// Falsification: let `write_peer` keep the mode of the umask. The mode
/// assertion then goes RED.
#[test]
fn lan_tailcat_each_peer_file_has_mode_0600() {
    run_case(|relay| async move {
        let mut two = Services::start(&relay, false);
        let c_dir = tempfile::TempDir::new().expect("the data folder of C must exist");
        write_identity(c_dir.path());
        write_trust(
            c_dir.path(),
            &[(
                two.a.dir(),
                Markers {
                    grant: Some(1_789_000_000),
                    link: Some(1_789_000_000),
                },
            )],
        );
        let mut c = start_b(&relay, c_dir.path(), false, LOG_FILTER);
        let _c_holders = NoHolderLeft(vec![c_dir.path().to_path_buf()]);
        two.a.seed_peer_process(c_dir.path(), "c", c.port);
        let c_id = two.a.seed_peer_record(c_dir.path(), "c");

        add_tailcat(two.b_dir.path()).await;
        add_tailcat(c_dir.path()).await;
        two.open_session().await;
        lptr_daemon::dial_session_by_id(two.a.daemon(), &c_id)
            .await
            .expect("the linked dial of A to C must pass");
        add_tailcat(two.a.dir()).await;

        let a_profile = two.a_profile();
        let marked = |peer: &DeviceId| {
            load_peer(&a_profile, peer).is_some_and(|file| file.confirmed_offer().is_some())
        };
        assert!(
            wait_until(EXCHANGE_WAIT, || marked(&two.b_id) && marked(&c_id)).await,
            "A holds a marked peer file of B and of C within 60 s"
        );
        let peers = lptr_daemon::network::tailcat::peers_dir(&a_profile);
        assert_eq!(mode_of(&peers), 0o700, "the peer folder of A");
        let files: Vec<PathBuf> = std::fs::read_dir(&peers)
            .expect("the peer folder reads")
            .flatten()
            .map(|entry| entry.path())
            .collect();
        assert_eq!(files.len(), 2, "two peer files: {files:?}");
        for file in &files {
            assert_eq!(mode_of(file), 0o600, "{}", file.display());
        }
        let value: serde_json::Value = serde_json::from_slice(
            &std::fs::read(two.a_file()).expect("the peer file of A for B reads"),
        )
        .expect("the peer file is JSON");
        for key in [
            "peer_token",
            "peer_client_key",
            "own_client_key",
            "confirmed_offer",
        ] {
            assert!(
                value[key].as_str().is_some_and(|text| !text.is_empty()),
                "the peer file holds {key}"
            );
        }

        let mut secrets = Vec::new();
        for peer in [&two.b_id, &c_id] {
            let file = load_peer(&a_profile, peer).expect("the peer file of A parses");
            secrets.extend(needles(file.peer_token().as_str()));
            secrets.extend(needles(file.peer_client_key()));
            secrets.extend(needles(file.own_client_key().as_str()));
        }
        for (dir, peer) in [
            (two.b_dir.path(), two.a.device_id()),
            (c_dir.path(), two.a.device_id()),
        ] {
            let file = load_peer(&profile_dir(dir), &peer).expect("the peer file of a peer parses");
            secrets.extend(needles(file.peer_token().as_str()));
        }
        // B and C stop first, so their captures hold their last lines.
        let captures = [two.b.stop_and_collect(), c.stop_and_collect()];
        for capture in &captures {
            assert!(
                capture.stdout_read_error.is_none() && capture.stderr_read_error.is_none(),
                "the capture of a peer is complete"
            );
        }
        // A removes its network, so its node closes the log route of its
        // tunnel. The reader and the sink of the route then end. After
        // that, no line of the tunnel can still reach the log of A.
        let this_pid = i32::try_from(std::process::id()).expect("the process ID fits an i32");
        let log_threads = || named_threads(this_pid, TUNNEL_LOG_PREFIX);
        assert!(
            log_threads() >= 2,
            "the node of A runs the reader and the sink of its log route"
        );
        remove_a(&two).await;
        assert!(
            wait_until(EXCHANGE_WAIT, || log_threads() == 0).await,
            "the log threads of the tunnel of A end"
        );
        let mut logs = vec![two.log.lines_with("").join("\n")];
        for capture in &captures {
            logs.push(String::from_utf8_lossy(&capture.stderr).into_owned());
        }
        for (index, log) in logs.iter().enumerate() {
            assert!(!log.is_empty(), "log {index} holds lines");
            let held: Vec<&String> = secrets
                .iter()
                .filter(|value| log.contains(value.as_str()))
                .collect();
            assert!(held.is_empty(), "log {index} holds {} values", held.len());
        }
    });
}

/// The bound of the end of a tunnel after a trust change.
const DROP_BOUND: Duration = Duration::from_secs(10);

/// The texts of A that tell that an inbound connection reached the
/// handshake of A.
const INBOUND_LINES: [&str; 2] = ["inbound connection closed", "inbound handshake failed"];

/// The debug line of a Service at the close of a linked Session.
const CLOSE_LINE: &str = "linked session closed";

/// The reason of a close line when the liveness check ended the
/// Session.
const SILENT_REASON: &str = "reason=\"peer_silent\"";

/// The text without its runs of white space: the screen of a terminal
/// breaks a long line.
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The count of the open Sessions of the Service of `dir`, from
/// `status --json`.
async fn session_count(dir: &Path) -> Option<u64> {
    let output = lptr(dir, &["status", "--json"]).await;
    serde_json::from_slice::<serde_json::Value>(&output.stdout)
        .ok()?
        .get("sessions")?
        .as_u64()
}

/// Whether the trust file of `dir` holds a record of `peer`.
fn holds_record(dir: &Path, peer: &str) -> bool {
    let text = std::fs::read_to_string(dir.join("trust.json")).unwrap_or_default();
    let value: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    value["peers"]
        .as_array()
        .is_some_and(|peers| peers.iter().any(|record| record["device_id"] == peer))
}

/// The count of the lines of B that tell that an inbound connection
/// reached the handshake of B.
fn b_inbound_lines(two: &Services) -> usize {
    INBOUND_LINES
        .iter()
        .map(|text| two.b_lines_with(text))
        .sum()
}

/// The Tailcat Path is the only Path of A to B. A holds a terminal
/// session on B. B then runs `command` with the prefix of A, and the
/// trust store of B loses the record of A.
///
/// The terminal session of A ends with the lost-Session line within
/// 10 s, not with a stall. A logs the close of its Session, and no close
/// by the liveness check. Within 10 s B holds no Session and no peer
/// file of A. A `point ping` of A over the Tailcat network then fails,
/// and no connection of A reaches the handshake of B. So the tunnel
/// server of B gave the client of A no tunnel.
async fn assert_trust_loss_ends_the_tunnel(two: &Services, command: &[&str]) {
    let catalog = Catalog::english();
    let (a_prefix, b_prefix) = (
        two.a.device_id().full()[..12].to_string(),
        two.b_id.full()[..12].to_string(),
    );
    let work = two.b_dir.path().join("work");
    std::fs::create_dir(&work).expect("the work folder of B must exist");
    let work = work.display().to_string();
    let dir = two.a.dir().to_path_buf();
    let (mut shell, seen) = tokio::task::spawn_blocking(move || {
        let mut shell = PtyClient::spawn(
            &dir,
            &[
                "terminal", "new", &b_prefix, "--name", "keep", "--cwd", &work, "--shell",
                "/bin/sh",
            ],
            &[],
            80,
            24,
        );
        shell.type_bytes(b"echo line-$((6*7))\r");
        let seen = shell.wait_text("line-42", COMMAND_BOUND);
        (shell, seen)
    })
    .await
    .expect("the terminal task must end");
    assert!(seen, "the shell of B answers: {}", shell.screen_text());
    let a_net = profile_id(&two.a_profile());
    assert_eq!(
        a_session_profile(two).as_deref(),
        Some(a_net.as_str()),
        "the terminal session uses the Tailcat Path"
    );

    let closes_before = two.log.lines_with(CLOSE_LINE).len();
    let clock = Instant::now();
    let mut args = command.to_vec();
    args.push(&a_prefix);
    let output = lptr(two.b_dir.path(), &args).await;
    assert!(
        output.status.success(),
        "the command of B passes: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let (screen, status) = tokio::task::spawn_blocking(move || {
        let mut shell = shell;
        let status = shell.wait_exit(DROP_BOUND + Duration::from_secs(5));
        (shell.screen_text(), status)
    })
    .await
    .expect("the terminal task must end");
    let ended = clock.elapsed();
    assert!(
        ended < DROP_BOUND,
        "the terminal session ends within 10 s: {ended:?}"
    );
    assert_eq!(
        status.and_then(|status| status.code()),
        Some(1),
        "the lost Session exits with 1"
    );
    assert!(
        squash(&screen).contains(&squash(&catalog.get("error-session-lost"))),
        "the client reports the lost Session: {screen}"
    );
    // The close of B reaches A through the tunnel. So A ends its Session
    // by the close, and not by its liveness check.
    let closed = wait_until(DROP_BOUND, || {
        two.log.lines_with(CLOSE_LINE).len() > closes_before
    })
    .await;
    let closes = two.log.lines_with(CLOSE_LINE);
    assert!(closed, "A logs the close of its Session: {closes:?}");
    assert!(
        closes.iter().all(|line| !line.contains(SILENT_REASON)),
        "A does not end its Session by the liveness check: {closes:?}"
    );

    let b_file = two.b_file();
    let left = DROP_BOUND.saturating_sub(clock.elapsed());
    let mut sessions = session_count(two.b_dir.path()).await;
    while (sessions != Some(0) || b_file.exists()) && clock.elapsed() < DROP_BOUND {
        tokio::time::sleep(Duration::from_millis(250)).await;
        sessions = session_count(two.b_dir.path()).await;
    }
    eprintln!("the drop: {:?} of a bound of {left:?}", clock.elapsed());
    assert_eq!(sessions, Some(0), "B holds no Session after 10 s");
    assert!(!b_file.exists(), "B holds no peer file of A after 10 s");
    assert!(
        !holds_record(two.b_dir.path(), &two.a.device_id().full()),
        "the trust store of B holds no record of A"
    );

    let inbound = b_inbound_lines(two);
    let pinged = lptr(
        two.a.dir(),
        &["point", "ping", "--network", NETWORK, &two.b_id.full()],
    )
    .await;
    assert_ne!(pinged.status.code(), Some(0), "the ping of A fails");
    // A reader thread fills the log of B, so a late line can come.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        b_inbound_lines(two),
        inbound,
        "no connection of A reaches the handshake of B"
    );
    assert_eq!(two.session_id(), None, "A holds no Session with B");
}

/// The Tailcat Path is the only Path of A to B. A holds a terminal
/// session on B. B runs `point remove` of A. Within 10 s the terminal
/// session ends with the lost-Session line. B then holds no Session and
/// no peer file of A. A ping of A over the Tailcat network fails, and
/// no connection reaches the handshake of B.
///
/// Falsification: let `TailcatPaths::apply_peers` keep the peer file of
/// a Point with no record. The file then stays, and the test goes RED.
#[test]
fn lan_tailcat_point_remove_ends_the_tunnel_within_ten_seconds() {
    run_case(|relay| async move {
        let two = tailcat_only(&relay).await;
        assert_trust_loss_ends_the_tunnel(&two, &["point", "remove"]).await;
    });
}

/// The Tailcat Path is the only Path of A to B. B holds a grant of A,
/// and no control link to A. A holds a terminal session on B. B runs
/// `grant revoke` of A, and with no link left the record of A goes.
/// Within 10 s the terminal session ends with the lost-Session line. B
/// then holds no Session and no peer file of A. A ping of A over the
/// Tailcat network fails, and no connection reaches the handshake of B.
///
/// Falsification: let `TailcatPaths::follow_trust` skip its call of
/// `apply_peers`. The peer file of A then stays in B, and the test goes
/// RED.
#[test]
fn lan_tailcat_a_revoke_with_no_link_left_ends_the_tunnel() {
    run_case(|relay| async move {
        let two = tailcat_only_with(Services::start_one_way(&relay)).await;
        assert_eq!(
            link_directions(two.b_dir.path(), &two.a.device_id().full()),
            (true, false),
            "B holds a grant of A and no control link"
        );
        assert_trust_loss_ends_the_tunnel(&two, &["grant", "revoke"]).await;
    });
}

/// The Tailcat Path is the only Path of A to B. B holds a grant of A and
/// also controls A, and A grants B. B runs `grant revoke` of A, and the
/// control link keeps the record of A.
///
/// A command of B on A then passes over the tunnel. A command of A on B
/// fails at the stream gate of B with the grant error. After both
/// commands B still holds the peer file of A, and the node of B still
/// lists A.
///
/// Falsification: let `TailcatPaths::apply_peers` give the node only the
/// peers whose record holds a grant. The record of B on A holds no grant
/// before the test adds one. A then never lists B, and the setup goes
/// RED at the peer file check.
#[test]
fn lan_tailcat_a_revoke_with_a_link_left_keeps_the_tunnel() {
    run_case(|relay| async move {
        let two = tailcat_only(&relay).await;
        // A runs inside the test process. Its session holder runs from
        // the `lptr` binary of this build.
        two.a
            .daemon()
            .terminal()
            .set_holder_exe(assert_cmd::cargo::cargo_bin("lptr"));
        let a_full = two.a.device_id().full();
        {
            let mut store = two
                .a
                .daemon()
                .trust_store()
                .lock()
                .expect("the trust store lock must hold");
            let key = store
                .get(&two.b_id)
                .expect("A holds the record of B")
                .public_key_spki
                .clone();
            store
                .add_grant(&two.b_id, &key, "b", 1000)
                .expect("A grants B");
        }
        assert_eq!(
            link_directions(two.b_dir.path(), &a_full),
            (true, true),
            "B holds a grant of A and controls A"
        );
        let (a_prefix, b_prefix) = (a_full[..12].to_string(), two.b_id.full()[..12].to_string());
        let revoked = lptr(two.b_dir.path(), &["grant", "revoke", &a_prefix]).await;
        assert!(
            revoked.status.success(),
            "the revoke of B passes: {}",
            String::from_utf8_lossy(&revoked.stderr)
        );
        assert_eq!(
            link_directions(two.b_dir.path(), &a_full),
            (false, true),
            "the control link keeps the record of A"
        );
        // The trust watch of B acts within milliseconds. The wait gives a
        // wrong drop the time to land before the commands.
        tokio::time::sleep(Duration::from_secs(2)).await;

        let b_net = profile_id(&two.b_profile());
        let a_work = two.a.dir().join("work");
        std::fs::create_dir(&a_work).expect("the work folder of A must exist");
        let a_work = a_work.display().to_string();
        let exec = lptr(
            two.b_dir.path(),
            &[
                "terminal",
                "exec",
                &a_prefix,
                "--cwd",
                &a_work,
                "--",
                "echo kept-$((6*7))",
            ],
        )
        .await;
        assert_eq!(
            exec.status.code(),
            Some(0),
            "the command of B on A passes: {}",
            String::from_utf8_lossy(&exec.stderr)
        );
        assert_eq!(String::from_utf8_lossy(&exec.stdout), "kept-42\n");
        let b_tailcat_line = format!(
            "session dialed (peer {}, network {b_net})",
            two.a.short_id()
        );
        assert!(
            wait_until(EXCHANGE_WAIT, || two.b_lines_with(&b_tailcat_line) >= 1).await,
            "B dialed A over its Tailcat profile"
        );

        let refused_before = two.b_lines_with("link refused");
        let b_work = two.b_dir.path().display().to_string();
        let refused = lptr(
            two.a.dir(),
            &[
                "terminal", "exec", &b_prefix, "--cwd", &b_work, "--", "echo", "no",
            ],
        )
        .await;
        assert_eq!(refused.status.code(), Some(1), "the command of A fails");
        assert!(
            String::from_utf8_lossy(&refused.stderr)
                .contains(&Catalog::english().get("error-no-grant")),
            "the command of A gets the grant error: {}",
            String::from_utf8_lossy(&refused.stderr)
        );
        assert!(
            wait_until(EXCHANGE_WAIT, || {
                two.b
                    .captured_stderr()
                    .iter()
                    .filter(|line| line.contains("link refused") && line.contains("no_grant"))
                    .count()
                    > 0
                    && two.b_lines_with("link refused") > refused_before
            })
            .await,
            "the stream gate of B refuses the command with no grant"
        );

        assert!(two.b_file().exists(), "B still holds the peer file of A");
        assert!(
            load_peer(&two.b_profile(), &two.a.device_id()).is_some(),
            "the peer file of A still parses"
        );
        assert!(
            node_lists_a_peer(two.b_dir.path()).await,
            "the node of B still lists A"
        );
    });
}

/// The least time of a dial that gets no answer. The library gives up
/// after 10 s. A refused dial ends much sooner.
const NO_ANSWER_MIN: Duration = Duration::from_secs(9);

/// The count of the inbound lines of A.
fn a_inbound_lines(two: &Services) -> usize {
    INBOUND_LINES
        .iter()
        .map(|text| two.log.lines_with(text).len())
        .sum()
}

/// The count of the Sessions of A.
fn a_sessions(two: &Services) -> usize {
    two.a
        .daemon()
        .sessions()
        .lock()
        .expect("the session table lock must hold")
        .len()
}

/// Start a bare Tailcat node in the test process, on the test relay
/// server. The node stands for a third Point C that runs no Service.
fn bare_node(relay: &TestRelay) -> TailcatNode {
    let (node_key, psk) = new_keys().expect("the node keys");
    let (check_key, _) = new_keys().expect("the check key");
    TailcatNode::start(&TailcatConfig {
        node_key,
        psk,
        check_key,
        relay: TailcatRelay::Region(relay.region().to_owned()),
    })
    .unwrap_or_else(|e| panic!("the bare node must start: {e}"))
}

/// Give the bare node `c` an entry with the token `token` and the own
/// client key `key`. Dial port 47100 of that entry, and give the result
/// and the time of the dial.
async fn dial_from(c: &TailcatNode, token: &str, key: &str) -> (ConnResult, Duration) {
    let (far_key, _) = new_keys().expect("the far key");
    c.set_peers(vec![TailcatPeer {
        name: "a".to_owned(),
        token: token.to_owned().into(),
        client_key: client_public_key(&far_key).expect("the public key"),
        own_client_key: key.to_owned().into(),
    }])
    .expect("the entry of C must set");
    let started = Instant::now();
    let dialed = c.dial_entry(token, key, DEFAULT_PORT).await;
    (dialed, started.elapsed())
}

/// A and B finished the exchange. C holds the token of A, which B saved,
/// and a client key of its own. The allow list of A does not hold that
/// key.
///
/// The dial of C gets no answer: it fails after the limit of the
/// library. A writes no inbound line, and its Session count stays.
///
/// Falsification: let the allow list of A take each key. The dial of
/// C then reaches A, and the test goes RED.
#[test]
fn lan_tailcat_a_copied_token_with_an_unknown_key_gets_no_tunnel() {
    run_case(|relay| async move {
        let two = tailcat_only(&relay).await;
        let (_, b_file) = two
            .both_files(EXCHANGE_WAIT)
            .await
            .expect("both peer files must parse");
        let (sessions, inbound) = (a_sessions(&two), a_inbound_lines(&two));
        let c = bare_node(&relay);
        let (key, _) = new_keys().expect("the client key of C");
        let (dialed, elapsed) = dial_from(&c, b_file.peer_token(), &key).await;
        assert!(
            dialed.is_err(),
            "a key outside the allow list gets no tunnel"
        );
        assert!(
            elapsed >= NO_ANSWER_MIN && elapsed <= DIAL_BOUND + Duration::from_secs(5),
            "the dial fails at the limit of the library, not at a refusal: {elapsed:?}"
        );
        assert_eq!(a_inbound_lines(&two), inbound, "A gave no answer");
        assert_eq!(a_sessions(&two), sessions, "A holds no Session with C");
        c.close().await;
    });
}

/// A and B finished the exchange. C holds the token of A and the
/// client key of B for A, as B saved them. C has a device key of its
/// own.
///
/// The tunnel server of A admits the key. The handshake then fails,
/// because C cannot prove the Device ID of B. A starts no Session with
/// C, and A logs the failed handshake.
///
/// Falsification: let the verifier of A take each device key. The
/// handshake of C then passes, and the test goes RED.
#[test]
fn lan_tailcat_an_admitted_key_with_another_device_id_starts_no_session() {
    run_case(|relay| async move {
        let two = tailcat_only(&relay).await;
        let (_, b_file) = two
            .both_files(EXCHANGE_WAIT)
            .await
            .expect("both peer files must parse");
        let (sessions, inbound) = (a_sessions(&two), a_inbound_lines(&two));
        let c = bare_node(&relay);
        let (dialed, _) = dial_from(&c, b_file.peer_token(), b_file.own_client_key()).await;
        let Ok(conn) = dialed else {
            panic!("the tunnel server of A admits the client key of B");
        };
        let signer = Arc::new(SoftwareSigner::generate().expect("the device key of C"));
        let c_id = DeviceId::from_spki(signer.public_key().as_bytes());
        let config = lptr_secure::client_config(signer, ClientPolicy::Target(two.a.device_id()))
            .expect("the dialer configuration must build");
        // TLS 1.3 ends the handshake of the dialer before the listener
        // checks the dialer key. The refusal of A then ends the stream
        // within the bound. A read that waits past the bound fails.
        let refused = match lptr_secure::connect(conn, config, DialKind::Linked).await {
            Err(_) => true,
            Ok((mut stream, _)) => {
                use tokio::io::AsyncReadExt;
                let mut buf = [0u8; 64];
                matches!(
                    tokio::time::timeout(DROP_BOUND, stream.read(&mut buf)).await,
                    Ok(Ok(0) | Err(_))
                )
            }
        };
        assert!(refused, "A refuses the handshake of C");
        assert!(
            wait_until(DROP_BOUND, || a_inbound_lines(&two) > inbound).await,
            "A logs the failed handshake"
        );
        let with_c = two
            .a
            .daemon()
            .sessions()
            .lock()
            .expect("the session table lock must hold")
            .get(&c_id)
            .is_some();
        assert!(!with_c, "A starts no Session with C");
        assert_eq!(a_sessions(&two), sessions, "the Session count of A stays");
        c.close().await;
    });
}

/// The least time of the drop or the list in the tests of a silent
/// tunnel. A step that does not wait for the tunnel records comes much
/// sooner.
const SILENT_DROP_MIN: Duration = Duration::from_millis(4000);

/// The most time of the drop or the list in the tests of a silent
/// tunnel. The wait for the tunnel records ends at its bound of 5 s.
const SILENT_DROP_MAX: Duration = Duration::from_millis(7000);

/// A and B finished the exchange. C holds the token of A and the client
/// key of B for A, as B saved them. C dials A and holds the tunnel open
/// with no handshake. So the node of A holds a tunnel record of the key
/// of B. A then runs `point remove` of B.
///
/// The drop of B waits for the end of each tunnel record of its key. The
/// record of C does not end, so the wait ends at its bound of 5 s. The
/// peer file of B on A goes after 4 s and before 7 s.
///
/// Falsification: let `TailcatPaths::follow_trust` skip its wait for the
/// tunnel records. The file then goes at once, and the test goes RED.
/// Let the wait have a deadline 3600 s later. The file then stays past
/// 7 s, and the test goes RED.
#[test]
fn lan_tailcat_a_silent_tunnel_of_a_removed_key_holds_the_drop_until_the_bound() {
    run_case(|relay| async move {
        let two = tailcat_only(&relay).await;
        let (_, b_file) = two
            .both_files(EXCHANGE_WAIT)
            .await
            .expect("both peer files must parse");
        let c = bare_node(&relay);
        let (far_key, _) = new_keys().expect("the far key");
        let token = b_file.peer_token().to_string();
        let key = b_file.own_client_key().to_string();
        c.set_peers(vec![TailcatPeer {
            name: "a".to_owned(),
            token: token.clone().into(),
            client_key: client_public_key(&far_key).expect("the public key"),
            own_client_key: key.clone().into(),
        }])
        .expect("the entry of C must set");
        let dialed = c.dial_entry(&token, &key, DEFAULT_PORT).await;
        let Ok(conn) = dialed else {
            panic!("the tunnel server of A admits the client key of B");
        };
        tokio::time::sleep(Duration::from_millis(500)).await;
        let a_file = two.a_file();
        assert!(a_file.exists(), "A holds the peer file of B");
        let b_prefix = two.b_id.full()[..12].to_string();
        let clock = Instant::now();
        let out = lptr(two.a.dir(), &["point", "remove", &b_prefix]).await;
        let mut dropped = None;
        while clock.elapsed() < Duration::from_secs(25) && dropped.is_none() {
            if !a_file.exists() {
                dropped = Some(clock.elapsed());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(conn);
        c.close().await;
        assert!(
            out.status.success(),
            "the remove of B passes: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let dropped = dropped.expect("the peer file of B goes within 25 s");
        assert!(
            dropped >= SILENT_DROP_MIN,
            "the drop waits for the tunnel record of the key: {dropped:?}"
        );
        assert!(
            dropped < SILENT_DROP_MAX,
            "the wait for the tunnel records ends at its bound: {dropped:?}"
        );
    });
}

/// A and B finished the exchange. A also holds the record of a Point D
/// with no Service and no peer file. C holds the token of A and the
/// client key of B for A, as B saved them. C dials A and holds the
/// tunnel open with no handshake. So the node of A holds a tunnel record
/// of the old key of B.
///
/// The peer file of B on A then gets a new client key. B keeps its
/// entry, so B is a kept Point. `point remove` of D wakes the follow
/// task of the trust store. The old key of B leaves the list. The list
/// waits for the end of each tunnel record of that key. The record of C
/// does not end, so the wait ends at its bound of 5 s. The list reaches
/// the node after 4 s and before 7 s. The node then refuses the old key
/// and admits the new key.
///
/// Falsification: let `TailcatPaths::follow_trust` keep the old key of a
/// kept Point out of its wait. The list then goes at once, and the test
/// goes RED. Let the wait read the new key in place of the old key. The
/// list then goes at once too, and the test goes RED.
#[test]
fn lan_tailcat_a_silent_tunnel_of_the_old_key_of_a_kept_point_holds_the_list_until_the_bound() {
    run_case(|relay| async move {
        let two = tailcat_only(&relay).await;
        let (_, b_file) = two
            .both_files(EXCHANGE_WAIT)
            .await
            .expect("both peer files must parse");
        let d_dir = tempfile::TempDir::new().expect("the data folder of D must exist");
        write_identity(d_dir.path());
        let d_id = two.a.seed_peer_record(d_dir.path(), "d");
        let token = b_file.peer_token().to_string();
        let old_key = b_file.own_client_key().to_string();
        let c = bare_node(&relay);
        let (dialed, _) = dial_from(&c, &token, &old_key).await;
        let Ok(conn) = dialed else {
            panic!("the tunnel server of A admits the client key of B");
        };
        tokio::time::sleep(Duration::from_millis(500)).await;
        let (new_key, _) = new_keys().expect("the new client key of B");
        let a_file = two.a_file();
        let mut file: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&a_file).expect("A holds the peer file of B"))
                .expect("the peer file of B parses");
        file["peer_client_key"] = client_public_key(&new_key).expect("the public key").into();
        std::fs::write(
            &a_file,
            serde_json::to_vec(&file).expect("the peer file serializes"),
        )
        .expect("the peer file of B is written");
        let hold = two
            .a
            .daemon()
            .tailcat_paths()
            .offers()
            .hold_for_test(PathStop::PeerList);
        let d_prefix = d_id.full()[..12].to_string();
        let clock = Instant::now();
        let out = lptr(two.a.dir(), &["point", "remove", &d_prefix]).await;
        let reached = wait_until(Duration::from_secs(25), || hold.is_reached())
            .await
            .then(|| clock.elapsed());
        if reached.is_some() {
            hold.release();
        }
        drop(conn);
        c.close().await;
        assert!(
            out.status.success(),
            "the remove of D passes: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let reached = reached.expect("the list reaches the node of A within 25 s");
        eprintln!("the list reached the node of A after {reached:?}");
        assert!(
            reached >= SILENT_DROP_MIN,
            "the list waits for the tunnel record of the old key: {reached:?}"
        );
        assert!(
            reached < SILENT_DROP_MAX,
            "the wait for the tunnel records ends at its bound: {reached:?}"
        );
        let old = bare_node(&relay);
        let (old_dial, _) = dial_from(&old, &token, &old_key).await;
        let old_refused = old_dial.is_err();
        drop(old_dial);
        old.close().await;
        let new = bare_node(&relay);
        let (new_dial, _) = dial_from(&new, &token, &new_key).await;
        let new_admitted = new_dial.is_ok();
        drop(new_dial);
        new.close().await;
        assert!(old_refused, "the node of A refuses the old client key of B");
        assert!(new_admitted, "the node of A admits the new client key of B");
    });
}
