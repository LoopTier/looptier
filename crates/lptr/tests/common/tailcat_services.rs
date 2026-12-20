//! Two linked Services with a Tailcat network each, for the Tailcat CLI
//! tests.
//!
//! Point A is a Service in the test process. Point B runs as its own
//! `lptr service run` process. A knows the loopback address of B, so the
//! two link over a Local Path with no discovery daemon. Neither Service
//! advertises on the local network.
//!
//! Each case starts the test relay server in the test process. Both
//! Services read its region through the test variable of the test
//! build, so no case reaches a public relay server.

#![allow(dead_code)]

use super::log_sink::LogSink;
use super::pty::{PTY_BOUND, PtyClient};
use super::seeded::{Markers, write_trust};
use super::services::Service;
use super::tailcat::{OWN_RELAY_HOST, TestRelay, peer_names};
use super::{ServiceProcess, lptr_cmd, write_identity};
use lptr_daemon::network::tailcat::{PeerFile, load_peer};
use lptr_identity::DeviceId;
use lptr_transport::tailcat::{
    NO_PATH_PURPOSE_VAR, set_test_force_relay, set_test_map_url, set_test_relay_region,
};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The bound of one CLI command. It holds the join deadline of an add.
pub const COMMAND_BOUND: Duration = Duration::from_secs(60);

/// The bound of an exchange: both peer files exist inside it.
pub const EXCHANGE_WAIT: Duration = Duration::from_secs(60);

/// The text of the warning of B about the blocked discovery daemon.
pub const BLOCKED_DISCOVERY: &str = "the DNS-SD daemon is not available";

/// The name of the Tailcat network of each Service.
pub const NETWORK: &str = "cat";

/// The detach key of a terminal session: Ctrl-\ and then d.
pub const DETACH: &[u8] = b"\x1cd";

/// The log filter of both Services: the lines of the exchange and of
/// the gate are at the `debug` level.
pub const LOG_FILTER: &str = "info,lptr_daemon=debug";

/// Run one async case body on a runtime of its own.
///
/// The call starts the test relay server. The setter of the test build
/// gives its region to the Service of the test process. The call writes
/// nothing into the environment of the process. B gets the region in
/// the environment of its command.
pub fn run_case<F, Fut>(body: F)
where
    F: FnOnce(TestRelay) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    run_on(TestRelay::start(), body);
}

/// Run one async case body on a runtime of its own with `relay`.
pub fn run_on<F, Fut>(relay: TestRelay, body: F)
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
pub struct Services {
    /// Point B, its own process.
    pub b: ServiceProcess,
    /// The data folder of B.
    pub b_dir: tempfile::TempDir,
    /// The Device of B.
    pub b_id: DeviceId,
    /// Point A, in the test process.
    pub a: Service,
    /// The log of A.
    pub log: LogSink,
    /// The holders of both data folders. The field drops last, after
    /// both Services.
    pub _holders: NoHolderLeft,
}

/// The end of the session holders of the data folders of one test.
///
/// A `terminal exec` on a Point starts a session holder. The holder
/// outlives the Service of the test. The drop ends each holder of the
/// folders, and then checks that no holder of the folders is left. A
/// holder is a process of the `lptr` binary with the exact holder
/// arguments. No other process gets a signal.
pub struct NoHolderLeft(pub Vec<PathBuf>);

impl Drop for NoHolderLeft {
    fn drop(&mut self) {
        for dir in &self.0 {
            super::holders::end_own_holders(dir);
        }
        let left: Vec<i32> = self
            .0
            .iter()
            .flat_map(|dir| super::holders::own_holder_pids(dir))
            .collect();
        if !std::thread::panicking() {
            assert!(left.is_empty(), "no holder of the test is left: {left:?}");
        }
    }
}

impl Services {
    /// Start A and B. A controls B, and B holds no grant on A.
    ///
    /// The record of A in B also holds a control link. A command of B
    /// toward A therefore leaves B and meets the gate of A.
    ///
    /// `older` removes the `path` purpose from the stream table of B, as
    /// in a build before the exchange.
    pub fn start(relay: &TestRelay, older: bool) -> Self {
        Self::start_with_log(relay, older, LOG_FILTER)
    }

    /// Start A and B as [`Services::start`] does, with the log filter
    /// `filter` for both Services.
    pub fn start_with_log(relay: &TestRelay, older: bool, filter: &str) -> Self {
        Self::start_on(relay, older, filter, Some(1_789_000_000))
    }

    /// Start A and B as [`Services::start`] does, but the record of A in
    /// B holds no control link. Only A controls the other Point.
    pub fn start_one_way(relay: &TestRelay) -> Self {
        Self::start_on(relay, false, LOG_FILTER, None)
    }

    /// Start A and B. `b_link` is the control link time of the record of
    /// A in B. `None` gives a record with no control link.
    pub fn start_on(relay: &TestRelay, older: bool, filter: &str, b_link: Option<u64>) -> Self {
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
    pub async fn open_session(&self) -> String {
        let request = lptr_daemon::dial_session_by_id(self.a.daemon(), &self.b_id)
            .await
            .expect("the linked dial of A must pass");
        format!("{:?}", request.id())
    }

    /// The ID of the Session of A with B, or nothing.
    pub fn session_id(&self) -> Option<String> {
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
    pub fn a_profile(&self) -> PathBuf {
        profile_dir(self.a.dir())
    }

    /// The Tailcat profile folder of B.
    pub fn b_profile(&self) -> PathBuf {
        profile_dir(self.b_dir.path())
    }

    /// The peer file of A for B.
    pub fn a_file(&self) -> PathBuf {
        lptr_daemon::network::tailcat::peer_path(&self.a_profile(), &self.b_id)
    }

    /// The peer file of B for A.
    pub fn b_file(&self) -> PathBuf {
        lptr_daemon::network::tailcat::peer_path(&self.b_profile(), &self.a.device_id())
    }

    /// Wait until both peer files parse. Give both, or nothing at the
    /// bound.
    pub async fn both_files(&self, bound: Duration) -> Option<(PeerFile, PeerFile)> {
        let deadline = Instant::now() + bound;
        let (a_profile, b_profile) = (self.a_profile(), self.b_profile());
        let a_id = self.a.device_id();
        loop {
            let a_file = lptr_daemon::network::tailcat::peer_path(&a_profile, &self.b_id);
            let b_file = lptr_daemon::network::tailcat::peer_path(&b_profile, &a_id);
            let files = (a_file.exists() && b_file.exists()).then(|| {
                (
                    load_peer(&a_profile, &self.b_id),
                    load_peer(&b_profile, &a_id),
                )
            });
            // A read that ends after the bound does not count.
            if Instant::now() > deadline {
                return None;
            }
            if let Some((Some(a), Some(b))) = files {
                return Some((a, b));
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Wait until the peer file of B holds a mark. Give both peer files
    /// then, or nothing at the bound. B opens an exchange after the start
    /// of its node, so B, the opener, sets its mark.
    pub async fn b_marked(&self, bound: Duration) -> Option<(PeerFile, PeerFile)> {
        let deadline = Instant::now() + bound;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let files = self.both_files(left).await?;
            if Instant::now() > deadline {
                return None;
            }
            if files.1.confirmed_offer().is_some() {
                return Some(files);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// The count of the open data streams on the Session of A with B.
    pub fn a_streams(&self) -> usize {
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
    pub fn b_lines_with(&self, text: &str) -> usize {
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
    pub fn warnings(&self) -> Vec<String> {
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

/// Wait until `condition` holds. The answer is false at the bound. A
/// hold that comes after the bound does not count.
pub async fn wait_until(bound: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + bound;
    loop {
        let holds = condition();
        if Instant::now() > deadline {
            return false;
        }
        if holds {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// The name of the hold file of a Tailcat dial in a data folder.
const DIAL_HOLD_FILE: &str = "dial-hold";

/// The hold file of the Tailcat dials of the Service of `dir`.
///
/// The file does not exist until a test arms the hold. Each other dial
/// therefore runs with no hold.
pub fn dial_hold_file(dir: &Path) -> PathBuf {
    dir.join(DIAL_HOLD_FILE)
}

/// Start B with the region of the test relay server.
///
/// B takes the name of its hold file from the environment of its
/// command.
pub fn start_b(relay: &TestRelay, dir: &Path, older: bool, filter: &str) -> ServiceProcess {
    let mut builder = relay.service(dir).env("RUST_LOG", filter).env(
        lptr_daemon::tailcat_dial_hold::VAR,
        &dial_hold_file(dir).display().to_string(),
    );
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
pub fn profile_dir(data_dir: &Path) -> PathBuf {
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
pub async fn lptr(dir: &Path, args: &[&str]) -> std::process::Output {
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
pub async fn add_tailcat(dir: &Path) {
    add_tailcat_on(dir, OWN_RELAY_HOST).await;
}

/// Add the Tailcat network with the relay source `relay`. The add must
/// pass.
pub async fn add_tailcat_on(dir: &Path, relay: &str) {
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

/// The tunnel address of the own node of the Service of `dir`, as
/// `network show --json` prints it.
pub async fn own_tunnel_address(dir: &Path) -> String {
    let output = lptr(dir, &["network", "show", NETWORK, "--json"]).await;
    assert!(output.status.success(), "the network show must pass");
    let value: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("the show is JSON");
    value["address"]
        .as_str()
        .expect("the show holds the tunnel address")
        .to_string()
}

/// Wait until the node of the Service of `dir` lists a peer. The answer
/// is false at the bound. A list that comes after the bound does not
/// count.
pub async fn node_lists_a_peer(dir: &Path) -> bool {
    let deadline = Instant::now() + EXCHANGE_WAIT;
    loop {
        let output = lptr(dir, &["network", "peers", NETWORK, "--json"]).await;
        let listed = output.status.success()
            && serde_json::from_slice::<serde_json::Value>(&output.stdout)
                .is_ok_and(|value| !peer_names(&value).is_empty());
        if Instant::now() > deadline {
            return false;
        }
        if listed {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// End the open linked Session of A with B. No new Session opens.
pub fn close_session(two: &Services) {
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

/// The profile ID of a Tailcat profile folder: the name of the folder.
pub fn profile_id(dir: &Path) -> String {
    dir.file_name()
        .and_then(|name| name.to_str())
        .expect("the folder has a name")
        .to_string()
}

/// The profile of the Session of A with B, or nothing.
pub fn a_session_profile(two: &Services) -> Option<String> {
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

/// Two linked Services after an exchange, with the Local Path as the
/// Path of the open Session. Each node lists the other Point.
pub async fn exchanged(relay: &TestRelay) -> Services {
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

/// The test knob holds each tunnel of the test process on the relay
/// server. The drop lifts the knob.
pub struct ForceRelay;

impl ForceRelay {
    /// Hold each tunnel of the test process on the relay server.
    pub fn on() -> Self {
        set_test_force_relay(true);
        Self
    }
}

impl Drop for ForceRelay {
    fn drop(&mut self) {
        set_test_force_relay(false);
    }
}

/// Two linked Services with a Tailcat Path as the only Path, and the
/// knob on. A opens a terminal session on B over the Tailcat Path, and
/// types one line. The shell of B answers the line.
pub async fn relayed(relay: &TestRelay) -> (Services, ForceRelay) {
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

/// The bound of the return of a Path after a restart.
pub const RESTART_PING_BOUND: Duration = Duration::from_secs(120);

/// The time between two pings after a restart.
pub const PING_STEP: Duration = Duration::from_secs(5);

/// The `network show --json` answer of the Service of `dir`.
pub async fn shown(dir: &Path) -> serde_json::Value {
    let output = lptr(dir, &["network", "show", NETWORK, "--json"]).await;
    assert!(
        output.status.success(),
        "the network show must pass: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("the show is JSON")
}

/// Wait until the Tailcat network of `dir` reads `joined`. Give the last
/// answer of `network show`. An answer that comes after the bound does
/// not count: the answer is then `{"late": <answer>}`, with no state.
pub async fn wait_shown_joined(dir: &Path) -> serde_json::Value {
    let deadline = Instant::now() + EXCHANGE_WAIT;
    loop {
        let value = shown(dir).await;
        if Instant::now() > deadline {
            return serde_json::json!({ "late": value });
        }
        if value["state"] == "joined" || Instant::now() == deadline {
            return value;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Run `point ping peer` on the Service of `dir` every 5 s until it
/// passes. Give the time from `since` to the pass. Give nothing when no
/// ping passes within 2 minutes of `since`. A pass that comes after the
/// bound does not count.
pub async fn ping_until_pass(dir: &Path, peer: &str, since: Instant) -> Option<Duration> {
    loop {
        let output = lptr(dir, &["point", "ping", peer]).await;
        let elapsed = since.elapsed();
        if elapsed > RESTART_PING_BOUND {
            return None;
        }
        if output.status.success() {
            return Some(elapsed);
        }
        if since.elapsed() + PING_STEP > RESTART_PING_BOUND {
            return None;
        }
        tokio::time::sleep(PING_STEP).await;
    }
}

/// Start A and B, and let each hold the token of the other. The Local
/// Path of A to B then goes away, and the open Session closes. B never
/// had a Local Path to A. The Tailcat Path is then the only Path.
///
/// The listener gives A the values of the handshake, so the node of A
/// accepts the dial of B.
pub async fn tailcat_only(relay: &TestRelay) -> Services {
    tailcat_only_with(Services::start(relay, false)).await
}

/// Give `two` the Tailcat Path as its only Path, as [`tailcat_only`]
/// does.
pub async fn tailcat_only_with(mut two: Services) -> Services {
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

/// Whether the discovery cache of A holds an entry of B.
pub fn a_finds_b_on_the_local_network(two: &Services) -> bool {
    two.a
        .daemon()
        .discovery_cache()
        .lock()
        .expect("the discovery cache lock")
        .contains(&two.b_id)
}

/// The JSON rows of `network peers cat --json` on the Service of `dir`.
pub async fn peer_rows(dir: &Path) -> Vec<serde_json::Value> {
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
