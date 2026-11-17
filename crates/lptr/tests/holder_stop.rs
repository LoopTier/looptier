//! CLI tests of `lptr holder stop`: the refusal, the dry run, the forced
//! stop, no holder, a remote Point, the grant refusal, and an old holder.
//!
//! The Target of a fixture runs inside the test process, and its holder
//! runs from the `lptr` binary of this build. A Controller starts the
//! sessions on the Target. `holder stop` without a Point runs on the own
//! Point of its data directory. Every command reads a CLI config folder
//! of its own, so no command reads the default Point of the user.

#![cfg(target_os = "linux")]

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::holders::{HolderGuard, alive, holder_pids, wait_until};
use common::pty::{PTY_BOUND, PtyClient};
use common::services::{Fixture, Guard, Output, controller_name, wait_for_output};
use lptr::i18n::Catalog;
use tempfile::TempDir;

/// The bound of a forced stop.
const STOP_BOUND: Duration = Duration::from_secs(5);

/// Run `lptr` against a data directory with a config folder of its own.
async fn run(data_dir: &Path, config: &Path, arguments: &[&str]) -> Output {
    let mut command = Fixture::command(data_dir, "C");
    command
        .env("LPTR_CONFIG_DIR", config)
        .env_remove("LPTR_POINT")
        .args(arguments);
    wait_for_output(Guard::new(
        command.spawn().expect("the lptr binary must start"),
    ))
    .await
}

/// A fixture whose Target serves the sessions `alpha` and `beta`, and a
/// config folder for the commands of the case.
struct Bench {
    fixture: Fixture,
    config: TempDir,
}

impl Bench {
    /// Start the fixture and the two sessions.
    async fn start() -> Self {
        let fixture = Fixture::start(1).await;
        let bench = Self {
            fixture,
            config: TempDir::new().expect("the config folder must exist"),
        };
        for name in ["alpha", "beta"] {
            let started = bench
                .controller(&[
                    "terminal",
                    "new",
                    &bench.prefix(),
                    "-d",
                    "--name",
                    name,
                    "--shell",
                    "/bin/sh",
                ])
                .await;
            assert_eq!(started.code, 0, "{name}: {}", started.stderr);
        }
        bench.fixture.wait_entries(2).await;
        bench
    }

    /// The prefix of the Target.
    fn prefix(&self) -> String {
        self.fixture.target_prefix()
    }

    /// Run one command of the Controller.
    async fn controller(&self, arguments: &[&str]) -> Output {
        run(
            self.fixture.controllers[0].dir(),
            self.config.path(),
            arguments,
        )
        .await
    }

    /// Run one command on the Target, its own Point.
    async fn target(&self, arguments: &[&str]) -> Output {
        run(self.fixture.target.dir(), self.config.path(), arguments).await
    }

    /// The name, the ID, and the shell process of each session.
    async fn sessions(&self) -> Vec<(String, String, i32)> {
        let listed = self
            .controller(&["terminal", "list", &self.prefix(), "--json"])
            .await;
        assert_eq!(listed.code, 0, "{}", listed.stderr);
        let json: serde_json::Value =
            serde_json::from_slice(&listed.stdout).expect("the list must be JSON");
        json["sessions"]
            .as_array()
            .expect("the list holds sessions")
            .iter()
            .map(|session| {
                (
                    session["name"].as_str().unwrap_or_default().to_string(),
                    session["id"].as_str().unwrap_or_default().to_string(),
                    session["shell_pid"]
                        .as_i64()
                        .and_then(|pid| i32::try_from(pid).ok())
                        .expect("the list names the shell"),
                )
            })
            .collect()
    }
}

/// The line of one session of a stop.
fn session_line(name: &str, id: &str) -> String {
    format!("  {name} (${id}), a terminal session")
}

/// Open sessions refuse the stop, and the refusal names each session.
///
/// The Target serves `alpha` and `beta`. `holder stop` exits 1 with the
/// `sessions_open` line. Each session follows with its name and its ID.
/// Both sessions and the holder still run.
///
/// Falsification: let `decide_stop` stop with sessions and no flag. The
/// stop then exits 0, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sessions_refuse_the_stop_and_name_each() {
    let bench = Bench::start().await;
    let sessions = bench.sessions().await;
    let holders = holder_pids(bench.fixture.target.dir());
    assert_eq!(holders.len(), 1, "one holder: {holders:?}");

    let refused = bench.target(&["holder", "stop"]).await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    let open = Catalog::english().get("error-sessions-open");
    assert!(
        refused.stderr.contains(&format!("error: {open}")),
        "the sessions_open line: {}",
        refused.stderr
    );
    for (name, id, _) in &sessions {
        assert!(
            refused.stderr.contains(&session_line(name, id)),
            "the refusal names {name}: {}",
            refused.stderr
        );
    }
    assert_eq!(bench.sessions().await.len(), 2, "both sessions run");
    for (_, _, shell) in &sessions {
        assert!(alive(*shell), "the shell {shell} runs");
    }
    assert!(alive(holders[0]), "the holder runs");
}

/// A dry run lists each session and stops nothing.
///
/// `holder stop --dry-run` exits 0. It prints the count line and one line
/// per session with its name and its ID. Both sessions still run.
///
/// Falsification: let `decide_stop` stop on a dry run with `force`
/// unset and no session check. The sessions then end, and the case goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_lists_and_stops_nothing() {
    let bench = Bench::start().await;
    let sessions = bench.sessions().await;

    let dry = bench.target(&["holder", "stop", "--dry-run"]).await;
    assert_eq!(dry.code, 0, "{}", dry.stderr);
    let mut expected = vec!["the stop ends 2 sessions:".to_string()];
    expected.extend(sessions.iter().map(|(name, id, _)| session_line(name, id)));
    assert_eq!(dry.lines(), expected, "the list of the dry run");
    assert_eq!(bench.sessions().await, sessions, "both sessions run");
}

/// A forced stop ends the holder and each session, and an attached
/// client gets `holder_lost`.
///
/// One interactive client attaches to `alpha`. `holder stop --force` exits
/// 0 within 5 s with the stop line and the count 2. The holder process
/// and both shells are gone. The client exits 1 with the `holder_lost`
/// line.
///
/// Falsification: let `stop_holder` of the Service skip the request to
/// the holder. The holder then runs on, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn force_ends_the_holder_and_the_clients_get_holder_lost() {
    let bench = Bench::start().await;
    let sessions = bench.sessions().await;
    let holders = holder_pids(bench.fixture.target.dir());
    assert_eq!(holders.len(), 1, "one holder: {holders:?}");
    let mut client = PtyClient::spawn(
        bench.fixture.controllers[0].dir(),
        &["terminal", "attach", &bench.prefix(), "alpha"],
        &[(
            "LPTR_CONFIG_DIR",
            &bench.config.path().display().to_string(),
        )],
        120,
        30,
    );
    client.type_bytes(b"echo ready-$((6*7))\r");
    assert!(
        client.wait_text("ready-42", PTY_BOUND),
        "the shell must answer: {}",
        client.screen_text()
    );

    let start = Instant::now();
    let forced = bench.target(&["holder", "stop", "--force"]).await;
    let took = start.elapsed();
    assert_eq!(forced.code, 0, "{}", forced.stderr);
    assert!(took < STOP_BOUND, "the stop took {took:?}");
    assert_eq!(
        forced.lines(),
        ["the session holder stopped, and 2 sessions ended"]
    );
    assert!(
        wait_until(STOP_BOUND, || !alive(holders[0])),
        "the holder process is gone"
    );
    for (_, _, shell) in &sessions {
        assert!(
            wait_until(STOP_BOUND, || !alive(*shell)),
            "the shell {shell} is gone"
        );
    }
    let status = client.wait_exit(PTY_BOUND).expect("the client must end");
    assert_eq!(status.code(), Some(1), "{}", client.screen_text());
    let lost = Catalog::english().get("error-holder-lost");
    assert!(
        client.joined_text().contains(&lost),
        "the holder_lost line: {}",
        client.raw_text()
    );
}

/// A stop by a signal keeps the end of the session for each client.
///
/// One interactive client attaches to `alpha`. SIGTERM then ends the
/// holder. The client exits 0 with the stop line of its session. It
/// prints no `holder_lost` line.
///
/// Falsification: let `serve` close every pane as for a `holder_stop`.
/// The client then reads `holder_lost`, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_signal_stop_keeps_the_session_end() {
    let bench = Bench::start().await;
    let holders = holder_pids(bench.fixture.target.dir());
    assert_eq!(holders.len(), 1, "one holder: {holders:?}");
    let mut client = PtyClient::spawn(
        bench.fixture.controllers[0].dir(),
        &["terminal", "attach", &bench.prefix(), "alpha"],
        &[(
            "LPTR_CONFIG_DIR",
            &bench.config.path().display().to_string(),
        )],
        120,
        30,
    );
    client.type_bytes(b"echo ready-$((6*7))\r");
    assert!(
        client.wait_text("ready-42", PTY_BOUND),
        "the shell must answer: {}",
        client.screen_text()
    );

    common::holders::send_signal(holders[0], libc::SIGTERM);
    let status = client.wait_exit(PTY_BOUND).expect("the client must end");
    let cat = Catalog::english();
    let text = client.joined_text();
    assert_eq!(status.code(), Some(0), "{}", client.raw_text());
    assert!(
        text.contains(&cat.get1("msg-session-stopped", "name", "alpha")),
        "the stop line of the session: {text}"
    );
    assert!(
        !text.contains(&cat.get("error-holder-lost")),
        "no holder_lost line: {text}"
    );
}

/// With no holder the stop prints the no-holder line and exits 0.
///
/// A forced stop ends the holder of the Target. `holder stop` then exits
/// 0 with the no-holder line, and no holder starts.
///
/// Falsification: let `stop_holder` of the Service treat a missing holder
/// as a failure. The second stop then exits 1, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_holder_says_so_and_exits_zero() {
    let bench = Bench::start().await;
    let forced = bench.target(&["holder", "stop", "--force"]).await;
    assert_eq!(forced.code, 0, "{}", forced.stderr);
    assert!(
        wait_until(STOP_BOUND, || holder_pids(bench.fixture.target.dir())
            .is_empty()),
        "the holder ends"
    );

    let none = bench.target(&["holder", "stop"]).await;
    assert_eq!(none.code, 0, "{}", none.stderr);
    assert_eq!(none.lines(), ["no session holder runs on the point"]);
    assert!(
        holder_pids(bench.fixture.target.dir()).is_empty(),
        "the stop starts no holder"
    );
}

/// `--dry-run` with `--force` is a usage error.
///
/// The parser refuses the two flags together with exit code 2. No request
/// reaches a Service.
///
/// Falsification: drop `conflicts_with` of `--dry-run` in `HolderAction`.
/// The command then reaches the Service, and the exit code assertion goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_with_force_is_a_usage_error() {
    let data = TempDir::new().expect("the data folder must exist");
    let config = TempDir::new().expect("the config folder must exist");
    let both = run(
        data.path(),
        config.path(),
        &["holder", "stop", "--dry-run", "--force"],
    )
    .await;
    assert_eq!(both.code, 2, "{}", both.stderr);
    assert!(
        both.stderr.contains("--dry-run") && both.stderr.contains("--force"),
        "the usage line names both flags: {}",
        both.stderr
    );
}

/// A stop of a remote Point ends the holder of the Target.
///
/// The Controller runs a holder of its own. `holder stop <target> --force`
/// exits 0 with the stop line. The holder of the Target ends, and the
/// holder of the Controller runs on.
///
/// Falsification: let the Target relay the `holder_stop` request to its
/// holder like any request. The stream answer then breaks its order, and
/// the exit code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_stop_ends_the_target_holder() {
    let bench = Bench::start().await;
    let home = TempDir::new().expect("the home must exist");
    let controller_dir = bench.fixture.controllers[0].dir().to_path_buf();
    let _own = common::fake_agent::HomeHolder::start(&controller_dir, home.path(), None);
    let _own_guard = HolderGuard {
        data_dir: controller_dir.clone(),
    };
    let own = holder_pids(&controller_dir);
    assert_eq!(own.len(), 1, "the Controller runs a holder: {own:?}");
    let target = holder_pids(bench.fixture.target.dir());
    assert_eq!(target.len(), 1, "the Target runs a holder: {target:?}");

    let forced = bench
        .controller(&["holder", "stop", &bench.prefix(), "--force"])
        .await;
    assert_eq!(forced.code, 0, "{}", forced.stderr);
    assert_eq!(
        forced.lines(),
        ["the session holder stopped, and 2 sessions ended"]
    );
    assert!(
        wait_until(STOP_BOUND, || !alive(target[0])),
        "the holder of the Target ends"
    );
    assert!(alive(own[0]), "the holder of the Controller runs on");
}

/// A Controller without the terminal grant gets `no_grant`.
///
/// The Target keeps the record of the Controller without a grant.
/// `holder stop <target> --force` exits 1 with the `no_grant` line, and
/// the holder of the Target runs on.
///
/// Falsification: let the gate of the Target admit a terminal stream
/// without a grant. The stop then ends the holder, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_stop_without_grant_gets_no_grant() {
    let bench = Bench::start().await;
    let target = holder_pids(bench.fixture.target.dir());
    assert_eq!(target.len(), 1, "the Target runs a holder: {target:?}");
    bench.fixture.target.seed_record(
        &bench.fixture.controllers[0],
        false,
        false,
        &controller_name(0),
    );

    let refused = bench
        .controller(&["holder", "stop", &bench.prefix(), "--force"])
        .await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    let no_grant = Catalog::english().get("error-no-grant");
    assert!(
        refused.stderr.contains(&no_grant),
        "the no_grant line: {}",
        refused.stderr
    );
    assert!(alive(target[0]), "the holder of the Target runs on");
}

/// `--network` on the own Point is an error of the params.
///
/// `holder stop --network local` without a Point exits 1 with
/// `invalid_params` and the detail `network`.
///
/// Falsification: let the IPC `holder_stop` drop the network check of the
/// own Point. The stop then exits 0 with the no-holder line, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_on_the_own_point_is_invalid_params() {
    let fixture = Fixture::start(1).await;
    let config = TempDir::new().expect("the config folder must exist");
    let refused = run(
        fixture.target.dir(),
        config.path(),
        &["holder", "stop", "--network", "local"],
    )
    .await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert_eq!(
        refused.stderr, "error: invalid command parameters: network\n",
        "the invalid_params line with the detail"
    );
}

/// A holder of the range `1..=3` with one session, and a Service process
/// with a home of its own.
struct OldBench {
    /// The holder process.
    _holder: common::fake_agent::HomeHolder,
    /// The guard that ends every holder of the data directory.
    _guard: HolderGuard,
    /// The Service process.
    _service: common::ServiceProcess,
    /// The process ID of the holder.
    pid: i32,
    /// The config folder of the commands.
    config: TempDir,
    /// The home of the holder and of the Service.
    home: TempDir,
    /// The data directory.
    data: TempDir,
}

impl OldBench {
    /// Start the holder, one session, and the Service.
    ///
    /// The Service reads `XDG_CONFIG_HOME` under its home. With
    /// `socket_unit`, that unit folder holds a file `lptr-holder.socket`.
    async fn start(socket_unit: bool) -> Self {
        use lptr_cap_terminal::session_msg::SessionMsg;
        let data = TempDir::new().expect("the data folder must exist");
        let home = TempDir::new().expect("the home must exist");
        let config = TempDir::new().expect("the config folder must exist");
        let holder = common::fake_agent::HomeHolder::start(data.path(), home.path(), Some("1-3"));
        let guard = HolderGuard {
            data_dir: data.path().to_path_buf(),
        };
        let holders = holder_pids(data.path());
        assert_eq!(holders.len(), 1, "one old holder: {holders:?}");
        let mut connection = lptr_cap_terminal::client::connect(data.path())
            .await
            .expect("the holder answers");
        assert_eq!(connection.version(), 3, "the holder serves version 3");
        connection
            .send(&SessionMsg::SessionNew {
                name: Some("old".to_string()),
                cwd: None,
                shell: Some("/bin/sh".to_string()),
                cols: 80,
                rows: 24,
                attach: false,
                controller: None,
                kind: None,
                agent: None,
                program: None,
            })
            .await
            .expect("the start goes out");
        match tokio::time::timeout(Duration::from_secs(10), connection.recv()).await {
            Ok(Ok(SessionMsg::SessionStarted { .. })) => {}
            other => panic!("the session starts: {other:?}"),
        }
        drop(connection);
        let config_home = home.path().join("config");
        if socket_unit {
            let units = config_home.join("systemd").join("user");
            std::fs::create_dir_all(&units).expect("the unit folder must exist");
            std::fs::write(units.join("lptr-holder.socket"), "[Socket]\n")
                .expect("the socket unit file must exist");
        }
        let service = common::ServiceProcess::builder(data.path())
            .env("HOME", &home.path().display().to_string())
            .env("XDG_CONFIG_HOME", &config_home.display().to_string())
            .without_local_discovery()
            .start();
        Self {
            _holder: holder,
            _guard: guard,
            _service: service,
            pid: holders[0],
            config,
            home,
            data,
        }
    }

    /// Run `holder stop --force` and give the output and its time.
    async fn force_stop(&self) -> (Output, Duration) {
        let start = Instant::now();
        let forced = run(
            self.data.path(),
            self.config.path(),
            &["holder", "stop", "--force"],
        )
        .await;
        (forced, start.elapsed())
    }
}

/// The line of the `holder_lock` error.
fn holder_lock_line() -> String {
    format!("error: {}\n", Catalog::english().get("error-holder-lock"))
}

/// A holder of the range `1..=3` ends by SIGTERM.
///
/// A Service process runs with a home of its own, so its unit folder
/// holds no socket unit. A holder of the range `1..=3` serves one session.
/// That holder has no `holder_stop`. `holder stop --force` exits 0 with
/// the stop line and the count 1, and the holder process is gone.
///
/// Falsification: drop the SIGTERM of the old holder in `stop_holder`.
/// The lock then stays held, and the stop exits 1 after 5 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_holder_stops_by_sigterm() {
    let bench = OldBench::start(false).await;
    let (forced, took) = bench.force_stop().await;
    assert_eq!(forced.code, 0, "{}", forced.stderr);
    assert!(took < STOP_BOUND, "the stop took {took:?}");
    assert_eq!(
        forced.lines(),
        ["the session holder stopped, and 1 session ended"]
    );
    assert!(
        wait_until(STOP_BOUND, || !alive(bench.pid)),
        "the old holder process is gone"
    );
}

/// A lock that stays held after the stop gives `holder_lock`.
///
/// A holder of the range `1..=3` serves one session. A stand-in of the
/// test takes the path of the holder lock and holds it. The stop sends
/// SIGTERM to the holder, and the holder ends. The lock of the stand-in
/// stays held. `holder stop --force` thus exits 1 after the 5 s bound with
/// the line of `holder_lock`. The test allows 7 s.
///
/// Falsification: let `stop_holder` go on after the bound. The stop then
/// exits 0 with the stop line, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lock_that_stays_held_gives_holder_lock() {
    use lptr_cap_terminal::holder::socket::{lock_path, take_lock};
    let bench = OldBench::start(false).await;
    let side = bench.home.path().join("stand-in");
    std::fs::create_dir(&side).expect("the folder of the stand-in lock");
    let _lock = take_lock(&side)
        .expect("the lock test runs")
        .expect("the stand-in lock is free");
    std::fs::rename(lock_path(&side), lock_path(bench.data.path()))
        .expect("the stand-in lock takes the lock path");

    let (forced, took) = bench.force_stop().await;
    assert_eq!(forced.code, 1, "{}", forced.stderr);
    assert_eq!(forced.stderr, holder_lock_line(), "the holder_lock line");
    assert!(
        took >= STOP_BOUND && took < Duration::from_secs(7),
        "the stop ends at the bound: {took:?}"
    );
    assert!(
        wait_until(STOP_BOUND, || !alive(bench.pid)),
        "the holder got SIGTERM and ended"
    );
}

/// A Service with the socket unit file sends no signal.
///
/// The unit folder of the Service holds `lptr-holder.socket`. A holder of
/// the range `1..=3` serves one session. `holder stop --force` sends it no
/// SIGTERM, so its lock stays held. The stop exits 1 after the 5 s bound
/// with the line of `holder_lock`, and the holder runs on.
///
/// Falsification: drop the rule of the socket unit file from
/// `stop_holder`. The holder then gets SIGTERM, and the stop exits 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_socket_unit_file_blocks_the_signal() {
    let bench = OldBench::start(true).await;
    let (forced, took) = bench.force_stop().await;
    assert_eq!(forced.code, 1, "{}", forced.stderr);
    assert_eq!(forced.stderr, holder_lock_line(), "the holder_lock line");
    assert!(
        took >= STOP_BOUND && took < Duration::from_secs(7),
        "the stop ends at the bound: {took:?}"
    );
    assert!(alive(bench.pid), "the holder got no signal and runs on");
}
