//! CLI tests of the restart policy and the stop path on Linux: the
//! terminal session rule of `restart`, `stop`, `uninstall`, and a
//! reinstall; the `service status` fields; the restart policy keys of
//! the installed unit.
//!
//! The fake `systemctl` and `loginctl` scripts of the harness record
//! their calls and answer as each case sets them. A real Service answers
//! `service_info` and `process_list` where a case needs one. The session
//! cases run one Target and one Controller inside the test process; the
//! Target starts its session holder from the `lptr` binary of this build.

#![cfg(target_os = "linux")]

mod common;

use common::holders::{HolderGuard, holder_pids, parent_of};
use common::services::{Fixture, Guard, Output, wait_for_output};
use common::{FakeTools, FullBacklogService, ServiceProcess, SilentService};
use lptr::service_manager::files::{HolderServiceUnit, HolderSocketUnit, UnitFile};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

/// The folders of one case: the config home and the runtime directory.
struct Folders {
    config: TempDir,
    runtime: TempDir,
}

impl Folders {
    fn new() -> Self {
        Self {
            config: TempDir::new().unwrap(),
            runtime: TempDir::new().unwrap(),
        }
    }

    fn unit_path(&self) -> PathBuf {
        self.config
            .path()
            .join("systemd")
            .join("user")
            .join("lptr.service")
    }

    /// An `lptr` command on `data_dir` with the fake tools first on
    /// `PATH`.
    fn cmd(&self, tools: &FakeTools, data_dir: &Path) -> Command {
        let mut cmd = Command::new(lptr_bin());
        cmd.env_clear()
            .env("LPTR_DATA_DIR", data_dir)
            .env("XDG_CONFIG_HOME", self.config.path())
            .env("XDG_RUNTIME_DIR", self.runtime.path())
            .env("HOME", self.config.path())
            .env("USER", "tester")
            .env("PATH", tools.path_env(false))
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        cmd
    }

    /// Write a unit file for `binary` and `data_dir`, as an earlier
    /// install left it.
    fn write_unit(&self, binary: &Path, data_dir: &Path) -> String {
        let path = self.unit_path();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let text = UnitFile {
            binary: binary.to_path_buf(),
            data_dir: Some(data_dir.to_path_buf()),
        }
        .text();
        fs::write(&path, &text).unwrap();
        text
    }

    /// Write the three units of the holder form for `binary` and
    /// `data_dir`, as an install of this build leaves them.
    fn write_units(&self, binary: &Path, data_dir: &Path) {
        self.write_unit(binary, data_dir);
        let socket = HolderSocketUnit {
            data_dir: data_dir.to_path_buf(),
        }
        .text()
        .unwrap();
        let service = HolderServiceUnit {
            binary: binary.to_path_buf(),
            data_dir: data_dir.to_path_buf(),
        }
        .text();
        fs::write(self.unit_file("lptr-holder.socket"), socket).unwrap();
        fs::write(self.unit_file("lptr-holder.service"), service).unwrap();
    }

    /// The path of one file of the unit folder.
    fn unit_file(&self, name: &str) -> PathBuf {
        self.unit_path().with_file_name(name)
    }

    /// Report whether each of the three units exists.
    fn units_exist(&self) -> [bool; 3] {
        ["lptr.service", "lptr-holder.socket", "lptr-holder.service"]
            .map(|name| self.unit_file(name).is_file())
    }
}

/// The path of the `lptr` binary under test, as the binary sees itself.
fn lptr_bin() -> PathBuf {
    let path = assert_cmd::cargo::cargo_bin("lptr");
    fs::canonicalize(&path).unwrap_or(path)
}

/// Run one command line and collect its output, without a block of the
/// runtime that serves the in-process Target.
async fn run(mut cmd: Command) -> Output {
    wait_for_output(Guard::new(cmd.spawn().expect("the lptr binary must start"))).await
}

/// The `show` sample of a running unit that restarted three times,
/// started from `binary`.
///
/// systemd clears the exit record of the main process at each start, an
/// automatic restart too. A running unit thus gives `ExecMainCode=0` and
/// `ExecMainStatus=0`.
fn running_sample(binary: &Path) -> String {
    format!(
        "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\n\
         MainPID=4242\nNRestarts=3\nExecMainCode=0\nExecMainStatus=0\n\
         ExecStart={{ path={} ; argv[]={} service run ; ignore_errors=no }}\n",
        binary.display(),
        binary.display()
    )
}

/// The `show` sample of the same unit in the wait before restart 4.
/// The last start exited with code 1, and no main process runs. Only
/// this wait shows the exit of the last start.
fn restart_wait_sample(binary: &Path) -> String {
    format!(
        "LoadState=loaded\nUnitFileState=enabled\nActiveState=activating\n\
         SubState=auto-restart\nMainPID=0\nNRestarts=3\nExecMainCode=1\nExecMainStatus=1\n\
         ExecStart={{ path={} ; argv[]={} service run ; ignore_errors=no }}\n",
        binary.display(),
        binary.display()
    )
}

/// Start two named terminal sessions on the Target of `fixture`.
async fn open_two_sessions(fixture: &Fixture) {
    let prefix = fixture.target_prefix();
    for name in ["first", "second"] {
        let started = fixture
            .controller_run(
                0,
                &[
                    "terminal", "new", &prefix, "-d", "--name", name, "--shell", "/bin/sh",
                ],
            )
            .await;
        assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    }
    fixture.wait_entries(2).await;
}

/// The uid of the test process.
fn uid() -> u32 {
    // SAFETY: `getuid` reads one value of the process and never fails.
    unsafe { libc::getuid() }
}

/// The one holder of the Target and its parent process.
fn holder_and_parent(data_dir: &Path) -> (i32, Option<i32>) {
    let pids = holder_pids(data_dir);
    assert_eq!(pids.len(), 1, "one holder of the Target: {pids:?}");
    (pids[0], parent_of(pids[0]))
}

/// With two terminal sessions open, `service restart` refuses with
/// `sessions_open` and the count 2, and runs no manager call. With
/// `--force` it records `enable` then `restart`. The holder stays the
/// child of the Service in both runs.
///
/// Falsification: let `terminal_session_count` give 0 for every answer.
/// The first exit code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_warns_with_sessions_and_forces() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    open_two_sessions(&fixture).await;
    let data_dir = fixture.target.dir();
    let folders = Folders::new();
    folders.write_unit(&lptr_bin(), data_dir);
    let tools = FakeTools::builder().write();
    let (holder, parent) = holder_and_parent(data_dir);
    assert_eq!(
        parent,
        Some(std::process::id() as i32),
        "the holder is a child of the Service"
    );

    let mut cmd = folders.cmd(&tools, data_dir);
    cmd.args(["service", "restart"]);
    let output = run(cmd).await;
    assert_eq!(output.code, 1, "stderr: {}", output.stderr);
    assert!(
        output.stderr.contains("2 sessions are open") && output.stderr.contains("--force"),
        "the refusal names the count and the flag: {}",
        output.stderr
    );
    assert_eq!(
        tools.records(),
        [MANAGER_CHECK],
        "the manager check alone without --force"
    );
    assert_eq!(
        holder_and_parent(data_dir),
        (holder, parent),
        "the holder stays the child of the Service after the refusal"
    );

    let before = tools.records().len();
    let mut cmd = folders.cmd(&tools, data_dir);
    cmd.args(["service", "restart", "--force"]);
    let output = run(cmd).await;
    assert_eq!(output.code, 0, "stderr: {}", output.stderr);
    assert_eq!(
        new_records(&tools, before),
        [
            "systemctl --user is-system-running",
            "systemctl --user enable lptr.service",
            "systemctl --user restart lptr.service",
        ],
        "the forced restart checks the manager, enables, then restarts"
    );
    assert_eq!(
        holder_and_parent(data_dir),
        (holder, parent),
        "no manager call of the test starts a holder"
    );
}

/// In the old unit form, sessions are open. `stop`, `uninstall`, and a
/// reinstall then refuse in the same way and change nothing. With
/// `--force` each runs its manager calls. The stop disables. The
/// reinstall moves the host to the holder units. It stops the Service
/// and ends the old holder. It then writes the three units and starts
/// the Service once. The uninstall then removes the units. A first
/// install after that does not warn.
///
/// Falsification: let `run_stop` or `run_install` pass `false` for
/// `force` to the session rule. The forced stop or the forced reinstall
/// then refuses, and its exit code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_stop_uninstall_and_reinstall_need_force_with_sessions() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    open_two_sessions(&fixture).await;
    let data_dir = fixture.target.dir();
    let folders = Folders::new();
    let old_unit = folders.write_unit(Path::new("/old/path/lptr"), data_dir);
    let tools = FakeTools::builder().write();

    for args in [
        ["service", "stop"],
        ["service", "uninstall"],
        ["service", "install"],
    ] {
        let before = tools.records().len();
        let mut cmd = folders.cmd(&tools, data_dir);
        cmd.args(args);
        let output = run(cmd).await;
        assert_eq!(output.code, 1, "{args:?}: stderr: {}", output.stderr);
        assert!(
            output.stderr.contains("2 sessions are open"),
            "{args:?}: the refusal names the count: {}",
            output.stderr
        );
        assert_eq!(
            new_records(&tools, before),
            [MANAGER_CHECK],
            "{args:?}: the manager check alone"
        );
        assert_eq!(
            fs::read_to_string(folders.unit_path()).unwrap(),
            old_unit,
            "{args:?}: the unit file is unchanged"
        );
    }

    let before = tools.records().len();
    let mut cmd = folders.cmd(&tools, data_dir);
    cmd.args(["service", "stop", "--force"]);
    let output = run(cmd).await;
    assert_eq!(output.code, 0, "stderr: {}", output.stderr);
    assert_eq!(
        new_records(&tools, before),
        [MANAGER_CHECK, "systemctl --user disable --now lptr.service"],
        "the forced stop checks the manager, then disables"
    );
    assert_eq!(
        fs::read_to_string(folders.unit_path()).unwrap(),
        old_unit,
        "the forced stop keeps the unit file"
    );

    let before = tools.records().len();
    let mut cmd = folders.cmd(&tools, data_dir);
    cmd.args(["service", "install", "--force"]);
    let output = run(cmd).await;
    assert_eq!(output.code, 0, "stderr: {}", output.stderr);
    let linger_readback = format!("loginctl show-user {} -p Linger", uid());
    assert_eq!(
        new_records(&tools, before),
        [
            MANAGER_CHECK,
            "systemctl --user show -p ActiveState lptr.service",
            "systemctl --user stop lptr.service",
            "systemctl --user is-active lptr-holder.socket",
            "systemctl --user daemon-reload",
            "systemctl --user enable --now lptr-holder.socket",
            "systemctl --user enable --now lptr.service",
            "loginctl --no-ask-password enable-linger",
            linger_readback.as_str(),
        ],
        "the forced reinstall of the old form stops the Service, writes the three units, \
         and starts the socket unit"
    );
    assert!(
        holder_pids(data_dir).is_empty(),
        "the forced reinstall ends the holder of the old form"
    );
    let unit = fs::read_to_string(folders.unit_path()).unwrap();
    assert_ne!(unit, old_unit, "the forced reinstall rewrites the unit");
    assert!(
        unit.contains(&lptr_bin().display().to_string()),
        "the unit names the binary of this run: {unit}"
    );

    let before = tools.records().len();
    let mut cmd = folders.cmd(&tools, data_dir);
    cmd.args(["service", "uninstall", "--force"]);
    let output = run(cmd).await;
    assert_eq!(output.code, 0, "stderr: {}", output.stderr);
    assert_eq!(
        new_records(&tools, before),
        [
            "systemctl --user is-system-running",
            "systemctl --user disable --now lptr.service lptr-holder.socket",
            "systemctl --user stop lptr-holder.service",
            "systemctl --user daemon-reload",
        ],
        "the forced uninstall disables both units, stops the holder, then reloads"
    );
    assert!(!folders.unit_path().exists(), "the unit file is gone");

    let mut cmd = folders.cmd(&tools, data_dir);
    cmd.args(["service", "install"]);
    let output = run(cmd).await;
    assert_eq!(output.code, 0, "stderr: {}", output.stderr);
    assert!(
        !names_open_sessions(&output.stderr),
        "a first install does not warn: {}",
        output.stderr
    );
    assert!(folders.unit_path().is_file(), "the unit file is written");
    assert!(
        tools
            .records()
            .contains(&"systemctl --user enable --now lptr.service".to_string()),
        "the first install enables: {:?}",
        tools.records()
    );
}

/// The manager check and the unit check come before the session rule.
/// With sessions open and no unit file, `stop`, `restart`, and
/// `uninstall` each report `not_installed`, not `sessions_open`. Without
/// `XDG_RUNTIME_DIR` the restart names the variable. The holder stays.
///
/// Falsification: drop the `require_installed` call of
/// `preflight_installed` in `commands/service.rs`. The session rule then
/// answers first, and the stderr assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_unit_with_sessions_reports_not_installed() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    open_two_sessions(&fixture).await;
    let data_dir = fixture.target.dir();
    let folders = Folders::new();
    let tools = FakeTools::builder().write();
    let holder = holder_and_parent(data_dir);

    for action in ["stop", "restart", "uninstall"] {
        let before = tools.records().len();
        let mut cmd = folders.cmd(&tools, data_dir);
        cmd.args(["service", action]);
        let output = run(cmd).await;
        assert_eq!(output.code, 1, "{action}: stderr: {}", output.stderr);
        assert_eq!(
            output.stderr, "error: the service is not installed; run: lptr service install\n",
            "{action}: the unit refusal comes first"
        );
        assert_eq!(
            new_records(&tools, before),
            [MANAGER_CHECK],
            "{action}: the manager check alone"
        );
    }

    let mut cmd = folders.cmd(&tools, data_dir);
    cmd.env_remove("XDG_RUNTIME_DIR")
        .args(["service", "restart"]);
    let before = tools.records().len();
    let output = run(cmd).await;
    assert_eq!(output.code, 1, "stderr: {}", output.stderr);
    assert!(
        output
            .stderr
            .starts_with("error: XDG_RUNTIME_DIR is not set"),
        "the manager refusal comes first: {}",
        output.stderr
    );
    assert!(
        new_records(&tools, before).is_empty(),
        "no tool runs without the runtime directory: {:?}",
        tools.records()
    );
    assert_eq!(
        holder_and_parent(data_dir),
        holder,
        "the holder stays the child of the Service"
    );
}

/// The record of the manager check, the first call of each command.
const MANAGER_CHECK: &str = "systemctl --user is-system-running";

/// The refusal text of an uncertain session count.
const SESSIONS_UNKNOWN: &str = "error: the session count is not known: the service gave no count \
                                within 2 seconds, or a session holder runs without the service; \
                                this command can end open sessions; run it again with --force\n";

/// The calls that one command added to the records.
fn new_records(tools: &FakeTools, before: usize) -> Vec<String> {
    tools.records().split_off(before)
}

/// A Service that accepts the connection and never answers gives no
/// session count. `service restart` and `service stop` then refuse with
/// `sessions_unknown` within 3 s and change nothing. With `--force` each
/// runs its manager calls. Three more Services give an uncertain count.
/// One closes the connection at once (an IPC error). One answers a body
/// of another type (a decode error). One has a full backlog (`EAGAIN`
/// at the connect). A refused
/// connection and a missing socket each count as zero sessions, and the
/// restart runs. A connect past its bound is the unit test
/// `client::tests::only_a_missing_or_refused_socket_reads_as_no_service`.
/// A connect to a Unix socket on Linux never waits, so only a seam
/// reaches that case.
///
/// Falsification: give 0 for a read that times out in
/// `terminal_session_count`. The first exit code assertion goes RED.
/// Map every connect error to `NoService` in `connect_outcome`. The
/// full backlog assertion goes RED. Give 0 for an IPC error or for a
/// decode error in `terminal_session_count`. The assertion of that case
/// goes RED.
#[test]
fn an_uncertain_session_count_refuses_without_force() {
    let data = TempDir::new().unwrap();
    let folders = Folders::new();
    let unit = folders.write_unit(&lptr_bin(), data.path());
    let tools = FakeTools::builder().write();
    let silent = SilentService::listen(data.path());

    for action in ["restart", "stop"] {
        let before = tools.records().len();
        let start = std::time::Instant::now();
        let output = folders
            .cmd(&tools, data.path())
            .args(["service", action])
            .output()
            .unwrap();
        let elapsed = start.elapsed();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{action}: {stderr}");
        assert_eq!(stderr, SESSIONS_UNKNOWN, "{action}: the refusal text");
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "{action}: the refusal comes inside 3 s: {elapsed:?}"
        );
        assert_eq!(
            new_records(&tools, before),
            [MANAGER_CHECK],
            "{action}: the manager check alone"
        );
        assert_eq!(
            fs::read_to_string(folders.unit_path()).unwrap(),
            unit,
            "{action}: the unit file is unchanged"
        );
    }
    assert_eq!(
        lptr::service_manager::terminal_session_count(data.path()).map_err(|error| error.code()),
        Err("sessions_unknown"),
        "the silent Service gives the code sessions_unknown"
    );

    for (action, calls) in [
        (
            "restart",
            &[
                "systemctl --user is-system-running",
                "systemctl --user enable lptr.service",
                "systemctl --user restart lptr.service",
            ][..],
        ),
        (
            "stop",
            &[
                "systemctl --user is-system-running",
                "systemctl --user disable --now lptr.service",
            ][..],
        ),
    ] {
        let before = tools.records().len();
        let output = folders
            .cmd(&tools, data.path())
            .args(["service", action, "--force"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(0), "{action} --force: {stderr}");
        assert_eq!(
            new_records(&tools, before),
            calls,
            "{action} --force runs its manager calls"
        );
    }

    // A Service that closes the connection at once gives an IPC error.
    // A Service that answers a body of another type gives a decode
    // error. Each count is uncertain.
    drop(silent);
    let undecodable = lptr_ipc::encode_frame(&lptr_ipc::ServerMsg::Final {
        ok: true,
        result: Some(lptr_ipc::encode_body(&"no process list").unwrap()),
        error: None,
        build: None,
    })
    .unwrap();
    for case in ["an IPC error", "a decode error"] {
        let service = if case == "an IPC error" {
            SilentService::closing(data.path())
        } else {
            SilentService::answering(data.path(), undecodable.clone())
        };
        assert_eq!(
            lptr::service_manager::terminal_session_count(data.path())
                .map_err(|error| error.code()),
            Err("sessions_unknown"),
            "{case} gives the code sessions_unknown"
        );
        let before = tools.records().len();
        let output = folders
            .cmd(&tools, data.path())
            .args(["service", "stop"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{case}: {stderr}");
        assert_eq!(stderr, SESSIONS_UNKNOWN, "{case}: the refusal text");
        assert_eq!(
            new_records(&tools, before),
            [MANAGER_CHECK],
            "{case}: the manager check alone"
        );
        drop(service);
    }

    // A Service with a full backlog fails the connect at once with
    // `EAGAIN`. It is reachable, so the count is uncertain.
    let busy = FullBacklogService::listen(data.path());
    assert_eq!(
        lptr::service_manager::terminal_session_count(data.path()).map_err(|error| error.code()),
        Err("sessions_unknown"),
        "a full backlog gives the code sessions_unknown"
    );
    let before = tools.records().len();
    let output = folders
        .cmd(&tools, data.path())
        .args(["service", "restart"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "full backlog: {stderr}");
    assert_eq!(stderr, SESSIONS_UNKNOWN, "full backlog: the refusal text");
    assert_eq!(
        new_records(&tools, before),
        [MANAGER_CHECK],
        "full backlog: the manager check alone"
    );
    drop(busy);

    // A socket file without a listener refuses the connection.
    let stale = std::os::unix::net::UnixListener::bind(data.path().join("lptr.sock")).unwrap();
    drop(stale);
    assert_eq!(
        lptr::service_manager::terminal_session_count(data.path()).map_err(|error| error.code()),
        Ok(0),
        "a refused connection counts as zero sessions"
    );
    fs::remove_file(data.path().join("lptr.sock")).unwrap();

    let before = tools.records().len();
    let output = folders
        .cmd(&tools, data.path())
        .args(["service", "restart"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "no socket: {stderr}");
    assert_eq!(
        new_records(&tools, before),
        [
            "systemctl --user is-system-running",
            "systemctl --user enable lptr.service",
            "systemctl --user restart lptr.service",
        ],
        "without a socket the count is zero and the restart runs"
    );
}

/// `service status` prints the service line, the manager line with
/// every field, and the binary line with both versions. The `--json`
/// form carries the keys of the interface. A running unit has no last
/// exit. Without a unit file the manager line says `not installed` and
/// the JSON fields are `null`. In the wait before an automatic restart
/// the manager line shows the last exit.
///
/// Falsification: drop the `NRestarts` read of `Systemd::status`. The
/// `restarts 3` assertion goes RED. Let `parse_last_exit` read the code
/// 0 as an exit. The manager line of the running unit goes RED.
#[test]
fn lan_status_shows_manager_and_binary_lines() {
    let data = TempDir::new().unwrap();
    let svc = ServiceProcess::builder(data.path())
        .without_local_discovery()
        .start();
    let folders = Folders::new();
    folders.write_unit(&lptr_bin(), data.path());
    let tools = FakeTools::builder()
        .show(&running_sample(&lptr_bin()))
        .write();
    let version = lptr_build::BUILD;

    let output = folders
        .cmd(&tools, data.path())
        .args(["service", "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 4, "four lines: {stdout}");
    assert!(
        lines[0].starts_with(&format!("service: running (v{version}, uptime ")),
        "the service line: {}",
        lines[0]
    );
    assert_eq!(
        lines[1],
        "manager: systemd, installed, enabled, active (running), pid 4242, restarts 3"
    );
    assert_eq!(
        lines[2],
        format!(
            "binary: {}, version on disk {version}, running {version}",
            lptr_bin().display()
        )
    );

    let output = folders
        .cmd(&tools, data.path())
        .args(["service", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(keys(&json), ["binary", "holder", "manager", "service"]);
    assert_eq!(
        keys(&json["service"]),
        ["commit", "dirty", "state", "uptime_seconds", "version"]
    );
    assert_eq!(
        keys(&json["manager"]),
        [
            "active_state",
            "enabled",
            "installed",
            "kind",
            "last_exit",
            "name",
            "pid",
            "restarts",
            "sub_state",
        ]
    );
    assert_eq!(
        keys(&json["binary"]),
        [
            "commit",
            "dirty",
            "missing",
            "path",
            "version",
            "version_on_disk"
        ]
    );
    assert_eq!(json["service"]["state"], "running");
    assert_eq!(json["service"]["version"], lptr_build::VERSION);
    assert_eq!(json["manager"]["kind"], "systemd");
    assert_eq!(json["manager"]["name"], "lptr.service");
    assert_eq!(json["manager"]["installed"], true);
    assert_eq!(json["manager"]["enabled"], true);
    assert_eq!(json["manager"]["active_state"], "active");
    assert_eq!(json["manager"]["sub_state"], "running");
    assert_eq!(json["manager"]["pid"], 4242);
    assert_eq!(json["manager"]["restarts"], 3);
    assert!(
        json["manager"]["last_exit"].is_null(),
        "a running unit has no last exit: {}",
        json["manager"]
    );
    assert_eq!(
        json["binary"]["path"],
        lptr_bin().to_string_lossy().as_ref()
    );
    // `version_on_disk` keeps the package version. The build text has
    // its own keys.
    assert_eq!(json["binary"]["version_on_disk"], lptr_build::VERSION);

    // The second setting: no unit file; the manager does not know the
    // unit.
    fs::remove_file(folders.unit_path()).unwrap();
    let tools = FakeTools::builder()
        .show("LoadState=not-found\nUnitFileState=\nActiveState=inactive\nSubState=dead\n")
        .write();
    let output = folders
        .cmd(&tools, data.path())
        .args(["service", "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert_eq!(
        stdout.lines().nth(1),
        Some("manager: systemd, not installed"),
        "the manager line: {stdout}"
    );
    assert!(!stdout.contains("binary:"), "no binary line: {stdout}");

    let output = folders
        .cmd(&tools, data.path())
        .args(["service", "status", "--json"])
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["manager"]["installed"], false);
    for field in [
        "enabled",
        "active_state",
        "sub_state",
        "pid",
        "restarts",
        "last_exit",
    ] {
        assert!(
            json["manager"][field].is_null(),
            "{field} is null: {}",
            json["manager"]
        );
    }
    assert_eq!(
        json["binary"],
        serde_json::json!({
            "path": null,
            "version_on_disk": null,
            "version": null,
            "commit": null,
            "dirty": null,
            "missing": null,
        })
    );

    // The third setting: the unit waits before an automatic restart. No
    // Service runs, so the exit code is 3.
    drop(svc);
    folders.write_unit(&lptr_bin(), data.path());
    let tools = FakeTools::builder()
        .show(&restart_wait_sample(&lptr_bin()))
        .write();
    let output = folders
        .cmd(&tools, data.path())
        .args(["service", "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(3), "stdout: {stdout}");
    assert_eq!(
        stdout.lines().nth(1),
        Some(
            "manager: systemd, installed, enabled, activating (auto-restart), restarts 3, last exit 1"
        ),
        "the manager line: {stdout}"
    );

    let output = folders
        .cmd(&tools, data.path())
        .args(["service", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["manager"]["sub_state"], "auto-restart");
    assert!(json["manager"]["pid"].is_null(), "no pid: {json}");
    assert_eq!(json["manager"]["restarts"], 3);
    assert_eq!(
        json["manager"]["last_exit"],
        serde_json::json!({ "code": 1, "signal": null })
    );
}

/// A crash loop sample: the unit is `activating (auto-restart)` with no
/// main pid, five restarts, and the last exit 1. A signal sample shows
/// `last exit signal 9`. No Service runs, so the exit code is 3.
///
/// Falsification: let `parse_last_exit` read every code as an exit code.
/// The signal assertion goes RED.
#[test]
fn status_shows_a_crash_loop_sample() {
    let data = TempDir::new().unwrap();
    let folders = Folders::new();
    folders.write_unit(&lptr_bin(), data.path());
    let loop_sample = format!(
        "LoadState=loaded\nUnitFileState=enabled\nActiveState=activating\n\
         SubState=auto-restart\nMainPID=0\nNRestarts=5\nExecMainCode=1\nExecMainStatus=1\n\
         ExecStart={{ path={} ; argv[]={} service run }}\n",
        lptr_bin().display(),
        lptr_bin().display()
    );
    let tools = FakeTools::builder().show(&loop_sample).write();

    let output = folders
        .cmd(&tools, data.path())
        .args(["service", "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(3), "stdout: {stdout}");
    assert_eq!(
        stdout.lines().nth(1),
        Some(
            "manager: systemd, installed, enabled, activating (auto-restart), restarts 5, last exit 1"
        ),
        "the manager line: {stdout}"
    );

    let output = folders
        .cmd(&tools, data.path())
        .args(["service", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["service"]["state"], "stopped");
    assert_eq!(json["manager"]["active_state"], "activating");
    assert_eq!(json["manager"]["sub_state"], "auto-restart");
    assert!(json["manager"]["pid"].is_null(), "no pid: {json}");
    assert_eq!(json["manager"]["restarts"], 5);
    assert_eq!(
        json["manager"]["last_exit"],
        serde_json::json!({ "code": 1, "signal": null })
    );

    let signal_sample = loop_sample
        .replace("ExecMainCode=1", "ExecMainCode=2")
        .replace("ExecMainStatus=1", "ExecMainStatus=9");
    let tools = FakeTools::builder().show(&signal_sample).write();
    let output = folders
        .cmd(&tools, data.path())
        .args(["service", "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("restarts 5, last exit signal 9"),
        "the signal form: {stdout}"
    );
    let output = folders
        .cmd(&tools, data.path())
        .args(["service", "status", "--json"])
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        json["manager"]["last_exit"],
        serde_json::json!({ "code": null, "signal": 9 })
    );
}

/// The installed unit carries the restart policy keys that drive the
/// recovery after a crash. It carries no key that would change the
/// stop. A `service stop` disables the unit, so the Service stays down.
///
/// Falsification: drop `StartLimitIntervalSec=0` from `UnitFile::text`.
/// The key assertion goes RED.
#[test]
fn installed_unit_carries_the_restart_policy() {
    let data = TempDir::new().unwrap();
    let _svc = ServiceProcess::builder(data.path())
        .without_local_discovery()
        .start();
    let folders = Folders::new();
    let tools = FakeTools::builder().write();

    let output = folders
        .cmd(&tools, data.path())
        .args(["service", "install"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    let unit = fs::read_to_string(folders.unit_path()).unwrap();
    let lines: Vec<&str> = unit.lines().collect();
    for key in [
        "Type=exec",
        "Restart=on-failure",
        "RestartSec=1",
        "RestartSteps=5",
        "RestartMaxDelaySec=60",
        "StartLimitIntervalSec=0",
        "WantedBy=default.target",
    ] {
        assert!(lines.contains(&key), "the unit carries {key}: {unit}");
    }
    for prefix in [
        "KillMode=",
        "TimeoutStopSec=",
        "After=",
        "Wants=",
        "StartLimitBurst=",
    ] {
        assert!(
            !lines.iter().any(|line| line.starts_with(prefix)),
            "the unit sets no {prefix}: {unit}"
        );
    }
    let section = lines.iter().position(|line| *line == "[Unit]").unwrap();
    let limit = lines
        .iter()
        .position(|line| *line == "StartLimitIntervalSec=0")
        .unwrap();
    let service = lines.iter().position(|line| *line == "[Service]").unwrap();
    assert!(
        section < limit && limit < service,
        "the start limit is a [Unit] key: {unit}"
    );

    let output = folders
        .cmd(&tools, data.path())
        .args(["service", "stop"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        tools.records().last().map(String::as_str),
        Some("systemctl --user disable --now lptr.service"),
        "the stop disables the unit: {:?}",
        tools.records()
    );
}

/// The sorted keys of one JSON object.
fn keys(value: &serde_json::Value) -> Vec<&str> {
    let mut keys: Vec<&str> = value
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

/// Report whether an output names the session refusal.
fn names_open_sessions(text: &str) -> bool {
    text.contains("sessions are open") || text.contains("session is open")
}

/// Under the holder units, `service stop`, `start`, and `restart` keep
/// the holder, so they need no `--force` with sessions open.
///
/// Two terminal sessions run. Each command exits 0 and never names open
/// sessions. Each runs the manager calls of the old form. The holder stays the
/// same process with the same parent.
///
/// Falsification: let `Systemd::ends_sessions` answer true for `Stop`.
/// The stop then refuses, and its exit code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linux_stop_and_restart_need_no_force() {
    let fixture = Fixture::start(1).await;
    open_two_sessions(&fixture).await;
    let data_dir = fixture.target.dir();
    let folders = Folders::new();
    folders.write_units(&lptr_bin(), data_dir);
    let tools = FakeTools::builder().write();
    let holder = holder_and_parent(data_dir);

    for (action, calls) in [
        ("stop", vec!["systemctl --user disable --now lptr.service"]),
        (
            "start",
            vec![
                "systemctl --user show -p ActiveState lptr.service",
                "systemctl --user enable --now lptr.service",
            ],
        ),
        (
            "restart",
            vec![
                "systemctl --user enable lptr.service",
                "systemctl --user restart lptr.service",
            ],
        ),
    ] {
        let before = tools.records().len();
        let mut cmd = folders.cmd(&tools, data_dir);
        cmd.args(["service", action]);
        let output = run(cmd).await;
        assert_eq!(output.code, 0, "{action}: stderr: {}", output.stderr);
        assert!(
            !names_open_sessions(&output.stderr) && !names_open_sessions(&output.stdout_text()),
            "{action}: no session refusal: {}",
            output.stderr
        );
        let mut expected = vec![MANAGER_CHECK];
        expected.extend(calls);
        assert_eq!(new_records(&tools, before), expected, "{action}: the calls");
    }
    assert_eq!(
        holder_and_parent(data_dir),
        holder,
        "the holder stays the same process"
    );
}

/// Under the holder units, `service uninstall` with sessions refuses
/// without `--force` and changes nothing. With `--force` it ends the
/// holder and removes the three units.
///
/// The first uninstall exits 1 with the count 2, runs the manager check
/// alone, and keeps the three files. The forced uninstall runs, in order,
/// `disable --now lptr.service lptr-holder.socket`, `stop
/// lptr-holder.service`, and `daemon-reload`. The three files are gone.
///
/// Falsification: let `Systemd::ends_sessions` answer false for
/// `Uninstall`. The first uninstall then runs, and its exit code
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uninstall_with_sessions_needs_force() {
    let fixture = Fixture::start(1).await;
    open_two_sessions(&fixture).await;
    let data_dir = fixture.target.dir();
    let folders = Folders::new();
    folders.write_units(&lptr_bin(), data_dir);
    let tools = FakeTools::builder().write();

    let mut cmd = folders.cmd(&tools, data_dir);
    cmd.args(["service", "uninstall"]);
    let output = run(cmd).await;
    assert_eq!(output.code, 1, "stderr: {}", output.stderr);
    assert!(
        output.stderr.contains("2 sessions are open"),
        "the refusal names the count: {}",
        output.stderr
    );
    assert_eq!(tools.records(), [MANAGER_CHECK], "the manager check alone");
    assert_eq!(folders.units_exist(), [true; 3], "the units stay");

    let before = tools.records().len();
    let mut cmd = folders.cmd(&tools, data_dir);
    cmd.args(["service", "uninstall", "--force"]);
    let output = run(cmd).await;
    assert_eq!(output.code, 0, "stderr: {}", output.stderr);
    assert_eq!(
        new_records(&tools, before),
        [
            MANAGER_CHECK,
            "systemctl --user disable --now lptr.service lptr-holder.socket",
            "systemctl --user stop lptr-holder.service",
            "systemctl --user daemon-reload",
        ],
        "the forced uninstall ends both units, then reloads"
    );
    assert_eq!(
        folders.units_exist(),
        [false; 3],
        "the three units are gone"
    );
}

/// The session guard counts the Agent sessions beside the terminal
/// sessions.
///
/// One terminal session and one Agent session of the fake agent run on
/// the Target. `service uninstall` refuses with the count 2.
///
/// Falsification: count the kind `terminal` alone in
/// `terminal_session_count`. The count is then 1, and the assertion goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_guard_counts_agent_sessions() {
    use common::fake_agent::{AgentBench, FakeType, Hup};
    let bench = AgentBench::start().await;
    let work = bench.folder("work");
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    bench.new_detached("codex-work", "task-1", &work).await;
    assert!(
        bench
            .fakes
            .wait_ready("codex-work", 1, std::time::Duration::from_secs(30)),
        "the fake agent must start"
    );
    let prefix = bench.prefix();
    let started = bench
        .on_controller(&["terminal", "new", &prefix, "-d", "--shell", "/bin/sh"])
        .await;
    assert_eq!(started.code, 0, "{}", started.stderr);
    bench.fixture.wait_entries(2).await;

    let data_dir = bench.fixture.target.dir();
    let folders = Folders::new();
    folders.write_units(&lptr_bin(), data_dir);
    let tools = FakeTools::builder().write();
    let mut cmd = folders.cmd(&tools, data_dir);
    cmd.args(["service", "uninstall"]);
    let output = run(cmd).await;
    assert_eq!(output.code, 1, "stderr: {}", output.stderr);
    assert!(
        output.stderr.contains("2 sessions are open"),
        "the count holds the Agent session: {}",
        output.stderr
    );
    assert_eq!(folders.units_exist(), [true; 3], "the units stay");
}
