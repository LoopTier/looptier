//! CLI tests for `service install`, `uninstall`, `start`, `stop`, and
//! `status` with fake `systemctl` and `loginctl` scripts on `PATH`.
//!
//! The fake tools record their calls and answer as each case sets them.
//! A real Service of the harness answers `service_info` where a case
//! needs one. Every case runs on Linux. The manager is systemd, except in
//! the launchd cases at the end. A test build selects launchd there with
//! a variable, and a fake `launchctl` answers.

#![cfg(target_os = "linux")]

mod common;

use assert_cmd::Command;
use common::{FakeTools, ServiceProcess, SilentService, write_identity};
use lptr::service_manager::files::{HolderServiceUnit, HolderSocketUnit, Plist, UnitFile};
use lptr::service_manager::launchd::{BOOTOUT_POLL_PAUSE, BOOTOUT_WAIT};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// The folders of one case: the data directory, the config home, and
/// the runtime directory.
struct Case {
    data: TempDir,
    config: TempDir,
    runtime: TempDir,
}

impl Case {
    fn new() -> Self {
        Self {
            data: TempDir::new().unwrap(),
            config: TempDir::new().unwrap(),
            runtime: TempDir::new().unwrap(),
        }
    }

    fn data_dir(&self) -> &Path {
        self.data.path()
    }

    fn unit_path(&self) -> PathBuf {
        self.config
            .path()
            .join("systemd")
            .join("user")
            .join("lptr.service")
    }

    /// An `lptr` command with the fake tools first on `PATH`.
    fn cmd(&self, tools: &FakeTools, binary: &Path) -> Command {
        let mut cmd = Command::new(binary);
        cmd.env_clear()
            .env("LPTR_DATA_DIR", self.data_dir())
            .env("XDG_CONFIG_HOME", self.config.path())
            .env("XDG_RUNTIME_DIR", self.runtime.path())
            .env("HOME", self.config.path())
            .env("USER", "tester")
            .env("PATH", tools.path_env(false))
            .timeout(std::time::Duration::from_secs(30));
        cmd
    }

    /// Write a unit file with the given binary path, as an earlier
    /// install left it.
    fn write_unit(&self, binary: &Path) {
        self.write_unit_for(binary, self.data_dir());
    }

    /// Write a unit file for `binary` and `data_dir`, as an earlier
    /// install left it. The folder then holds the old unit form: the
    /// Service unit alone.
    fn write_unit_for(&self, binary: &Path, data_dir: &Path) {
        let path = self.unit_path();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let unit = UnitFile {
            binary: binary.to_path_buf(),
            data_dir: Some(data_dir.to_path_buf()),
        };
        fs::write(&path, unit.text()).unwrap();
    }

    /// Write the three units for `binary`, as an earlier install of the
    /// holder units left them.
    fn write_units(&self, binary: &Path) {
        self.write_unit(binary);
        let data_dir = std::path::absolute(self.data_dir()).unwrap();
        let socket = HolderSocketUnit {
            data_dir: data_dir.clone(),
        };
        fs::write(self.unit_file("lptr-holder.socket"), socket.text().unwrap()).unwrap();
        let service = HolderServiceUnit {
            binary: binary.to_path_buf(),
            data_dir,
        };
        fs::write(self.unit_file("lptr-holder.service"), service.text()).unwrap();
    }

    /// The path of one file of the unit folder.
    fn unit_file(&self, name: &str) -> PathBuf {
        self.unit_path().with_file_name(name)
    }

    /// An `lptr` command on another data directory, with the fake tools
    /// first on `PATH`.
    fn cmd_in(&self, tools: &FakeTools, data_dir: &Path) -> Command {
        let mut cmd = self.cmd(tools, &lptr_bin());
        cmd.env("LPTR_DATA_DIR", data_dir);
        cmd
    }
}

/// The record of the manager check, the first call of each command.
const MANAGER_CHECK: &str = "systemctl --user is-system-running";

/// The line of `service upgrade` on a host with no unit file. It names
/// the command that installs the Service.
const NOT_INSTALLED_LINE: &str = "no service is installed; nothing changed. \
                                  To install the service, run: lptr service install\n";

/// The record of the check for a Service outside the manager.
const ACTIVE_CHECK: &str = "systemctl --user show -p ActiveState lptr.service";

/// The record of a call of the fake `systemctl`.
fn systemctl(args: &str) -> String {
    format!("systemctl --user {args}")
}

/// The two records of the linger step.
fn linger_records() -> [String; 2] {
    [
        "loginctl --no-ask-password enable-linger".to_string(),
        format!("loginctl show-user {} -p Linger", uid()),
    ]
}

/// Report whether an output names the session refusal.
fn names_open_sessions(text: &str) -> bool {
    text.contains("sessions are open") || text.contains("session is open")
}

/// The path of the `lptr` binary under test, as the binary sees itself.
fn lptr_bin() -> PathBuf {
    let path = assert_cmd::cargo::cargo_bin("lptr");
    fs::canonicalize(&path).unwrap_or(path)
}

/// The uid of the test process.
fn uid() -> u32 {
    // SAFETY: `getuid` reads one value of the process and never fails.
    unsafe { libc::getuid() }
}

/// The position of the first record that equals `line`.
fn record_index(records: &[String], line: &str) -> Option<usize> {
    records.iter().position(|record| record == line)
}

/// The one refusal line of an install on a host without a reachable
/// manager.
fn refusal_line(reason: &str) -> String {
    format!("error: {reason}; the unit file text follows for a manual setup\n")
}

/// The install writes the unit with mode 0644, reloads, enables, and
/// starts. It then enables linger and reads it back, in this order.
///
/// Falsification: swap the `daemon-reload` and `enable --now` calls in
/// `Systemd::install`. The order assertion goes RED.
#[test]
fn install_writes_enables_and_starts() {
    let case = Case::new();
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let tools = FakeTools::builder().write();

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "install"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {stdout}\nstderr: {stderr}"
    );

    let unit_path = case.unit_path();
    assert!(unit_path.is_file(), "the unit file must exist");
    let mode = fs::metadata(&unit_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644, "the unit mode must be 0644, got {mode:o}");
    let mut entries: Vec<String> = fs::read_dir(unit_path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    assert_eq!(
        entries,
        ["lptr-holder.service", "lptr-holder.socket", "lptr.service"],
        "no temporary file stays"
    );
    let expected = UnitFile {
        binary: lptr_bin(),
        data_dir: Some(case.data_dir().to_path_buf()),
    };
    assert_eq!(fs::read_to_string(&unit_path).unwrap(), expected.text());

    let records = tools.records();
    let reload = record_index(&records, "systemctl --user daemon-reload").expect("daemon-reload");
    let enable =
        record_index(&records, "systemctl --user enable --now lptr.service").expect("enable --now");
    let linger =
        record_index(&records, "loginctl --no-ask-password enable-linger").expect("enable-linger");
    let readback = record_index(&records, &format!("loginctl show-user {} -p Linger", uid()))
        .expect("show-user");
    assert!(
        reload < enable && enable < linger && linger < readback,
        "the calls must run in order: {records:?}"
    );
    assert!(
        !records.iter().any(|line| line.contains("restart")),
        "a first install must not restart: {records:?}"
    );
    assert!(
        stdout.contains("unit file written") && stdout.contains("service: running"),
        "stdout must name the unit and the running service: {stdout}"
    );
    assert!(
        !stderr.contains("enable-linger"),
        "no linger warning with Linger=yes: {stderr}"
    );
}

/// With `XDG_DATA_HOME` set and no `LPTR_DATA_DIR`, the data directory
/// is the default of the install shell. It is not the HOME-based one. The
/// unit names it in an `Environment=` line, because the user manager
/// carries no variable of the install shell.
///
/// Falsification: compare the data directory with `dirs::data_dir()`
/// in `default_data_dir`. The `Environment=` assertion goes RED.
#[test]
fn install_with_xdg_data_home_names_the_data_dir() {
    let case = Case::new();
    let xdg = TempDir::new().unwrap();
    let data_dir = xdg.path().join(lptr::defaults::product_dir_name());
    fs::create_dir_all(&data_dir).unwrap();
    let _svc = ServiceProcess::builder(&data_dir)
        .without_local_discovery()
        .start();
    let tools = FakeTools::builder().write();

    let output = case
        .cmd(&tools, &lptr_bin())
        .env_remove("LPTR_DATA_DIR")
        .env("XDG_DATA_HOME", xdg.path())
        .args(["service", "install"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    let unit = fs::read_to_string(case.unit_path()).unwrap();
    assert!(
        unit.contains(&format!(
            "Environment=LPTR_DATA_DIR={}\n",
            data_dir.display()
        )),
        "the unit names the data directory of the shell: {unit}"
    );
}

/// A Service that accepts the socket and never answers. The install
/// prints one message after the 15 s wait and exits 1. The message
/// names the wait and the unit state of the manager. The unit stays
/// installed and enabled.
///
/// Falsification: return 0 from `run_install` when the wait gives no
/// answer. The exit code assertion goes RED.
#[test]
fn install_without_an_answer_fails_after_the_wait() {
    let case = Case::new();
    let _silent = SilentService::listen(case.data_dir());
    let tools = FakeTools::builder().write();

    let start = std::time::Instant::now();
    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "install"])
        .output()
        .unwrap();
    let elapsed = start.elapsed();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(1), "stdout: {stdout}");
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: the service did not answer within 15 seconds of the start; \
         the manager reports active (running); read: lptr service status\n"
    );
    assert!(
        elapsed >= std::time::Duration::from_secs(15),
        "the install waits the bound: {elapsed:?}"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(20),
        "the install ends near the bound: {elapsed:?}"
    );
    assert!(case.unit_path().is_file(), "the unit stays installed");
    let records = tools.records();
    assert!(
        records
            .iter()
            .any(|line| line == "systemctl --user enable --now lptr.service"),
        "the unit is enabled: {records:?}"
    );
    assert!(
        !records.iter().any(|line| line.contains("disable")),
        "the unit stays enabled: {records:?}"
    );
}

/// An IO failure names the operation and the error of the operating
/// system. The sample is an uninstall whose unit folder refuses the removal.
/// Root ignores the folder mode. Under root the case therefore fails
/// with a clear message, not with a pass that tests nothing.
///
/// Falsification: print the IO error through `to_string()` in
/// `error_text`. The stderr assertion goes RED.
#[test]
fn an_io_failure_names_the_operation_and_the_error() {
    assert_ne!(
        uid(),
        0,
        "this case needs a user that is not root: root ignores the folder mode, \
         so the removal cannot fail; run the case as a normal user"
    );
    let case = Case::new();
    case.write_unit(&lptr_bin());
    let folder = case.unit_path().parent().unwrap().to_path_buf();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o555)).unwrap();
    let tools = FakeTools::builder().write();

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "uninstall"])
        .output()
        .unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        format!(
            "error: cannot remove {}: Permission denied (os error 13)\n",
            case.unit_path().display()
        )
    );
}

/// The fake `systemctl` accepts each complete argument list of the
/// manager table and nothing else. `show` takes two property sets only.
/// An added option, another property set, or a split argument exits 2,
/// as the real tool would.
///
/// Falsification: match `show` on `--user|show|-p|*|lptr.service` in
/// the fake script. The added-option assertion goes RED.
#[test]
fn the_fake_manager_matches_whole_argument_lists() {
    let tools = FakeTools::builder().write();
    let systemctl = tools.dir().join("systemctl");
    let status_set = "LoadState,UnitFileState,ActiveState,SubState,MainPID,\
                      NRestarts,ExecMainCode,ExecMainStatus,ExecStart";
    let code = |args: &[&str]| {
        std::process::Command::new(&systemctl)
            .args(args)
            .output()
            .unwrap()
            .status
            .code()
    };
    for args in [
        &["--user", "show", "-p", "ActiveState", "lptr.service"][..],
        &["--user", "show", "-p", status_set, "lptr.service"][..],
        &["--user", "is-system-running"][..],
        &["--user", "disable", "--now", "lptr.service"][..],
    ] {
        assert_eq!(code(args), Some(0), "the table form {args:?}");
    }
    for args in [
        &[
            "--user",
            "show",
            "-p",
            "ActiveState",
            "--no-pager",
            "lptr.service",
        ][..],
        &["--user", "show", "-p", "SubState", "lptr.service"][..],
        &["--user", "show", "-p", "ActiveState lptr.service"][..],
        &["--user", "disable --now", "lptr.service"][..],
        &["--user", "restart", "lptr.service", "extra"][..],
    ] {
        assert_eq!(code(args), Some(2), "a form outside the table {args:?}");
    }
}

/// A refused linger: the unit is written and enabled. stderr holds one
/// warning line with the manual command and the last-logout fact. The
/// exit code is 0.
///
/// Falsification: return an error from `Systemd::install` when the
/// readback says `Linger=no`. The exit code assertion goes RED.
#[test]
fn linger_refusal_warns_and_installs() {
    let case = Case::new();
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let tools = FakeTools::builder().linger(false).write();

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "install"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert!(case.unit_path().is_file(), "the unit must be written");
    let records = tools.records();
    assert!(
        records
            .iter()
            .any(|line| line == "systemctl --user enable --now lptr.service"),
        "the unit must be enabled: {records:?}"
    );
    let warnings: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains("loginctl enable-linger tester"))
        .collect();
    assert_eq!(warnings.len(), 1, "one warning line: {stderr}");
    assert!(
        warnings[0].contains("last logout"),
        "the warning names the last-logout fact: {}",
        warnings[0]
    );
}

/// The install calls `loginctl` with `--no-ask-password` before
/// `enable-linger`, so that no password agent starts. The calls of
/// `loginctl` are the linger call and the readback, nothing else. The
/// fake refuses the call without the option, as a guard of the harness.
///
/// Falsification: drop `--no-ask-password` from the linger call of
/// `Systemd::enable_linger`. The record assertion goes RED.
#[test]
fn install_asks_loginctl_for_no_password() {
    let case = Case::new();
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let tools = FakeTools::builder().write();

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "install"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    let loginctl: Vec<String> = tools
        .records()
        .into_iter()
        .filter(|line| line.starts_with("loginctl "))
        .collect();
    assert_eq!(
        loginctl,
        [
            "loginctl --no-ask-password enable-linger".to_string(),
            format!("loginctl show-user {} -p Linger", uid()),
        ],
        "the linger call carries the option, then the readback runs"
    );

    let bare = std::process::Command::new(tools.dir().join("loginctl"))
        .arg("enable-linger")
        .output()
        .unwrap();
    assert_eq!(
        bare.status.code(),
        Some(2),
        "the fake refuses the call without the option"
    );
}

/// Without a user manager the install refuses with one stderr line
/// that names the host condition. stdout holds the unit text alone, and
/// no file is written.
///
/// Falsification: accept `offline` in `MANAGER_STATES`. The install
/// then runs and ends on the start wait; the stderr assertion goes RED.
#[test]
fn no_user_manager_prints_the_unit() {
    let case = Case::new();
    let expected = UnitFile {
        binary: lptr_bin(),
        data_dir: Some(case.data_dir().to_path_buf()),
    }
    .text();

    let offline = FakeTools::builder().state("offline").write();
    let output = case
        .cmd(&offline, &lptr_bin())
        .args(["service", "install"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        refusal_line(
            "no systemd user manager on this host \
             (systemctl --user is-system-running answered \"offline\")"
        )
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
    assert!(!case.unit_path().exists(), "no file is written");
    assert_eq!(
        offline.records(),
        ["systemctl --user is-system-running"],
        "the manager check is the one call"
    );

    let missing = FakeTools::builder().without_systemctl().write();
    let mut cmd = case.cmd(&missing, &lptr_bin());
    cmd.env("PATH", missing.path_env(true));
    let output = cmd.args(["service", "install"]).output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        refusal_line("no systemd user manager on this host (systemctl is not on PATH)")
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
    assert!(!case.unit_path().exists(), "no file is written");
}

/// A manager tool that exits with an error gives `manager_failed`. One
/// stderr line holds the tool name, the exit code, and the last stderr
/// line of the tool. The exit code is 1.
///
/// Falsification: drop the `detail` of `ManagerFailed` in `run_ok`.
/// The stderr assertion goes RED.
#[test]
fn manager_failed_names_the_tool_and_the_code() {
    let case = Case::new();
    case.write_unit(&lptr_bin());
    let tools = FakeTools::builder()
        .fail(
            "--user enable --now lptr.service",
            1,
            "Failed to enable unit: Unit lptr.service does not exist",
        )
        .write();

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "start"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "error: systemctl exited with code 1: \
         Failed to enable unit: Unit lptr.service does not exist\n"
    );
    assert_eq!(
        tools.records().last().map(String::as_str),
        Some("systemctl --user enable --now lptr.service"),
        "the failed call is the last record"
    );
}

/// `uninstall`, `start`, `stop`, and `restart` run the manager check
/// first. Without `systemctl` on `PATH` each refuses with
/// `no_user_manager`; without `XDG_RUNTIME_DIR` each names the
/// variable. The unit stays.
///
/// Falsification: drop the `check_manager` call of `Systemd::preflight`.
/// The runtime-directory exit code assertion goes RED, because the fake
/// tools answer and the command passes.
#[test]
fn control_commands_run_the_manager_check() {
    let case = Case::new();
    case.write_unit(&lptr_bin());
    let missing = FakeTools::builder().without_systemctl().write();
    let present = FakeTools::builder().write();

    for action in ["uninstall", "start", "stop", "restart"] {
        let mut cmd = case.cmd(&missing, &lptr_bin());
        cmd.env("PATH", missing.path_env(true));
        let output = cmd.args(["service", action]).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{action}");
        assert_eq!(
            String::from_utf8_lossy(&output.stderr),
            "error: no systemd user manager on this host (systemctl is not on PATH)\n",
            "{action} names the missing tool"
        );

        let output = case
            .cmd(&present, &lptr_bin())
            .env_remove("XDG_RUNTIME_DIR")
            .args(["service", action])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{action}: {stderr}");
        assert!(
            stderr.starts_with("error: XDG_RUNTIME_DIR is not set"),
            "{action} names the variable: {stderr}"
        );
        assert!(case.unit_path().is_file(), "{action} leaves the unit");
    }
    assert!(present.records().is_empty(), "no tool was called");
}

/// Without `XDG_RUNTIME_DIR` the install refuses with one stderr line
/// that names the variable, before any tool call. stdout holds the
/// unit text alone. `service status` prints the manager line as
/// unknown with the same name.
///
/// Falsification: drop the `XDG_RUNTIME_DIR` check of `check_manager`.
/// The records assertion goes RED, because the fake tools answer.
#[test]
fn runtime_dir_unset_names_the_variable() {
    let case = Case::new();
    let tools = FakeTools::builder().write();
    let expected = UnitFile {
        binary: lptr_bin(),
        data_dir: Some(case.data_dir().to_path_buf()),
    }
    .text();

    let output = case
        .cmd(&tools, &lptr_bin())
        .env_remove("XDG_RUNTIME_DIR")
        .args(["service", "install"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        refusal_line(
            "XDG_RUNTIME_DIR is not set; \
             no user service manager is reachable from this session"
        )
    );
    assert_eq!(String::from_utf8_lossy(&output.stdout), expected);
    assert!(tools.records().is_empty(), "no tool was called");
    assert!(!case.unit_path().exists(), "no file is written");

    let output = case
        .cmd(&tools, &lptr_bin())
        .env_remove("XDG_RUNTIME_DIR")
        .args(["service", "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(3), "no service runs: {stdout}");
    assert!(
        stdout.contains("manager: unknown (") && stdout.contains("XDG_RUNTIME_DIR"),
        "the manager line is unknown with the variable: {stdout}"
    );
    assert!(tools.records().is_empty(), "no tool was called");

    // The JSON key set is the same on the failure path; every manager
    // field is null.
    let output = case
        .cmd(&tools, &lptr_bin())
        .env_remove("XDG_RUNTIME_DIR")
        .args(["service", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let manager = json["manager"].as_object().expect("an object");
    let mut keys: Vec<&str> = manager.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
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
        ],
        "the manager keys of the failure path"
    );
    assert!(
        manager.values().all(serde_json::Value::is_null),
        "every manager field is null: {manager:?}"
    );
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
}

/// A Service outside the manager blocks `install` and `start`. Both
/// refuse, say to stop that Service first, and record no `enable`.
///
/// Falsification: drop the `refuse_foreground_service` call of
/// `Systemd::start`. The second exit code assertion goes RED.
#[test]
fn foreground_service_refuses_install_and_start() {
    let case = Case::new();
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let tools = FakeTools::builder()
        .show("ActiveState=inactive\nSubState=dead\n")
        .write();

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "install"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("outside the service manager")
            && stderr.contains("stop that service first"),
        "the message says to stop the service: {stderr}"
    );
    assert!(!case.unit_path().exists(), "the install writes nothing");

    case.write_unit(&lptr_bin());
    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "start"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("stop that service first"),
        "the message says to stop the service: {stderr}"
    );
    let records = tools.records();
    assert!(
        !records.iter().any(|line| line.contains("enable")),
        "no enable call: {records:?}"
    );
}

/// `stop`, `start`, and `uninstall` change the unit state as named.
/// The uninstall removes the unit and keeps the identity. A `start`
/// without a unit fails with the install command named.
///
/// Falsification: make `Systemd::stop` run `stop` instead of `disable
/// --now`. The first records assertion goes RED.
#[test]
fn stop_start_uninstall_change_the_unit_state() {
    let case = Case::new();
    write_identity(case.data_dir());
    let identity =
        lptr_identity::keystore::FileKeyStore::new(case.data_dir().to_path_buf()).identity_file();
    assert!(identity.is_file(), "the identity file must exist");
    case.write_unit(&lptr_bin());
    let tools = FakeTools::builder().write();

    let run = |args: [&str; 2]| {
        let output = case.cmd(&tools, &lptr_bin()).args(args).output().unwrap();
        let records = tools.records();
        (output, records)
    };

    let (output, records) = run(["service", "stop"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        records.last().map(String::as_str),
        Some("systemctl --user disable --now lptr.service"),
        "the stop disables: {records:?}"
    );

    let (output, records) = run(["service", "start"]);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(
        records.last().map(String::as_str),
        Some("systemctl --user enable --now lptr.service"),
        "the start enables: {records:?}"
    );

    let (output, records) = run(["service", "uninstall"]);
    assert_eq!(output.status.code(), Some(0));
    let tail: Vec<&str> = records
        .iter()
        .rev()
        .take(2)
        .rev()
        .map(String::as_str)
        .collect();
    assert_eq!(
        tail,
        [
            "systemctl --user disable --now lptr.service",
            "systemctl --user daemon-reload",
        ],
        "the uninstall disables then reloads: {records:?}"
    );
    assert!(!case.unit_path().exists(), "the unit file is gone");
    assert!(identity.is_file(), "the identity file stays");
    assert!(
        !records.iter().any(|line| line.contains("linger")),
        "the uninstall leaves linger alone: {records:?}"
    );

    let (output, _) = run(["service", "start"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("not installed") && stderr.contains("lptr service install"),
        "the message names the install command: {stderr}"
    );
}

/// A second install from a new binary path rewrites the unit with that
/// path, reloads, and restarts. `service status` then shows the version
/// on disk of that path beside the running version. The holder units
/// exist, so the install is no move from the old unit form.
///
/// Falsification: drop the `restart` call of the reinstall branch in
/// `Systemd::install`. The restart record assertion goes RED.
#[test]
fn lan_reinstall_rewrites_and_restarts() {
    let case = Case::new();
    let bin_dir = TempDir::new().unwrap();
    let new_bin = bin_dir.path().join("lptr");
    fs::copy(lptr_bin(), &new_bin).unwrap();
    let new_bin = fs::canonicalize(&new_bin).unwrap();
    case.write_units(Path::new("/old/path/lptr"));
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let show = format!(
        "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\n\
         MainPID=4242\nNRestarts=0\nExecMainCode=0\nExecMainStatus=0\n\
         ExecStart={{ path={} ; argv[]={} service run ; ignore_errors=no }}\n",
        new_bin.display(),
        new_bin.display()
    );
    let tools = FakeTools::builder().show(&show).write();

    let output = case
        .cmd(&tools, &new_bin)
        .args(["service", "install"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        stdout.contains("unit file rewritten"),
        "the output names the rewrite: {stdout}"
    );
    let unit = fs::read_to_string(case.unit_path()).unwrap();
    assert!(
        unit.contains(&format!("ExecStart={} service run", new_bin.display())),
        "the unit names the new path: {unit}"
    );
    let records = tools.records();
    let reload = record_index(&records, "systemctl --user daemon-reload").expect("daemon-reload");
    let restart = record_index(&records, "systemctl --user restart lptr.service").expect("restart");
    assert!(reload < restart, "reload before restart: {records:?}");

    let output = case
        .cmd(&tools, &new_bin)
        .args(["service", "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    let version = lptr_build::BUILD;
    assert!(
        stdout.contains(&format!("service: running (v{version}")),
        "the service line: {stdout}"
    );
    assert!(
        stdout.contains("manager: systemd, installed, enabled, active (running), pid 4242"),
        "the manager line: {stdout}"
    );
    assert!(
        stdout.contains(&format!(
            "binary: {}, version on disk {version}, running {version}",
            new_bin.display()
        )),
        "the binary line: {stdout}"
    );
}

/// The version on disk comes from `<path> --version` of the binary that
/// the unit names, not from the running Service. A fake executable at
/// the unit path prints a distinct version. `service status` shows it
/// beside the running version in the text and in the JSON.
///
/// Falsification: fill `version_on_disk` with the compiled version in
/// `Systemd::status`. The binary line assertion goes RED.
#[test]
fn lan_status_reads_the_version_from_the_unit_binary() {
    let case = Case::new();
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let bin_dir = TempDir::new().unwrap();
    let fake_bin = bin_dir.path().join("lptr");
    fs::write(&fake_bin, "#!/bin/sh\necho 'lptr 9.9.9'\n").unwrap();
    fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();
    case.write_unit(&fake_bin);
    let show = format!(
        "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\n\
         MainPID=4242\nNRestarts=0\nExecMainCode=0\nExecMainStatus=0\n\
         ExecStart={{ path={} ; argv[]={} service run ; ignore_errors=no }}\n",
        fake_bin.display(),
        fake_bin.display()
    );
    let tools = FakeTools::builder().show(&show).write();
    let running = lptr_build::BUILD;
    assert_ne!(running, "9.9.9");

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert_eq!(
        stdout.lines().nth(2),
        Some(
            format!(
                "binary: {}, version on disk 9.9.9, running {running}",
                fake_bin.display()
            )
            .as_str()
        ),
        "the binary line: {stdout}"
    );

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["binary"]["version_on_disk"], "9.9.9");
    assert_eq!(json["binary"]["version"], "9.9.9");
    assert_eq!(json["binary"]["commit"], serde_json::Value::Null);
    assert_eq!(json["binary"]["missing"], false);
    assert_eq!(json["service"]["version"], lptr_build::VERSION);
}

/// A unit path that names no file gives the missing word on the
/// `binary:` line, and `binary.missing: true` in the JSON. The exit code
/// stays the code of the Service state. It is 0 with a running Service,
/// 3 with none, and 1 with a Service that does not answer.
///
/// Falsification: let `BinaryInfo::read` set `missing` to false. The
/// line then names an unknown version on disk, and the line assertion
/// goes RED.
#[test]
fn lan_status_names_a_missing_binary() {
    let case = Case::new();
    let svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let bin_dir = TempDir::new().unwrap();
    let gone = bin_dir.path().join("lptr");
    case.write_unit(&gone);
    let show = format!(
        "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\n\
         MainPID=4242\nNRestarts=0\nExecMainCode=0\nExecMainStatus=0\n\
         ExecStart={{ path={} ; argv[]={} service run ; ignore_errors=no }}\n",
        gone.display(),
        gone.display()
    );
    let tools = FakeTools::builder().show(&show).write();
    let line = format!(
        "binary: {} is missing, running {}",
        gone.display(),
        lptr_build::BUILD
    );

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert_eq!(stdout.lines().nth(2), Some(line.as_str()), "{stdout}");

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(0));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["binary"]["missing"], true);
    assert_eq!(json["binary"]["path"], gone.display().to_string());
    assert_eq!(json["binary"]["version_on_disk"], serde_json::Value::Null);

    drop(svc);
    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(3), "no Service runs: {stdout}");
    assert!(
        stdout.contains(&format!(
            "binary: {} is missing, running unknown",
            gone.display()
        )),
        "{stdout}"
    );

    // A socket that closes each connection is a Service that does not
    // answer. The exit code is then 1, and the binary line stays.
    let _ = fs::remove_file(case.data_dir().join("lptr.sock"));
    let silent = SilentService::closing(case.data_dir());
    for args in [&["service", "status"][..], &["service", "status", "--json"]] {
        let output = case.cmd(&tools, &lptr_bin()).args(args).output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {stdout}{stderr}");
        if args.len() == 2 {
            assert!(stderr.contains("service: not responding"), "{stderr}");
            assert!(
                stdout.contains(&format!(
                    "binary: {} is missing, running unknown",
                    gone.display()
                )),
                "{stdout}"
            );
        } else {
            let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(json["service"]["state"], "not_responding");
            assert_eq!(json["binary"]["missing"], true);
        }
    }
    drop(silent);
}

/// A binary that does not answer `--version` does not hold `service
/// status`. The call ends at its bound. The disk version reads as
/// unknown in the text and as null in the JSON. A fake executable at the
/// unit path writes its pid and then sleeps for 30 seconds. After each
/// status, that process is gone: killed and reaped. A direct call of
/// `version_on_disk` from the test process also leaves no zombie child.
///
/// Falsification: in `version_on_disk`, call `run` with no bound. The
/// status then runs until the 30 s timeout of `Case::cmd` ends it, and
/// the exit-code assertion goes RED. In `stop_and_reap`, send no kill.
/// The same assertion goes RED. Let `read_until` wait with no deadline.
/// The same assertion goes RED. In `stop_and_reap`, skip the wait after
/// the kill. The direct call then leaves the probe unreaped, and the
/// process assertion goes RED.
#[test]
fn lan_status_shows_an_unknown_disk_version_when_the_binary_hangs() {
    let case = Case::new();
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let bin_dir = TempDir::new().unwrap();
    let fake_bin = bin_dir.path().join("lptr");
    fs::write(
        &fake_bin,
        "#!/bin/sh\necho $$ > \"$0.pid\"\nexec sleep 30\n",
    )
    .unwrap();
    fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();
    case.write_unit(&fake_bin);
    let pid_file = PathBuf::from(format!("{}.pid", fake_bin.display()));
    let show = format!(
        "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\n\
         MainPID=4242\nNRestarts=0\nExecMainCode=0\nExecMainStatus=0\n\
         ExecStart={{ path={} ; argv[]={} service run ; ignore_errors=no }}\n",
        fake_bin.display(),
        fake_bin.display()
    );
    let tools = FakeTools::builder().show(&show).write();
    let running = lptr_build::BUILD;
    let bound = lptr::service_manager::VERSION_PROBE_WAIT + Duration::from_secs(4);

    let started = Instant::now();
    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "status"])
        .output()
        .unwrap();
    let elapsed = started.elapsed();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert!(
        elapsed >= lptr::service_manager::VERSION_PROBE_WAIT && elapsed < bound,
        "the status waits for the version bound and no longer: {elapsed:?}"
    );
    assert_eq!(
        stdout.lines().nth(2),
        Some(
            format!(
                "binary: {}, version on disk unknown, running {running}",
                fake_bin.display()
            )
            .as_str()
        ),
        "the binary line: {stdout}"
    );
    assert_probe_gone(&pid_file, "the text status");

    let started = Instant::now();
    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "status", "--json"])
        .output()
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(output.status.code(), Some(0));
    assert!(
        elapsed < bound,
        "the JSON status ends at the bound: {elapsed:?}"
    );
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["binary"]["version_on_disk"], serde_json::Value::Null);
    assert_eq!(json["service"]["version"], lptr_build::VERSION);
    assert_probe_gone(&pid_file, "the JSON status");

    // The test process is the parent here, so an unreaped probe stays a
    // zombie that the assertion sees.
    let started = Instant::now();
    let version =
        lptr::service_manager::version_on_disk(&lptr::service_manager::ToolRunner, &fake_bin);
    let elapsed = started.elapsed();
    assert_eq!(version, None, "the hung binary has no version");
    assert!(
        elapsed < bound,
        "the direct call ends at the bound: {elapsed:?}"
    );
    assert_probe_gone(&pid_file, "the direct call");
}

/// A child of the version probe that holds both output streams does not
/// hold `service status`. Each fake binary at the unit path starts a
/// `sleep 20` that keeps the streams, and records both pids. One fake
/// waits for the sleep. The other prints a version and exits at once.
/// Each status ends at the version bound, and the disk version reads as
/// unknown. The fake is gone and reaped. The sleep is out of scope of the
/// probe, so the test ends it.
///
/// The sleep ends before the 30 s timeout of `Case::cmd`. A status that
/// waits for the streams thus ends with exit 0 after 20 s. The time
/// assertion is then the one that goes RED.
///
/// Falsification: let `read_until` wait with no deadline. The status of
/// the waiting fake then ends with the sleep, and its time assertion
/// goes RED. In `read_tool`, read with no deadline once the tool exits.
/// The status of the exiting fake then ends with the sleep too, and its
/// time assertion goes RED. In `stop_and_reap`, send no kill. The
/// process assertion of the waiting fake goes RED.
#[test]
fn lan_status_ends_at_the_bound_when_a_version_probe_child_holds_the_streams() {
    let case = Case::new();
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let bin_dir = TempDir::new().unwrap();
    let running = lptr_build::BUILD;
    let bound = lptr::service_manager::VERSION_PROBE_WAIT + Duration::from_secs(4);
    let fakes = [("waits", "wait\n"), ("exits", "echo 'lptr 9.9.9'\n")];
    for (name, tail) in fakes {
        let fake_bin = bin_dir.path().join(name).join("lptr");
        fs::create_dir_all(fake_bin.parent().unwrap()).unwrap();
        let script =
            format!("#!/bin/sh\necho $$ > \"$0.pid\"\nsleep 20 &\necho $! > \"$0.child\"\n{tail}");
        fs::write(&fake_bin, script).unwrap();
        fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();
        case.write_unit(&fake_bin);
        let show = format!(
            "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\n\
             MainPID=4242\nNRestarts=0\nExecMainCode=0\nExecMainStatus=0\n\
             ExecStart={{ path={} ; argv[]={} service run ; ignore_errors=no }}\n",
            fake_bin.display(),
            fake_bin.display()
        );
        let tools = FakeTools::builder().show(&show).write();

        let started = Instant::now();
        let output = case
            .cmd(&tools, &lptr_bin())
            .args(["service", "status"])
            .output()
            .unwrap();
        let elapsed = started.elapsed();
        let stdout = String::from_utf8_lossy(&output.stdout);
        let child_pid = take_pid(&PathBuf::from(format!("{}.child", fake_bin.display())));
        // SAFETY: the pid is the sleep of this fake. A child of the probe
        // is out of scope of the status, so the test ends it.
        unsafe {
            libc::kill(child_pid, libc::SIGKILL);
        }
        assert_probe_gone(
            &PathBuf::from(format!("{}.pid", fake_bin.display())),
            &format!("{name}: the status"),
        );
        assert_eq!(output.status.code(), Some(0), "{name}: stdout: {stdout}");
        assert!(
            elapsed >= lptr::service_manager::VERSION_PROBE_WAIT && elapsed < bound,
            "{name}: the status waits for the version bound and no longer: {elapsed:?}"
        );
        assert_eq!(
            stdout.lines().nth(2),
            Some(
                format!(
                    "binary: {}, version on disk unknown, running {running}",
                    fake_bin.display()
                )
                .as_str()
            ),
            "{name}: the binary line: {stdout}"
        );
    }
}

/// The state letter of process `pid` in `/proc`, or `None` when the
/// process is gone and reaped. A zombie reads as `Some('Z')`.
fn process_state(pid: i32) -> Option<char> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(") ")?.1.chars().next()
}

/// The pid that a fake binary wrote to `pid_file`. The file is removed,
/// so the next probe writes a fresh one.
fn take_pid(pid_file: &Path) -> i32 {
    let text = fs::read_to_string(pid_file)
        .unwrap_or_else(|error| panic!("the probe writes {}: {error}", pid_file.display()));
    fs::remove_file(pid_file).unwrap();
    text.trim()
        .parse()
        .unwrap_or_else(|error| panic!("a pid in {}: {text:?}: {error}", pid_file.display()))
}

/// Assert that the probe whose pid is in `pid_file` is gone: killed and
/// reaped, not a zombie.
fn assert_probe_gone(pid_file: &Path, step: &str) {
    let pid = take_pid(pid_file);
    let state = process_state(pid);
    if state.is_some() {
        // SAFETY: the pid is the fake probe of this test. SIGKILL ends a
        // probe that the code under test left alive.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
    assert_eq!(
        state, None,
        "{step}: the probe {pid} is gone and reaped when the call returns"
    );
}

// ---------------------------------------------------------------------------
// launchd
// ---------------------------------------------------------------------------

/// The folders of one launchd case: the home and the data directory.
struct LaunchdCase {
    home: TempDir,
    data: TempDir,
}

impl LaunchdCase {
    fn new() -> Self {
        Self {
            home: TempDir::new().unwrap(),
            data: TempDir::new().unwrap(),
        }
    }

    fn data_dir(&self) -> &Path {
        self.data.path()
    }

    fn plist_path(&self) -> PathBuf {
        self.home
            .path()
            .join("Library")
            .join("LaunchAgents")
            .join("dev.looptier.lptr.plist")
    }

    /// An `lptr` process command that selects launchd, with the fake
    /// tools first on `PATH`.
    fn std_cmd(&self, tools: &FakeTools, binary: &Path) -> std::process::Command {
        let mut cmd = std::process::Command::new(binary);
        cmd.env_clear()
            .env("LPTR_DATA_DIR", self.data_dir())
            .env("HOME", self.home.path())
            .env("USER", "tester")
            .env("PATH", tools.path_env(false))
            .env("LPTR_TEST_SERVICE_MANAGER", "launchd");
        cmd
    }

    /// The same command as [`Self::std_cmd`], bounded at 30 s.
    fn cmd(&self, tools: &FakeTools, binary: &Path) -> Command {
        let mut cmd = Command::from_std(self.std_cmd(tools, binary));
        cmd.timeout(Duration::from_secs(30));
        cmd
    }

    /// Write a plist with the given binary path, as an earlier install
    /// left it.
    fn write_plist(&self, binary: &Path) {
        let path = self.plist_path();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let plist = Plist {
            binary: binary.to_path_buf(),
            data_dir: Some(self.data_dir().to_path_buf()),
        };
        fs::write(&path, plist.text()).unwrap();
    }
}

/// The `launchctl` record of one call on the service target.
fn launchctl_service(verb: &str) -> String {
    format!("launchctl {verb} gui/{}/dev.looptier.lptr", uid())
}

/// The `launchctl` record of the `bootstrap` of `plist`.
fn launchctl_bootstrap(plist: &Path) -> String {
    format!("launchctl bootstrap gui/{} {}", uid(), plist.display())
}

/// The records that the calls after the first `from` records added.
fn records_after(tools: &FakeTools, from: usize) -> Vec<String> {
    tools.records().split_off(from)
}

/// The keep-alive key blocks of the plist. Each block must stand in the
/// written file.
const PLIST_KEEP_ALIVE_BLOCKS: [&str; 4] = [
    "  <key>RunAtLoad</key>\n  <true/>\n",
    "  <key>KeepAlive</key>\n  <dict>\n    <key>SuccessfulExit</key>\n    <false/>\n  </dict>\n",
    "  <key>ProcessType</key>\n  <string>Interactive</string>\n",
    "  <key>AbandonProcessGroup</key>\n  <true/>\n",
];

/// Each command calls `launchctl` as the macOS column of the manager
/// table says, row by row. Each command reads `print` first and skips the
/// call that the state of the agent makes wrong. The install writes the plist with the keys of
/// the agent and mode 0644. The status reads `print`. The uninstall
/// removes the plist, and the data directory stays. A command without a
/// plist then refuses with no call.
///
/// The fake `launchctl` keeps the loaded state. A harness Service stands
/// in for the agent. It starts after the `bootstrap` of the install. It
/// stops after the `bootout` of the stop.
///
/// Falsification: drop the `AbandonProcessGroup` lines of `Plist::text`.
/// The key block assertion goes RED. Drop `SuccessfulExit` from the
/// `KeepAlive` dictionary. The same assertion goes RED. Swap `bootout`
/// and `disable` in `Launchd::stop`. The stop row assertion goes RED.
/// Write the plist after the `bootstrap` in `Launchd::install`. The fake
/// refuses a `bootstrap` without a plist file, and the install exit code
/// assertion goes RED.
#[test]
fn launchctl_calls_match_the_table() {
    let case = LaunchdCase::new();
    let binary = lptr_bin();
    let tools = FakeTools::builder()
        .without_systemctl()
        .launchctl(false, &binary)
        .write();
    let plist = case.plist_path();

    // install: print (not loaded), write, enable, bootstrap.
    let mut install = case
        .std_cmd(&tools, &binary)
        .args(["service", "install"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let bootstrap = launchctl_bootstrap(&plist);
    let until = Instant::now() + Duration::from_secs(20);
    while !tools.records().contains(&bootstrap) {
        if Instant::now() >= until {
            let _ = install.kill();
            let _ = install.wait();
            panic!("the install calls bootstrap: {:?}", tools.records());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let output = install.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        tools.records(),
        [
            launchctl_service("print"),
            launchctl_service("enable"),
            bootstrap.clone(),
        ],
        "the install row"
    );
    let text = fs::read_to_string(&plist).unwrap();
    for block in PLIST_KEEP_ALIVE_BLOCKS {
        assert!(text.contains(block), "the plist holds {block:?}: {text}");
    }
    let expected = Plist {
        binary: binary.clone(),
        data_dir: Some(case.data_dir().to_path_buf()),
    };
    assert_eq!(text, expected.text());
    let mode = fs::metadata(&plist).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644, "the plist mode must be 0644, got {mode:o}");
    assert!(
        stdout.contains(&format!("written: {}", plist.display()))
            && stdout.contains("service: running"),
        "stdout names the plist and the running service: {stdout}"
    );
    assert!(tools.launchd_loaded(), "the agent is loaded");

    // stop: print (loaded), bootout, print until it fails, disable.
    let from = tools.records().len();
    let output = case
        .cmd(&tools, &binary)
        .args(["service", "stop"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert_eq!(
        records_after(&tools, from),
        [
            launchctl_service("print"),
            launchctl_service("bootout"),
            launchctl_service("print"),
            launchctl_service("disable")
        ],
        "the stop row"
    );
    assert!(
        stdout.contains("stopped and disabled dev.looptier.lptr"),
        "stdout: {stdout}"
    );
    // The agent is out, so its Service ends.
    drop(svc);

    // start: print (not loaded), enable, bootstrap.
    let from = tools.records().len();
    let output = case
        .cmd(&tools, &binary)
        .args(["service", "start"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert_eq!(
        records_after(&tools, from),
        [
            launchctl_service("print"),
            launchctl_service("enable"),
            bootstrap.clone()
        ],
        "the start row"
    );
    assert!(
        stdout.contains("enabled and started dev.looptier.lptr"),
        "stdout: {stdout}"
    );

    // restart: print (loaded), kickstart -k, with no session warning.
    let from = tools.records().len();
    let output = case
        .cmd(&tools, &binary)
        .args(["service", "restart"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert_eq!(
        records_after(&tools, from),
        [
            launchctl_service("print"),
            format!("launchctl kickstart -k gui/{}/dev.looptier.lptr", uid())
        ],
        "the restart row"
    );
    assert!(
        stdout.contains("restarted dev.looptier.lptr"),
        "stdout: {stdout}"
    );
    assert!(!stderr.contains("session"), "no session warning: {stderr}");

    // status: print, in the text and in the JSON.
    let from = tools.records().len();
    let output = case
        .cmd(&tools, &binary)
        .args(["service", "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(3), "no Service runs: {stdout}");
    assert_eq!(
        records_after(&tools, from),
        [launchctl_service("print")],
        "the status row"
    );
    assert!(
        stdout.contains("manager: launchd, installed, loaded (running), pid 4242, last exit 1\n"),
        "the manager line: {stdout}"
    );
    let version = lptr_build::BUILD;
    assert!(
        stdout.contains(&format!(
            "binary: {}, version on disk {version}, running unknown",
            binary.display()
        )),
        "the binary line: {stdout}"
    );
    let output = case
        .cmd(&tools, &binary)
        .args(["service", "status", "--json"])
        .output()
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let manager = &json["manager"];
    assert_eq!(manager["kind"], "launchd");
    assert_eq!(manager["name"], "dev.looptier.lptr");
    assert_eq!(manager["active_state"], "loaded");
    assert_eq!(manager["sub_state"], "running");
    assert_eq!(manager["pid"], 4242);
    assert_eq!(manager["restarts"], serde_json::Value::Null);
    assert_eq!(manager["last_exit"]["code"], 1);

    // uninstall: print (loaded), bootout, print until it fails, then the
    // plist goes; the data stays.
    let from = tools.records().len();
    let output = case
        .cmd(&tools, &binary)
        .args(["service", "uninstall"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert_eq!(
        records_after(&tools, from),
        [
            launchctl_service("print"),
            launchctl_service("bootout"),
            launchctl_service("print")
        ],
        "the uninstall row"
    );
    assert!(!plist.exists(), "the uninstall removes the plist");
    assert!(
        stdout.contains(&format!("removed: {}", plist.display())),
        "stdout names the plist: {stdout}"
    );
    assert!(case.data_dir().is_dir(), "the data directory stays");
    let entries = fs::read_dir(case.data_dir()).unwrap().count();
    assert!(entries > 0, "the data directory stays with its files");

    // Without a plist each command refuses with no call.
    let from = tools.records().len();
    for command in ["stop", "start", "restart", "uninstall"] {
        let output = case
            .cmd(&tools, &binary)
            .args(["service", command])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{command}: {stderr}");
        assert!(
            stderr.contains("not installed"),
            "{command} names the missing install: {stderr}"
        );
    }
    assert_eq!(records_after(&tools, from), Vec::<String>::new());
}

/// A second install over a loaded agent boots it out first and waits
/// until `print` fails. It then writes the plist with the new binary,
/// enables, and bootstraps it. The output line names the plist, not the
/// unit file of systemd.
///
/// Falsification: skip the `bootout` of a loaded agent in
/// `Launchd::install`. The fake then refuses the `bootstrap` of the loaded
/// agent, and the exit code assertion goes RED. Print the systemd line
/// for every manager in `run_install`. The output assertion goes RED.
#[test]
fn launchd_reinstall_boots_out_the_loaded_agent() {
    let case = LaunchdCase::new();
    let binary = lptr_bin();
    case.write_plist(Path::new("/old/path/lptr"));
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let tools = FakeTools::builder()
        .without_systemctl()
        .launchctl(true, &binary)
        .write();

    let output = case
        .cmd(&tools, &binary)
        .args(["service", "install"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        tools.records(),
        [
            launchctl_service("print"),
            launchctl_service("bootout"),
            launchctl_service("print"),
            launchctl_service("enable"),
            launchctl_bootstrap(&case.plist_path()),
        ],
        "the install row of a loaded agent"
    );
    let text = fs::read_to_string(case.plist_path()).unwrap();
    assert!(
        text.contains(&format!("<string>{}</string>", binary.display())),
        "the plist names the new binary: {text}"
    );
    assert_eq!(
        stdout.lines().next(),
        Some(
            format!(
                "plist rewritten: {}; the service restarts on the new path",
                case.plist_path().display()
            )
            .as_str()
        ),
        "the output names the plist: {stdout}"
    );
    assert!(
        !stdout.contains("unit file"),
        "no systemd term on launchd: {stdout}"
    );
}

/// A Service that answers while the agent is not loaded runs outside
/// launchd. The install refuses with one line and writes no plist. With a
/// plist in place, the start refuses with the same line and calls only
/// `print`.
///
/// Falsification: drop the foreground check of `Launchd::install`. The
/// exit code assertion goes RED. Drop the foreground check of
/// `Launchd::start`. The exit code assertion of the start step goes RED.
#[test]
fn launchd_install_refuses_a_foreground_service() {
    let case = LaunchdCase::new();
    let binary = lptr_bin();
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let tools = FakeTools::builder()
        .without_systemctl()
        .launchctl(false, &binary)
        .write();

    let output = case
        .cmd(&tools, &binary)
        .args(["service", "install"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert_eq!(
        stderr,
        "error: a service runs outside the service manager; stop that service first, \
         then run the command again\n"
    );
    assert_eq!(tools.records(), [launchctl_service("print")]);
    assert!(!case.plist_path().exists(), "no plist is written");

    // start: the same refusal after `print`, and no other call.
    case.write_plist(&binary);
    let from = tools.records().len();
    let (code, stdout, stderr) = launchd_command(&case, &tools, &binary, "start");
    assert_eq!(
        code,
        Some(1),
        "the start refuses: stdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        stderr,
        "error: a service runs outside the service manager; stop that service first, \
         then run the command again\n"
    );
    assert_eq!(
        records_after(&tools, from),
        [launchctl_service("print")],
        "the start calls only print"
    );
    assert!(!tools.launchd_loaded(), "the agent stays out");
}

/// A failed `bootout` ends the uninstall with `manager_failed`. The plist
/// stays, so the uninstall can run again.
///
/// Falsification: remove the plist before the `bootout` in
/// `Launchd::uninstall`. The plist assertion goes RED.
#[test]
fn launchd_uninstall_keeps_the_plist_when_bootout_fails() {
    let case = LaunchdCase::new();
    let binary = lptr_bin();
    case.write_plist(&binary);
    let tools = FakeTools::builder()
        .without_systemctl()
        .launchctl(true, &binary)
        .launchctl_fail(
            &format!("bootout gui/{}/dev.looptier.lptr", uid()),
            5,
            "fake launchctl: bootout failed",
        )
        .write();

    let output = case
        .cmd(&tools, &binary)
        .args(["service", "uninstall"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "stderr: {stderr}");
    assert_eq!(
        stderr,
        "error: launchctl exited with code 5: fake launchctl: bootout failed\n"
    );
    assert_eq!(
        tools.records(),
        [launchctl_service("print"), launchctl_service("bootout")]
    );
    assert!(case.plist_path().is_file(), "the plist stays");
}

/// A failed `launchctl` call names the first stderr line that is not
/// blank. launchctl writes the cause there and a hint to run as root
/// after it.
///
/// The fake `bootstrap` writes the stderr of a real macOS 26.6.1 refusal,
/// with a blank line before and after it.
///
/// Falsification: let `Launchd::run_ok` take the last stderr line. The
/// stderr assertion goes RED with the root hint. Let `first_stderr_line`
/// keep a blank line. The same assertion goes RED with an empty detail.
#[test]
fn launchd_error_names_the_first_stderr_line() {
    let case = LaunchdCase::new();
    let binary = lptr_bin();
    let plist = case.plist_path();
    let tools = FakeTools::builder()
        .without_systemctl()
        .launchctl(false, &binary)
        .launchctl_fail(
            &format!("bootstrap gui/{} {}", uid(), plist.display()),
            5,
            "\nBootstrap failed: 5: Input/output error\n\
             Try re-running the command as root for richer errors.\n",
        )
        .write();

    let (code, stdout, stderr) = launchd_command(&case, &tools, &binary, "install");
    assert_eq!(code, Some(1), "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(
        stderr,
        "error: launchctl exited with code 5: Bootstrap failed: 5: Input/output error\n"
    );
    assert_eq!(
        tools.records(),
        [
            launchctl_service("print"),
            launchctl_service("enable"),
            launchctl_bootstrap(&plist),
        ]
    );
}

/// `bootout` returns before launchd removes the agent. launchd keeps the
/// label as `SIGTERMed` until the process exits, and a `bootstrap` in that
/// time fails with exit 5. A second install therefore polls `print` after
/// the `bootout`. It writes the plist and bootstraps only after `print`
/// fails.
///
/// The fake `launchctl` keeps the label for three `print` calls after the
/// `bootout`.
///
/// Falsification: let `Launchd::install` call `bootout` through `run_ok`
/// without the wait. The fake refuses the `bootstrap` of the label that it
/// still holds, and the exit code assertion goes RED.
#[test]
fn launchd_reinstall_waits_until_the_agent_is_out() {
    let case = LaunchdCase::new();
    let binary = lptr_bin();
    case.write_plist(Path::new("/old/path/lptr"));
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let tools = FakeTools::builder()
        .without_systemctl()
        .launchctl(true, &binary)
        .launchctl_bootout_linger(3)
        .write();

    let (code, stdout, stderr) = launchd_command(&case, &tools, &binary, "install");
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    let print = launchctl_service("print");
    assert_eq!(
        tools.records(),
        [
            print.clone(),
            launchctl_service("bootout"),
            print.clone(),
            print.clone(),
            print.clone(),
            print,
            launchctl_service("enable"),
            launchctl_bootstrap(&case.plist_path()),
        ],
        "three prints find the agent after the bootout, the fourth fails"
    );
    assert!(tools.launchd_running(), "the new agent runs");
    let text = fs::read_to_string(case.plist_path()).unwrap();
    assert!(
        text.contains(&format!("<string>{}</string>", binary.display())),
        "the plist names the new binary: {text}"
    );
}

/// A stop and an uninstall of a loaded agent wait after the `bootout`
/// until `print` fails. Each command thus ends with the agent out. A
/// `start` or an `install` right after it then finds no loaded label.
///
/// The fake `launchctl` keeps the label for two `print` calls after the
/// `bootout`.
///
/// Falsification: let `Launchd::stop` call `bootout` through `run_ok`
/// without the wait. The stop row assertion goes RED, and the agent is
/// still loaded. Do the same in `Launchd::uninstall`. The uninstall row
/// assertion goes RED.
#[test]
fn launchd_stop_and_uninstall_wait_until_the_agent_is_out() {
    let binary = lptr_bin();
    let print = launchctl_service("print");
    let waited = [
        print.clone(),
        launchctl_service("bootout"),
        print.clone(),
        print.clone(),
        print.clone(),
    ];
    for command in ["stop", "uninstall"] {
        let case = LaunchdCase::new();
        case.write_plist(&binary);
        let tools = FakeTools::builder()
            .without_systemctl()
            .launchctl(true, &binary)
            .launchctl_bootout_linger(2)
            .write();

        let (code, stdout, stderr) = launchd_command(&case, &tools, &binary, command);
        assert_eq!(
            code,
            Some(0),
            "{command}: stdout: {stdout}\nstderr: {stderr}"
        );
        let mut expected = waited.to_vec();
        if command == "stop" {
            expected.push(launchctl_service("disable"));
        }
        assert_eq!(tools.records(), expected, "the {command} row");
        assert!(!tools.launchd_loaded(), "{command}: the agent is out");
        assert_eq!(
            case.plist_path().is_file(),
            command == "stop",
            "{command}: only the uninstall removes the plist"
        );
    }
}

/// The wait after `bootout` ends at its bound of 10 s, with one `print`
/// every 100 ms. The install then fails with one line that names the
/// bound and the state of the last `print`. `bootout` exited 0, so the
/// line holds no exit code. The install writes no plist and runs no
/// `enable` and no `bootstrap`.
///
/// The fake `launchctl` keeps the label for more `print` calls than the
/// bound permits.
///
/// Falsification: let `Launchd::bootout` return `Ok(())` at the bound. The
/// install then runs `bootstrap`, the fake refuses it with exit 5, and the
/// stderr assertion goes RED. Set `BOOTOUT_WAIT` to 1 s, or
/// `BOOTOUT_POLL_PAUSE` to 0 ms. The value assertions go RED. Drop the
/// pause of the wait. The poll count assertion goes RED.
#[test]
fn launchd_bootout_wait_ends_at_the_bound() {
    let case = LaunchdCase::new();
    let binary = lptr_bin();
    case.write_plist(Path::new("/old/path/lptr"));
    let tools = FakeTools::builder()
        .without_systemctl()
        .launchctl(true, &binary)
        .launchctl_bootout_linger(10_000)
        .write();

    assert_eq!(BOOTOUT_WAIT, Duration::from_secs(10), "the bound");
    assert_eq!(BOOTOUT_POLL_PAUSE, Duration::from_millis(100), "the pause");

    let started = Instant::now();
    let (code, stdout, stderr) = launchd_command(&case, &tools, &binary, "install");
    let elapsed = started.elapsed();
    assert_eq!(code, Some(1), "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(
        stderr,
        "error: launchd still holds the agent 10 seconds after launchctl bootout; \
         launchd reports SIGTERMed\n"
    );
    assert!(
        elapsed >= BOOTOUT_WAIT,
        "the install waits for the bound: {elapsed:?}"
    );
    assert!(
        elapsed < BOOTOUT_WAIT + Duration::from_secs(10),
        "the install ends near the bound: {elapsed:?}"
    );
    let print = launchctl_service("print");
    let records = tools.records();
    assert_eq!(
        records[..3],
        [print.clone(), launchctl_service("bootout"), print.clone()]
    );
    assert!(
        records[2..].iter().all(|record| *record == print),
        "only print after the bootout: {records:?}"
    );
    assert!(
        records.len() > 4,
        "the wait polls more than once: {records:?}"
    );
    // A pause of 100 ms in a wait of 10 s permits at most 101 `print`
    // calls after the `bootout`.
    let polls = records.len() - 2;
    assert!(
        polls <= 101,
        "one print per pause: {polls} prints in {elapsed:?}"
    );
    assert!(tools.launchd_loaded(), "launchd still holds the agent");
    let text = fs::read_to_string(case.plist_path()).unwrap();
    assert!(
        text.contains("<string>/old/path/lptr</string>"),
        "the install writes no plist: {text}"
    );
}

/// Run one `service` command of a launchd case and return the exit code,
/// stdout, and stderr.
fn launchd_command(
    case: &LaunchdCase,
    tools: &FakeTools,
    binary: &Path,
    command: &str,
) -> (Option<i32>, String, String) {
    let output = case
        .cmd(tools, binary)
        .args(["service", command])
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// A stop of an agent that is not loaded skips `bootout` and succeeds.
/// It still runs `disable`, so the agent stays down at the next login.
///
/// Falsification: let `Launchd::stop` run `bootout` without the `print`
/// result. The fake refuses the `bootout`, and the exit code assertion
/// goes RED.
#[test]
fn launchd_stop_of_an_unloaded_agent_succeeds() {
    let case = LaunchdCase::new();
    let binary = lptr_bin();
    case.write_plist(&binary);
    let tools = FakeTools::builder()
        .without_systemctl()
        .launchctl(false, &binary)
        .write();

    let (code, stdout, stderr) = launchd_command(&case, &tools, &binary, "stop");
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(
        tools.records(),
        [launchctl_service("print"), launchctl_service("disable")],
        "the stop row of an unloaded agent"
    );
    assert!(
        stdout.contains("stopped and disabled dev.looptier.lptr"),
        "stdout: {stdout}"
    );
    assert!(!tools.launchd_loaded(), "the agent stays out");
    assert!(case.plist_path().is_file(), "the plist stays");
}

/// An uninstall of an agent that is not loaded skips `bootout`, removes
/// the plist, and succeeds.
///
/// Falsification: let `Launchd::uninstall` run `bootout` without the
/// `print` result. The fake refuses the `bootout`, and the exit code
/// assertion goes RED.
#[test]
fn launchd_uninstall_of_an_unloaded_agent_succeeds() {
    let case = LaunchdCase::new();
    let binary = lptr_bin();
    case.write_plist(&binary);
    let tools = FakeTools::builder()
        .without_systemctl()
        .launchctl(false, &binary)
        .write();

    let (code, stdout, stderr) = launchd_command(&case, &tools, &binary, "uninstall");
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(
        tools.records(),
        [launchctl_service("print")],
        "the uninstall row of an unloaded agent"
    );
    assert!(
        !case.plist_path().exists(),
        "the uninstall removes the plist"
    );
    assert!(
        stdout.contains(&format!("removed: {}", case.plist_path().display())),
        "stdout names the plist: {stdout}"
    );
}

/// A start of an agent that is loaded and running skips `bootstrap` and
/// succeeds. It still runs `enable`. It runs no `kickstart`.
///
/// Falsification: let `Launchd::start` run `bootstrap` without the
/// `print` result. The fake refuses the `bootstrap` of a loaded agent,
/// and the exit code assertion goes RED.
#[test]
fn launchd_start_of_a_loaded_agent_succeeds() {
    let case = LaunchdCase::new();
    let binary = lptr_bin();
    case.write_plist(&binary);
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let tools = FakeTools::builder()
        .without_systemctl()
        .launchctl(true, &binary)
        .write();

    let (code, stdout, stderr) = launchd_command(&case, &tools, &binary, "start");
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(
        tools.records(),
        [launchctl_service("print"), launchctl_service("enable")],
        "the start row of a loaded agent"
    );
    assert!(
        stdout.contains("enabled and started dev.looptier.lptr"),
        "stdout: {stdout}"
    );
    assert!(
        tools.launchd_running(),
        "the agent stays loaded and running"
    );
}

/// A start of an agent that is loaded and not running runs `enable`, then
/// `kickstart` without `-k`. A second `bootstrap` would fail on the
/// loaded agent. The start succeeds, and the agent runs.
///
/// Falsification: drop the `kickstart` of a stopped agent in
/// `Launchd::enable_and_run`. The start then ends after `enable`, and the
/// record assertion goes RED.
#[test]
fn launchd_start_of_a_loaded_stopped_agent_kickstarts_it() {
    let case = LaunchdCase::new();
    let binary = lptr_bin();
    case.write_plist(&binary);
    let tools = FakeTools::builder()
        .without_systemctl()
        .launchctl(true, &binary)
        .launchctl_stopped()
        .write();
    assert!(
        tools.launchd_loaded() && !tools.launchd_running(),
        "the agent starts loaded and stopped"
    );

    let (code, stdout, stderr) = launchd_command(&case, &tools, &binary, "start");
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(
        tools.records(),
        [
            launchctl_service("print"),
            launchctl_service("enable"),
            launchctl_service("kickstart"),
        ],
        "the start row of a loaded, stopped agent"
    );
    assert!(
        stdout.contains("enabled and started dev.looptier.lptr"),
        "stdout: {stdout}"
    );
    assert!(tools.launchd_running(), "the agent runs after the start");
}

/// A Service that answers while the agent is loaded and does not run is
/// outside launchd. The start refuses with the foreground line and calls
/// only `print`. It runs no `kickstart`. The install refuses with the
/// same line. It runs no `bootout` and keeps the plist.
///
/// Falsification: let `Launchd::refuse_foreground_service` take every
/// loaded agent as managed. The exit code assertion of the start goes
/// RED.
#[test]
fn launchd_refuses_a_foreground_service_beside_a_stopped_agent() {
    let case = LaunchdCase::new();
    let binary = lptr_bin();
    case.write_plist(&binary);
    let plist_text = fs::read_to_string(case.plist_path()).unwrap();
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let tools = FakeTools::builder()
        .without_systemctl()
        .launchctl(true, &binary)
        .launchctl_stopped()
        .write();
    assert!(
        tools.launchd_loaded() && !tools.launchd_running(),
        "the agent starts loaded and stopped"
    );
    let refusal = "error: a service runs outside the service manager; stop that service first, \
                   then run the command again\n";

    let (code, stdout, stderr) = launchd_command(&case, &tools, &binary, "start");
    assert_eq!(
        code,
        Some(1),
        "the start refuses: stdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(stderr, refusal);
    assert_eq!(
        tools.records(),
        [launchctl_service("print")],
        "the start calls only print"
    );
    assert!(
        tools.launchd_loaded() && !tools.launchd_running(),
        "the agent stays loaded and stopped after the start"
    );

    let from = tools.records().len();
    let (code, stdout, stderr) = launchd_command(&case, &tools, &binary, "install");
    assert_eq!(
        code,
        Some(1),
        "the install refuses: stdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(stderr, refusal);
    assert_eq!(
        records_after(&tools, from),
        [launchctl_service("print")],
        "the install calls only print"
    );
    assert!(
        tools.launchd_loaded() && !tools.launchd_running(),
        "the agent stays loaded and stopped after the install"
    );
    assert_eq!(
        fs::read_to_string(case.plist_path()).unwrap(),
        plist_text,
        "the install keeps the plist"
    );
}

/// `service status` reads the `print` output of macOS after a SIGKILL of
/// the agent. That output holds `last terminating signal = Killed: 9`.
/// The text shows `last exit signal 9`, the form of a signal exit under
/// systemd. The JSON last exit has a null code and the signal 9.
///
/// Falsification: drop the `last terminating signal` arm of
/// `parse_print`. The manager line assertion goes RED.
#[test]
fn launchd_status_shows_a_terminating_signal() {
    let case = LaunchdCase::new();
    let binary = lptr_bin();
    case.write_plist(&binary);
    let tools = FakeTools::builder()
        .without_systemctl()
        .launchctl(true, &binary)
        .launchctl_killed()
        .write();

    let (code, stdout, stderr) = launchd_command(&case, &tools, &binary, "status");
    assert_eq!(
        code,
        Some(3),
        "no Service runs: stdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        stdout.lines().nth(1),
        Some("manager: launchd, installed, loaded (running), pid 20034, last exit signal 9"),
        "the manager line: {stdout}"
    );

    let output = case
        .cmd(&tools, &binary)
        .args(["service", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let manager = &json["manager"];
    assert_eq!(manager["kind"], "launchd");
    assert_eq!(manager["sub_state"], "running");
    assert_eq!(manager["pid"], 20034);
    assert_eq!(
        manager["last_exit"],
        serde_json::json!({ "code": null, "signal": 9 })
    );
    assert_eq!(
        tools.records(),
        [launchctl_service("print"), launchctl_service("print")],
        "each status reads print once"
    );
}

/// A restart of an agent that is not loaded runs the calls of a start.
/// These are `enable`, then `bootstrap` of the plist. The restart
/// succeeds, and the agent is loaded.
///
/// Falsification: let `Launchd::restart` run `kickstart -k` without the
/// `print` result. The fake refuses the `kickstart` of an unloaded agent,
/// and the exit code assertion goes RED.
#[test]
fn launchd_restart_of_an_unloaded_agent_starts_it() {
    let case = LaunchdCase::new();
    let binary = lptr_bin();
    case.write_plist(&binary);
    let tools = FakeTools::builder()
        .without_systemctl()
        .launchctl(false, &binary)
        .write();

    let (code, stdout, stderr) = launchd_command(&case, &tools, &binary, "restart");
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    assert_eq!(
        tools.records(),
        [
            launchctl_service("print"),
            launchctl_service("enable"),
            launchctl_bootstrap(&case.plist_path()),
        ],
        "the restart row of an unloaded agent"
    );
    assert!(
        stdout.contains("restarted dev.looptier.lptr"),
        "stdout: {stdout}"
    );
    assert!(tools.launchd_loaded(), "the agent is loaded");
}

/// A first install writes the three units and starts the socket unit
/// before the Service.
///
/// The folder then holds `lptr.service`, `lptr-holder.socket`, and
/// `lptr-holder.service`, each with the text of its builder. After the
/// manager checks, the calls are, in order, `daemon-reload`, `enable
/// --now lptr-holder.socket`, `enable --now lptr.service`, and the two
/// `loginctl` calls. No line names open sessions.
///
/// Falsification: drop the `enable --now lptr-holder.socket` call of
/// `Systemd::install`. The call list goes RED.
#[test]
fn first_install_writes_three_units_and_enables_the_socket() {
    let case = Case::new();
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let tools = FakeTools::builder().write();

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "install"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(0),
        "stdout: {stdout}\nstderr: {stderr}"
    );
    assert!(!names_open_sessions(&stdout) && !names_open_sessions(&stderr));

    let data_dir = std::path::absolute(case.data_dir()).unwrap();
    let expected = [
        (
            "lptr.service",
            UnitFile {
                binary: lptr_bin(),
                data_dir: Some(case.data_dir().to_path_buf()),
            }
            .text(),
        ),
        (
            "lptr-holder.socket",
            HolderSocketUnit {
                data_dir: data_dir.clone(),
            }
            .text()
            .unwrap(),
        ),
        (
            "lptr-holder.service",
            HolderServiceUnit {
                binary: lptr_bin(),
                data_dir,
            }
            .text(),
        ),
    ];
    for (name, text) in &expected {
        assert_eq!(
            fs::read_to_string(case.unit_file(name)).ok().as_deref(),
            Some(text.as_str()),
            "the text of {name}"
        );
    }
    let [linger, readback] = linger_records();
    assert_eq!(
        tools.records(),
        [
            MANAGER_CHECK.to_string(),
            ACTIVE_CHECK.to_string(),
            systemctl("daemon-reload"),
            systemctl("enable --now lptr-holder.socket"),
            systemctl("enable --now lptr.service"),
            linger,
            readback,
        ],
        "the calls of a first install"
    );
}

/// A reinstall with the same binary rewrites the units, reloads, and
/// restarts the Service alone. It keeps an open session and needs no
/// `--force`.
///
/// The first install runs with no session. Then one terminal session
/// opens through the Service of the test. The second install exits 0
/// and prints no refusal: no open sessions and no unknown count. It runs
/// `daemon-reload` and then `restart lptr.service`. No call stops or
/// restarts a holder unit, because the socket unit text did not change.
/// The session still runs in the same holder.
///
/// Then the socket unit on disk gets another text. While the holder runs,
/// the fake `systemctl` names `lptr-holder.service` active. The third
/// install keeps the changed file, prints one warning that names
/// `--force`, and exits 0 with no socket restart. The session runs on.
/// Then the session and the holder end. The fourth install writes the new
/// text and restarts the socket unit. With a new session, a
/// changed text, and `--force`, the fifth install stops
/// `lptr-holder.service` before it restarts the socket unit. The answer
/// `activating` keeps the old socket unit with the warning, as `active`
/// does. The answer `failed` lets the install restart the socket unit.
///
/// Falsification: let `Systemd::ends_sessions` answer true for
/// `Install`. The second install then refuses with the open session, and
/// its exit code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_same_build_reinstall_restarts_the_service_alone() {
    use common::holders::{alive, holder_pids, send_signal, wait_until};
    let fixture = common::services::Fixture::start(1).await;
    let data_dir = fixture.target.dir().to_path_buf();
    let case = Case::new();
    let tools = FakeTools::builder().write();
    let install = |round: &'static str, args: &'static [&'static str]| {
        let mut cmd = case.cmd_in(&tools, &data_dir);
        async move {
            let output = tokio::task::spawn_blocking(move || cmd.args(args).output().unwrap())
                .await
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            assert_eq!(output.status.code(), Some(0), "{round}: {stderr}");
            for text in [&stdout, &stderr] {
                assert!(
                    !names_open_sessions(text) && !text.contains("session count is not known"),
                    "{round}: no refusal: {text}"
                );
            }
            (stdout, stderr)
        }
    };
    const INSTALL: &[&str] = &["service", "install"];

    install("first", INSTALL).await;
    let prefix = fixture.target_prefix();
    let started = fixture
        .controller_run(
            0,
            &[
                "terminal", "new", &prefix, "-d", "--name", "keep", "--shell", "/bin/sh",
            ],
        )
        .await;
    assert_eq!(started.code, 0, "{}", started.stderr);
    fixture.wait_entries(1).await;
    let holders = holder_pids(&data_dir);
    assert_eq!(holders.len(), 1, "one holder: {holders:?}");

    let before = tools.records().len();
    let (stdout, _) = install("second", INSTALL).await;
    assert!(stdout.contains("unit file rewritten"), "{stdout}");
    let [linger, readback] = linger_records();
    assert_eq!(
        tools.records().split_off(before),
        [
            MANAGER_CHECK.to_string(),
            ACTIVE_CHECK.to_string(),
            systemctl("daemon-reload"),
            systemctl("enable --now lptr-holder.socket"),
            systemctl("enable --now lptr.service"),
            systemctl("restart lptr.service"),
            linger,
            readback,
        ],
        "the reinstall restarts the Service alone"
    );
    assert!(
        !tools
            .records()
            .iter()
            .any(|line| line.contains("lptr-holder.service")),
        "no call names the holder service: {:?}",
        tools.records()
    );
    fixture.wait_entries(1).await;
    assert_eq!(holder_pids(&data_dir), holders, "the same holder runs");
    assert!(alive(holders[0]), "the holder of the session runs");

    let socket_unit = case.unit_file("lptr-holder.socket");
    let text = fs::read_to_string(&socket_unit).unwrap();
    let word = data_dir.to_string_lossy().into_owned();
    assert!(text.contains(&word), "the socket unit names {word}: {text}");
    let changed = text.replace(&word, &format!("{word}-old"));
    let calls = |middle: &[&str]| {
        let [linger, readback] = linger_records();
        let mut calls = vec![
            MANAGER_CHECK.to_string(),
            ACTIVE_CHECK.to_string(),
            systemctl("is-active lptr-holder.service"),
            systemctl("daemon-reload"),
            systemctl("enable --now lptr-holder.socket"),
        ];
        calls.extend(middle.iter().map(|call| systemctl(call)));
        calls.extend([
            systemctl("enable --now lptr.service"),
            systemctl("restart lptr.service"),
            linger,
            readback,
        ]);
        calls
    };

    // A running holder keeps the old socket unit without `--force`. Its
    // socket unit is active, as after each install.
    tools.set_holder_active("active");
    tools.set_holder_socket_active("active");
    fs::write(&socket_unit, &changed).unwrap();
    let before = tools.records().len();
    let (_, stderr) = install("third", INSTALL).await;
    let warnings: Vec<&str> = stderr
        .lines()
        .filter(|line| line.starts_with("warning:"))
        .collect();
    assert_eq!(warnings.len(), 1, "one warning: {stderr}");
    assert!(warnings[0].contains("--force"), "{stderr}");
    assert_eq!(
        tools.records().split_off(before),
        calls(&[]),
        "no socket restart under a running holder"
    );
    assert_eq!(
        fs::read_to_string(&socket_unit).unwrap(),
        changed,
        "the changed socket unit stays"
    );
    fixture.wait_entries(1).await;
    assert!(alive(holders[0]), "the session runs on");

    // With no holder the install applies the new text.
    let stopped = fixture
        .controller_run(0, &["terminal", "stop", &prefix, "keep"])
        .await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
    fixture.wait_entries(0).await;
    send_signal(holders[0], libc::SIGTERM);
    assert!(
        wait_until(Duration::from_secs(10), || !alive(holders[0])),
        "the holder ends"
    );
    tools.set_holder_active("inactive");
    let before = tools.records().len();
    install("fourth", INSTALL).await;
    assert_eq!(
        tools.records().split_off(before),
        calls(&["restart lptr-holder.socket"]),
        "the socket unit restarts with no holder"
    );
    assert_eq!(fs::read_to_string(&socket_unit).unwrap(), text);

    // `--force` stops the holder service before the socket restart.
    let started = fixture
        .controller_run(
            0,
            &[
                "terminal", "new", &prefix, "-d", "--name", "next", "--shell", "/bin/sh",
            ],
        )
        .await;
    assert_eq!(started.code, 0, "{}", started.stderr);
    fixture.wait_entries(1).await;
    tools.set_holder_active("active");
    fs::write(&socket_unit, &changed).unwrap();
    let before = tools.records().len();
    install("fifth", &["service", "install", "--force"]).await;
    // Both stops come before the start of the socket unit.
    let mut forced = calls(&[]);
    let start = forced
        .iter()
        .position(|call| *call == systemctl("enable --now lptr-holder.socket"))
        .expect("the socket unit starts");
    forced.insert(start, systemctl("stop lptr-holder.service"));
    forced.insert(start, systemctl("stop lptr-holder.socket"));
    assert_eq!(
        tools.records().split_off(before),
        forced,
        "the forced install stops the socket unit first"
    );
    assert_eq!(fs::read_to_string(&socket_unit).unwrap(), text);

    // A holder service in start counts as active: systemd refuses the
    // start of the socket unit then too.
    tools.set_holder_active("activating");
    fs::write(&socket_unit, &changed).unwrap();
    let before = tools.records().len();
    let (_, stderr) = install("sixth", INSTALL).await;
    assert_eq!(
        stderr
            .lines()
            .filter(|line| line.starts_with("warning:") && line.contains("--force"))
            .count(),
        1,
        "one warning: {stderr}"
    );
    assert_eq!(
        tools.records().split_off(before),
        calls(&[]),
        "no socket restart while the holder service starts"
    );
    assert_eq!(fs::read_to_string(&socket_unit).unwrap(), changed);

    // A failed holder service holds no socket start.
    tools.set_holder_active("failed");
    let before = tools.records().len();
    install("seventh", INSTALL).await;
    assert_eq!(
        tools.records().split_off(before),
        calls(&["restart lptr-holder.socket"]),
        "the socket unit restarts after a failed holder service"
    );
    assert_eq!(fs::read_to_string(&socket_unit).unwrap(), text);
}

/// An install in the old unit form guards the sessions and ends the old
/// holder.
///
/// The unit folder holds the old `lptr.service` alone. A holder of the
/// range `1..=3` serves one session of the Target. The install without
/// `--force` exits 1 with the session refusal and writes nothing. The
/// forced install stops `lptr.service` while the old socket is there.
/// It ends the holder with SIGTERM and waits for the free lock. The socket
/// of the old holder is gone at the `daemon-reload`, the first call after
/// the write. The install starts `lptr.service` once and runs no restart
/// of it. The three units exist, and the old holder process is gone.
///
/// Falsification: drop the SIGTERM of `end_old_holder`. The install then
/// fails on the held lock after 5 s, and the exit code assertion goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_migration_guards_and_ends_the_old_holder() {
    use common::holders::{alive, holder_pids, wait_until};
    use lptr_cap_terminal::holder::socket::{lock_held, socket_path};
    let fixture = common::services::Fixture::start(1).await;
    let data_dir = fixture.target.dir().to_path_buf();
    let home = TempDir::new().unwrap();
    let _old = common::fake_agent::HomeHolder::start(&data_dir, home.path(), Some("1-3"));
    let pids = holder_pids(&data_dir);
    assert_eq!(pids.len(), 1, "one holder of the old form: {pids:?}");
    let prefix = fixture.target_prefix();
    let started = fixture
        .controller_run(
            0,
            &[
                "terminal", "new", &prefix, "-d", "--name", "old", "--shell", "/bin/sh",
            ],
        )
        .await;
    assert_eq!(started.code, 0, "{}", started.stderr);
    fixture.wait_entries(1).await;

    let case = Case::new();
    case.write_unit_for(&lptr_bin(), &data_dir);
    let old_unit = fs::read_to_string(case.unit_path()).unwrap();
    let tools = FakeTools::builder()
        .watch_file(&socket_path(&data_dir))
        .write();

    let refused = tokio::task::spawn_blocking({
        let mut cmd = case.cmd_in(&tools, &data_dir);
        move || cmd.args(["service", "install"]).output().unwrap()
    })
    .await
    .unwrap();
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("one session is open") && stderr.contains("--force"),
        "the session refusal: {stderr}"
    );
    assert_eq!(fs::read_to_string(case.unit_path()).unwrap(), old_unit);
    for name in ["lptr-holder.socket", "lptr-holder.service"] {
        assert!(
            !case.unit_file(name).exists(),
            "the refusal writes no {name}"
        );
    }
    assert_eq!(tools.records(), [MANAGER_CHECK], "the manager check alone");

    let forced = tokio::task::spawn_blocking({
        let mut cmd = case.cmd_in(&tools, &data_dir);
        move || {
            cmd.args(["service", "install", "--force"])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    let stderr = String::from_utf8_lossy(&forced.stderr);
    assert_eq!(forced.status.code(), Some(0), "{stderr}");
    let [linger, readback] = linger_records();
    assert_eq!(
        tools.records().split_off(1),
        [
            MANAGER_CHECK.to_string(),
            ACTIVE_CHECK.to_string(),
            systemctl("stop lptr.service"),
            systemctl("is-active lptr-holder.socket"),
            systemctl("daemon-reload"),
            systemctl("enable --now lptr-holder.socket"),
            systemctl("enable --now lptr.service"),
            linger,
            readback,
        ],
        "the forced install of the old form"
    );
    let presence = tools.presence();
    assert!(
        presence.contains(&"--user stop lptr.service : present".to_string())
            && presence.contains(&"--user daemon-reload : absent".to_string()),
        "the old socket goes between the stop and the write: {presence:?}"
    );
    for name in ["lptr.service", "lptr-holder.socket", "lptr-holder.service"] {
        assert!(case.unit_file(name).is_file(), "the install writes {name}");
    }
    assert!(
        wait_until(Duration::from_secs(5), || !alive(pids[0])),
        "the old holder process is gone"
    );
    assert!(!lock_held(&data_dir).unwrap(), "the lock is free");
}

/// An install in the old unit form removes a stale socket file.
///
/// The data directory holds a `holder.sock` of an ended holder, and the
/// lock is free. The install removes the file before `enable --now
/// lptr-holder.socket`, so systemd binds a clean path.
///
/// Falsification: drop the removal of the socket file in
/// `end_old_holder`. The presence record of the socket call then reads
/// `present`, and the assertion goes RED.
#[test]
fn migration_removes_a_stale_socket_file() {
    use lptr_cap_terminal::holder::socket::socket_path;
    let case = Case::new();
    let stale = socket_path(case.data_dir());
    drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
    assert!(
        stale.exists(),
        "the stale socket file stays after its close"
    );
    case.write_unit(&lptr_bin());
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let tools = FakeTools::builder().watch_file(&stale).write();

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "install"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let presence = tools.presence();
    assert!(
        presence.contains(&"--user stop lptr.service : present".to_string()),
        "the stale file is there at the stop: {presence:?}"
    );
    assert!(
        presence.contains(&"--user enable --now lptr-holder.socket : absent".to_string()),
        "the stale file is gone before the socket unit starts: {presence:?}"
    );
}

/// The names of the sessions of the holder of `data_dir`.
async fn holder_session_names(data_dir: &Path) -> Vec<String> {
    use lptr_cap_terminal::session_msg::SessionMsg;
    let mut connection = lptr_cap_terminal::client::connect(data_dir)
        .await
        .expect("the holder answers");
    connection
        .send(&SessionMsg::SessionList { controller: None })
        .await
        .expect("the list request goes out");
    match tokio::time::timeout(Duration::from_secs(10), connection.recv()).await {
        Ok(Ok(SessionMsg::Sessions { list, .. })) => {
            list.into_iter().map(|session| session.name).collect()
        }
        other => panic!("the holder answers the list: {other:?}"),
    }
}

/// A first install over a held holder lock needs `--force`.
///
/// The unit folder is empty, and no Service runs. A holder that a stopped
/// `service run` left runs with one session. The install without `--force`
/// exits 1 with the refusal of an unknown session count. The unit folder
/// stays empty, the record holds the manager check alone, and the holder
/// and its session run on. The forced install ends that holder and writes
/// the three units.
///
/// Falsification: drop the lock test of `refuse_running_holder`. The
/// first install then ends the holder, and its exit code assertion goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_install_over_a_held_lock_needs_force() {
    use common::holders::{alive, holder_pids, wait_until};
    use lptr_cap_terminal::session_msg::SessionMsg;
    let case = Case::new();
    let home = TempDir::new().unwrap();
    let _left = common::fake_agent::HomeHolder::start(case.data_dir(), home.path(), None);
    let pids = holder_pids(case.data_dir());
    assert_eq!(pids.len(), 1, "one holder: {pids:?}");
    let mut connection = lptr_cap_terminal::client::connect(case.data_dir())
        .await
        .expect("the holder answers");
    connection
        .send(&SessionMsg::SessionNew {
            name: Some("keep".to_string()),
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
    let tools = FakeTools::builder().write();
    let unit_dir = case.unit_path().parent().unwrap().to_path_buf();

    let refused = tokio::task::spawn_blocking({
        let mut cmd = case.cmd(&tools, &lptr_bin());
        move || cmd.args(["service", "install"]).output().unwrap()
    })
    .await
    .unwrap();
    let stderr = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("the session count is not known") && stderr.contains("--force"),
        "the refusal of an unknown count: {stderr}"
    );
    let files = fs::read_dir(&unit_dir)
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(files, 0, "the unit folder stays empty");
    assert_eq!(tools.records(), [MANAGER_CHECK], "the manager check alone");
    assert!(alive(pids[0]), "the holder runs on");
    assert_eq!(
        holder_session_names(case.data_dir()).await,
        ["keep"],
        "the session runs on"
    );

    // A Service answers the start wait of the forced install.
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let forced = tokio::task::spawn_blocking({
        let mut cmd = case.cmd(&tools, &lptr_bin());
        move || {
            cmd.args(["service", "install", "--force"])
                .output()
                .unwrap()
        }
    })
    .await
    .unwrap();
    let stderr = String::from_utf8_lossy(&forced.stderr);
    assert_eq!(forced.status.code(), Some(0), "{stderr}");
    assert!(
        wait_until(Duration::from_secs(5), || !alive(pids[0])),
        "the forced install ends the holder"
    );
    for name in ["lptr.service", "lptr-holder.socket", "lptr-holder.service"] {
        assert!(case.unit_file(name).is_file(), "the install writes {name}");
    }
}

/// The variable that makes [`stand_in_holder_entry`] hold the holder lock.
/// Its value is the data directory.
const STAND_IN_VAR: &str = "LPTR_TEST_STAND_IN_HOLDER";

/// The variable that lets SIGTERM end a stand-in holder.
const STAND_IN_TERM_VAR: &str = "LPTR_TEST_STAND_IN_TERM";

/// The body of a stand-in holder that ignores SIGTERM.
///
/// Without the variable the case does nothing, so a plain run of the
/// suite passes it at once. With it, the child ignores SIGTERM, takes the
/// holder lock, and listens on the holder socket. It ends when its
/// standard input closes.
#[test]
fn stand_in_holder_entry() {
    use std::io::Read;
    let Some(data_dir) = std::env::var_os(STAND_IN_VAR) else {
        return;
    };
    let data_dir = PathBuf::from(data_dir);
    if std::env::var_os(STAND_IN_TERM_VAR).is_none() {
        // SAFETY: the call sets one signal disposition of this child
        // process. The child runs this case alone and installs no handler
        // of its own.
        unsafe {
            libc::signal(libc::SIGTERM, libc::SIG_IGN);
        }
    }
    let _lock = lptr_cap_terminal::holder::socket::take_lock(&data_dir)
        .expect("the lock test runs")
        .expect("the lock is free");
    let _listener = std::os::unix::net::UnixListener::bind(
        lptr_cap_terminal::holder::socket::socket_path(&data_dir),
    )
    .expect("the stand-in binds the holder socket");
    let mut input = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut input);
    std::process::exit(0);
}

/// A stand-in holder child of this test binary. The drop ends it.
struct StandIn {
    child: std::process::Child,
}

impl StandIn {
    /// Start the stand-in for `data_dir` and wait for its lock and socket.
    /// The stand-in ignores SIGTERM.
    fn start(data_dir: &Path) -> Self {
        Self::start_with(data_dir, true)
    }

    /// Start the stand-in for `data_dir` and wait for its lock and socket.
    /// With `ignore_term` false, SIGTERM ends it.
    fn start_with(data_dir: &Path, ignore_term: bool) -> Self {
        use common::holders::wait_until;
        use lptr_cap_terminal::holder::socket::{lock_held, socket_path};
        let exe = std::env::current_exe().expect("the test binary has a path");
        let mut command = std::process::Command::new(exe);
        if !ignore_term {
            command.env(STAND_IN_TERM_VAR, "1");
        }
        let child = command
            .args([
                "--exact",
                "stand_in_holder_entry",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(STAND_IN_VAR, data_dir)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("the stand-in starts");
        let ready = wait_until(Duration::from_secs(20), || {
            lock_held(data_dir).unwrap_or(false) && socket_path(data_dir).exists()
        });
        assert!(ready, "the stand-in holds the lock and the socket");
        Self { child }
    }

    /// The process ID of the stand-in.
    fn pid(&self) -> i32 {
        i32::try_from(self.child.id()).expect("a process ID fits")
    }
}

impl Drop for StandIn {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// An install over a lock that stays held fails after the bound and
/// changes nothing in the unit folder.
///
/// The unit folder holds the old `lptr.service`, and no Service runs. A
/// stand-in holds the holder lock, listens on the holder socket, and
/// ignores SIGTERM. The forced install stops `lptr.service` and sends
/// SIGTERM to the stand-in. The lock stays held. The install thus exits 1
/// after the 5 s bound, with the line of the detail `holder_lock`. The
/// test allows 7 s. The unit folder holds the old `lptr.service` alone,
/// unchanged, and no call reloads or enables a unit.
///
/// Falsification: let `end_old_holder` go on after the bound. The install
/// then writes the units, and the exit code assertion goes RED.
#[test]
fn migration_fails_on_a_lock_that_stays_held() {
    use common::holders::alive;
    let case = Case::new();
    case.write_unit(&lptr_bin());
    let old_unit = fs::read_to_string(case.unit_path()).unwrap();
    let stand_in = StandIn::start(case.data_dir());
    let tools = FakeTools::builder().write();

    let start = Instant::now();
    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "install", "--force"])
        .output()
        .unwrap();
    let elapsed = start.elapsed();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert_eq!(
        stderr,
        "error: the session holder of this point still runs 5 seconds after the stop of \
         the service. End the holder, then run the command again.\n",
        "the line of the detail holder_lock"
    );
    // The CLI prints the catalog line of the error, not its code. That
    // line belongs to the error with the code `manager_failed`.
    let cat = lptr::i18n::Catalog::english();
    assert_eq!(
        stderr.strip_prefix("error: ").map(str::trim_end),
        Some(cat.get("error-service-holder-lock").as_str()),
        "the line is the catalog text of the detail"
    );
    let error = lptr::service_manager::ManagerError::HolderUnits {
        detail: lptr::service_manager::HolderUnitsDetail::HolderLock,
    };
    assert_eq!(error.code(), "manager_failed");
    assert_eq!(
        lptr::service_manager::HolderUnitsDetail::HolderLock.word(),
        "holder_lock"
    );
    assert!(
        elapsed >= Duration::from_secs(5) && elapsed < Duration::from_secs(7),
        "the install ends at the bound: {elapsed:?}"
    );
    assert!(alive(stand_in.pid()), "the stand-in ignores SIGTERM");
    assert_eq!(fs::read_to_string(case.unit_path()).unwrap(), old_unit);
    let files = fs::read_dir(case.unit_path().parent().unwrap())
        .unwrap()
        .count();
    assert_eq!(files, 1, "the unit folder holds the old unit alone");
    assert_eq!(
        tools.records(),
        [
            MANAGER_CHECK.to_string(),
            systemctl("stop lptr.service"),
            systemctl("is-active lptr-holder.socket"),
        ],
        "the calls before the bound"
    );
}

/// An install in the old unit form with an idle holder needs no `--force`
/// when the Service counts zero sessions.
///
/// The unit folder holds the old `lptr.service`. A Service of the test
/// runs, and its holder runs with no session. The install without
/// `--force` skips the lock test, because the Service answered the count.
/// It stops `lptr.service`, ends the idle holder, writes the three units,
/// and exits 0.
///
/// Falsification: let the install run the lock test after a count of the
/// Service. The idle holder then refuses the install, and the exit code
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn old_form_install_with_an_idle_holder_needs_no_force() {
    use common::holders::{alive, holder_pids, wait_until};
    let fixture = common::services::Fixture::start(1).await;
    let data_dir = fixture.target.dir().to_path_buf();
    let prefix = fixture.target_prefix();
    let started = fixture
        .controller_run(
            0,
            &[
                "terminal", "new", &prefix, "-d", "--name", "gone", "--shell", "/bin/sh",
            ],
        )
        .await;
    assert_eq!(started.code, 0, "{}", started.stderr);
    fixture.wait_entries(1).await;
    let stopped = fixture
        .controller_run(0, &["terminal", "stop", &prefix, "gone"])
        .await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
    fixture.wait_entries(0).await;
    let holders = holder_pids(&data_dir);
    assert_eq!(holders.len(), 1, "an idle holder runs: {holders:?}");

    let case = Case::new();
    case.write_unit_for(&lptr_bin(), &data_dir);
    let tools = FakeTools::builder().write();
    let output = tokio::task::spawn_blocking({
        let mut cmd = case.cmd_in(&tools, &data_dir);
        move || cmd.args(["service", "install"]).output().unwrap()
    })
    .await
    .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(
        !stderr.contains("session count is not known") && !names_open_sessions(&stderr),
        "no refusal: {stderr}"
    );
    assert!(
        tools.records().contains(&systemctl("stop lptr.service")),
        "the install stops the Service: {:?}",
        tools.records()
    );
    assert!(
        wait_until(Duration::from_secs(5), || !alive(holders[0])),
        "the install ends the idle holder"
    );
    for name in ["lptr.service", "lptr-holder.socket", "lptr-holder.service"] {
        assert!(case.unit_file(name).is_file(), "the install writes {name}");
    }
}

/// An install in the old unit form over a held lock needs `--force`
/// when no Service answers.
///
/// The unit folder holds the old `lptr.service`, and no Service runs. A
/// stand-in holds the holder lock and listens on the holder socket. The
/// install without `--force` exits 1 with the refusal of an unknown
/// session count. The unit folder stays unchanged, the record holds the
/// manager check alone, and the stand-in runs on.
///
/// Falsification: run the lock test on a first install only. The install
/// then stops the Service and fails at the lock bound with another line.
/// The line assertion goes RED.
#[test]
fn old_form_install_over_a_held_lock_needs_force() {
    use common::holders::alive;
    let case = Case::new();
    case.write_unit(&lptr_bin());
    let old_unit = fs::read_to_string(case.unit_path()).unwrap();
    let stand_in = StandIn::start(case.data_dir());
    let tools = FakeTools::builder().write();

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "install"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("the session count is not known") && stderr.contains("--force"),
        "the refusal of an unknown count: {stderr}"
    );
    assert_eq!(fs::read_to_string(case.unit_path()).unwrap(), old_unit);
    let files = fs::read_dir(case.unit_path().parent().unwrap())
        .unwrap()
        .count();
    assert_eq!(files, 1, "the unit folder holds the old unit alone");
    assert_eq!(tools.records(), [MANAGER_CHECK], "the manager check alone");
    assert!(alive(stand_in.pid()), "the stand-in runs on");
}

/// A holder lock that the install cannot test counts as held.
///
/// The unit folder is empty, and no Service and no holder run. The file
/// `holder.lock` is a symbolic link to itself, so its open fails. The
/// install exits 1 with the refusal of an unknown session count. It
/// writes no unit and makes no call after the manager check.
///
/// Falsification: let a lock that cannot be tested count as free. The
/// install then writes the units, and the exit code assertion goes RED.
#[test]
fn an_untestable_lock_counts_as_held() {
    use lptr_cap_terminal::holder::socket::lock_path;
    let case = Case::new();
    let lock = lock_path(case.data_dir());
    std::os::unix::fs::symlink(&lock, &lock).unwrap();
    assert!(
        fs::File::open(&lock).is_err(),
        "the link loop fails the open"
    );
    let tools = FakeTools::builder().write();

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "install"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("the session count is not known") && stderr.contains("--force"),
        "the refusal of an unknown count: {stderr}"
    );
    assert!(!case.unit_path().exists(), "the install writes no unit");
    assert_eq!(tools.records(), [MANAGER_CHECK], "the manager check alone");
}

/// A Service of the test with one terminal session, for the upgrade step
/// of the install.
///
/// The Service runs inside the test process, so a case can point its
/// install path at a script. The fake tools answer the manager calls of
/// the install, so the install never reaches a real manager.
struct UpgradeBench {
    fixture: common::services::Fixture,
    scripts: TempDir,
    case: Case,
    tools: FakeTools,
}

impl UpgradeBench {
    /// Start the Service. With `build`, the install path is a script that
    /// runs this build as the holder of that build text. Without it, the
    /// holder runs the `lptr` binary of this build. It then reports the
    /// build of the Service.
    async fn start(build: Option<&str>) -> Self {
        let fixture = common::services::Fixture::start(1).await;
        let bench = Self {
            fixture,
            scripts: TempDir::new().unwrap(),
            case: Case::new(),
            tools: FakeTools::builder().write(),
        };
        if let Some(build) = build {
            bench.set_install_path(build, &bench.build_body(build));
        }
        bench
    }

    /// Start the Service with the install path of build `build`. Then run
    /// a first install with no holder, and start one session.
    ///
    /// The first install comes before the session, as on a host. A first
    /// install over a held holder lock refuses without `--force`.
    async fn installed_with_a_session(build: &str) -> Self {
        let bench = Self::start(Some(build)).await;
        let (code, stdout, stderr) = bench.install().await;
        assert_eq!(code, Some(0), "first install: {stdout}\n{stderr}");
        bench.new_session("keep").await;
        bench
    }

    /// The body of a script that runs this build as the holder of build
    /// `build`.
    fn build_body(&self, build: &str) -> String {
        format!(
            "LPTR_TEST_HOLDER_BUILD={build} exec {} \"$@\"",
            lptr_bin().display()
        )
    }

    /// Write the script `name` with `body`, and make it the install path
    /// of the holder.
    fn set_install_path(&self, name: &str, body: &str) {
        let path = self.scripts.path().join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        self.fixture.target.daemon().terminal().set_holder_exe(path);
    }

    /// The data directory of the Service.
    fn dir(&self) -> PathBuf {
        self.fixture.target.dir().to_path_buf()
    }

    /// Start the terminal session `name` through the Service.
    async fn new_session(&self, name: &str) {
        let prefix = self.fixture.target_prefix();
        let started = self
            .fixture
            .controller_run(
                0,
                &[
                    "terminal", "new", &prefix, "-d", "--name", name, "--shell", "/bin/sh",
                ],
            )
            .await;
        assert_eq!(started.code, 0, "{}", started.stderr);
        self.fixture.wait_entries(1).await;
    }

    /// The ID, the name, and the shell process ID of each session of the
    /// holder.
    async fn sessions(&self) -> Vec<(String, String, u32)> {
        let mut connection = lptr_cap_terminal::client::connect(&self.dir())
            .await
            .expect("the holder answers");
        let list = connection.list().await.expect("the list comes");
        list.into_iter()
            .map(|session| (session.id, session.name, session.shell_pid))
            .collect()
    }

    /// The one holder process of the Service.
    fn holder_pid(&self) -> i32 {
        let pids = common::holders::holder_pids(&self.dir());
        assert_eq!(pids.len(), 1, "one holder: {pids:?}");
        pids[0]
    }

    /// Run `service install`, and answer the exit code, stdout, and
    /// stderr.
    async fn install(&self) -> (Option<i32>, String, String) {
        let mut cmd = self.case.cmd_in(&self.tools, &self.dir());
        let output =
            tokio::task::spawn_blocking(move || cmd.args(["service", "install"]).output().unwrap())
                .await
                .unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }
}

impl UpgradeBench {
    /// Run `service status` with `args` after `status`. The fake tools
    /// report a running unit that names the `lptr` binary of this build.
    async fn status(&self, args: &[&str]) -> (Option<i32>, String, String) {
        self.status_with(&lptr_bin(), args).await
    }

    /// Run `service status` with `args` after `status`. The fake tools
    /// report a running unit that names `binary`.
    async fn status_with(&self, binary: &Path, args: &[&str]) -> (Option<i32>, String, String) {
        let tools = FakeTools::builder().show(&running_show(binary)).write();
        let mut cmd = self.case.cmd_in(&tools, &self.dir());
        cmd.args(["service", "status"]).args(args);
        let output = tokio::task::spawn_blocking(move || cmd.output().unwrap())
            .await
            .unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }

    /// The holder build of the `service_info` answer of the Service.
    async fn holder_build(&self) -> Option<String> {
        let body = lptr::client::call_simple(&self.dir(), lptr_ipc::CMD_SERVICE_INFO)
            .await
            .expect("the Service answers")
            .expect("the answer holds a body");
        let info: lptr_ipc::ServiceInfoResult =
            lptr_ipc::decode_body(&body).expect("the answer decodes");
        info.holder_build
    }

    /// Wait until the Service names `build` as the holder build.
    async fn wait_holder_build(&self, build: Option<&str>) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let named = self.holder_build().await;
            if named.as_deref() == build {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "the Service names {named:?}, not {build:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// The `systemctl show` answer of a running unit that names `binary`.
///
/// The main process is this test process. The socket of a
/// [`SilentService`] and of an in-process Service listens in it. Their
/// answers thus come from the main process of the unit.
fn running_show(binary: &Path) -> String {
    running_show_with_pid(binary, std::process::id())
}

/// The `systemctl show` answer of a running unit that names `binary`,
/// with the main process `pid`.
fn running_show_with_pid(binary: &Path, pid: u32) -> String {
    format!(
        "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\n\
         MainPID={pid}\nNRestarts=0\nExecMainCode=0\nExecMainStatus=0\n\
         ExecStart={{ path={} ; argv[]={} service run ; ignore_errors=no }}\n",
        binary.display(),
        binary.display()
    )
}

/// `service status` names three builds: the running Service, the binary
/// at the unit path, and the running session holder. After the holder
/// stops, the holder part reads the unknown word, and the status starts
/// no holder.
///
/// The holder runs build `build-a` with one session. The Service and the
/// binary at the unit path are this build.
///
/// Falsification: let `holder_build` of `run_status` read nothing. The
/// holder line then reads `unknown` in the first status, and that
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_names_three_builds() {
    let bench = UpgradeBench::installed_with_a_session("build-a").await;
    bench.wait_holder_build(Some("build-a")).await;
    let build = lptr_build::BUILD;

    let (code, stdout, stderr) = bench.status(&[]).await;
    assert_eq!(code, Some(0), "{stdout}\n{stderr}");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 4, "four lines: {stdout}");
    assert!(
        lines[0].starts_with(&format!("service: running (v{build}, uptime ")),
        "the build of the running Service: {}",
        lines[0]
    );
    assert_eq!(
        lines[2],
        format!(
            "binary: {}, version on disk {build}, running {build}",
            lptr_bin().display()
        ),
        "the build of the binary at the unit path"
    );
    assert_eq!(lines[3], "holder: build-a", "the build of the holder");

    // The stop runs on the own Point of the data directory: no default
    // Point of the user config applies.
    let config = TempDir::new().unwrap();
    let mut stop = common::services::Fixture::command(&bench.dir(), "C");
    stop.env("LPTR_CONFIG_DIR", config.path())
        .env_remove("LPTR_POINT")
        .args(["holder", "stop", "--force"]);
    let stopped = tokio::task::spawn_blocking(move || stop.output().unwrap())
        .await
        .unwrap();
    assert_eq!(
        stopped.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&stopped.stderr)
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    while !common::holders::holder_pids(&bench.dir()).is_empty() {
        assert!(Instant::now() < deadline, "the holder must end");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    bench.wait_holder_build(None).await;

    let (code, stdout, stderr) = bench.status(&[]).await;
    assert_eq!(code, Some(0), "{stdout}\n{stderr}");
    assert_eq!(
        stdout.lines().nth(3),
        Some("holder: unknown"),
        "no holder reads the unknown word: {stdout}"
    );
    let (code, _, _) = bench.status(&["--json"]).await;
    assert_eq!(code, Some(0));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        common::holders::holder_pids(&bench.dir()).is_empty(),
        "the status starts no holder"
    );
}

/// `service status --json` gives the keys `version`, `commit`, and
/// `dirty` for each of the three builds. `version` of the Service keeps
/// the package version. `version_on_disk` keeps the package version of
/// the binary at the unit path.
///
/// The holder runs `<version>+aaaaaaaaa.dirty`. The binary at the unit
/// path prints `<version>+bbbbbbbbb.dirty`. Each part thus has a value
/// that no other part has.
///
/// Falsification: build the holder keys from no text in
/// `print_status_json`. The holder assertion goes RED. Let `build_json`
/// set `dirty` to false. The binary and holder assertions go RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_json_splits_version_and_commit() {
    let version = lptr_build::VERSION;
    let holder = format!("{version}+aaaaaaaaa.dirty");
    let bench = UpgradeBench::installed_with_a_session(&holder).await;
    bench.wait_holder_build(Some(&holder)).await;
    let own = lptr_build::parse(lptr_build::BUILD).expect("the own text parses");
    let disk = bench.scripts.path().join("lptr-on-disk");
    fs::write(
        &disk,
        format!("#!/bin/sh\necho 'lptr {version}+bbbbbbbbb.dirty'\n"),
    )
    .unwrap();
    fs::set_permissions(&disk, fs::Permissions::from_mode(0o700)).unwrap();

    let (code, stdout, stderr) = bench.status_with(&disk, &["--json"]).await;
    assert_eq!(code, Some(0), "{stdout}\n{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(json["service"]["version"], version);
    assert_eq!(json["service"]["commit"].as_str(), own.commit);
    assert_eq!(json["service"]["dirty"], own.dirty);
    assert_eq!(json["binary"]["path"], disk.display().to_string());
    assert_eq!(json["binary"]["version_on_disk"], version);
    assert_eq!(json["binary"]["version"], version);
    assert_eq!(json["binary"]["commit"], "bbbbbbbbb");
    assert_eq!(json["binary"]["dirty"], true);
    assert_eq!(
        json["holder"],
        serde_json::json!({ "version": version, "commit": "aaaaaaaaa", "dirty": true }),
        "the holder keys"
    );
}

/// A holder of a test: `lptr holder` in the foreground, as a child of
/// the test.
///
/// The drop sends SIGTERM and reaps the child. SIGKILL follows after
/// five seconds. The guard then ends every other holder of the folder.
struct TestHolder {
    child: std::process::Child,
    _guard: common::holders::HolderGuard,
}

impl Drop for TestHolder {
    fn drop(&mut self) {
        let pid = i32::try_from(self.child.id()).unwrap_or(0);
        common::holders::send_signal(pid, libc::SIGTERM);
        let child = &mut self.child;
        let ended = common::holders::wait_until(Duration::from_secs(5), || {
            matches!(child.try_wait(), Ok(Some(_)))
        });
        if !ended {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

/// Start `lptr holder` for `data_dir` from `binary`, and wait for its
/// socket. `build` sets the build text of the holder.
fn start_holder(binary: &Path, data_dir: &Path, build: &str) -> TestHolder {
    let child = std::process::Command::new(binary)
        .arg("--data-dir")
        .arg(data_dir)
        .arg("holder")
        .env("LPTR_TEST_HOLDER_BUILD", build)
        .env_remove("RUST_LOG")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the holder must start");
    let holder = TestHolder {
        child,
        _guard: common::holders::HolderGuard {
            data_dir: data_dir.to_path_buf(),
        },
    };
    let ready = common::holders::wait_until(Duration::from_secs(20), || {
        lptr_cap_terminal::holder::socket::socket_path(data_dir).exists()
            && common::holders::holder_pids(data_dir).len() == 1
    });
    assert!(ready, "the holder must bind its socket");
    holder
}

/// The arguments of one process, as the process table gives them.
fn process_args(pid: i32) -> String {
    let output = std::process::Command::new("ps")
        .args(["-ww", "-o", "args=", "-p", &pid.to_string()])
        .output()
        .expect("ps must run");
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// The holder build of the first `service_info` answer of the Service of
/// `data_dir`.
fn first_holder_build(data_dir: &Path) -> Option<String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let body = lptr::client::call_simple(data_dir, lptr_ipc::CMD_SERVICE_INFO)
            .await
            .expect("the Service answers")
            .expect("the answer holds a body");
        let info: lptr_ipc::ServiceInfoResult =
            lptr_ipc::decode_body(&body).expect("the answer decodes");
        info.holder_build
    })
}

/// A new Service over a running holder names the holder build in its
/// first answer. A second Service after the end of the first does too.
/// Neither Service started a feed before that answer.
///
/// Falsification: let `service_info` skip the mirror refresh. The first
/// answer then names no holder build, and the first assertion goes RED.
#[test]
fn lan_a_new_service_names_the_running_holder() {
    let case = Case::new();
    let build = format!("{}+aaaaaaaaa.dirty", lptr_build::VERSION);
    let _holder = start_holder(&lptr_bin(), case.data_dir(), &build);
    let holder = common::holders::holder_pids(case.data_dir());

    let first = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    assert_eq!(first_holder_build(case.data_dir()), Some(build.clone()));
    drop(first);
    assert_eq!(
        common::holders::holder_pids(case.data_dir()),
        holder,
        "the holder outlives the Service"
    );

    let _second = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let tools = FakeTools::builder()
        .show(&running_show(&lptr_bin()))
        .write();
    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(0), "{stdout}");
    // The case installs no unit, so the status prints no binary line.
    assert_eq!(
        stdout.lines().find(|line| line.starts_with("holder: ")),
        Some(format!("holder: {build}").as_str()),
        "the first status of the second Service: {stdout}"
    );
}

/// A holder that takes the connection and sends no `hello` holds the
/// answer of `service_info` for the refresh bound alone. The status then
/// answers within the probe bound of 2 s. It names no holder build.
///
/// Falsification: drop the bound of the refresh. The answer then waits
/// for the `hello` bound of 5 s. The probe gives up, and the exit code
/// assertion goes RED.
#[test]
fn lan_service_info_answers_in_time_with_a_silent_holder() {
    use lptr_cap_terminal::holder::socket::{lock_path, socket_path};
    let case = Case::new();
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let lock = fs::File::create(lock_path(case.data_dir())).unwrap();
    lock.try_lock().expect("the test holds the holder lock");
    let listener = std::os::unix::net::UnixListener::bind(socket_path(case.data_dir())).unwrap();
    listener.set_nonblocking(true).unwrap();
    // Hold each connection for 8 s and send nothing. The answer is
    // whether the Service connected.
    let held = std::thread::spawn(move || {
        let end = Instant::now() + Duration::from_secs(8);
        let mut streams = Vec::new();
        while Instant::now() < end {
            match listener.accept() {
                Ok((stream, _)) => streams.push(stream),
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
        }
        !streams.is_empty()
    });

    let tools = FakeTools::builder()
        .show(&running_show(&lptr_bin()))
        .write();
    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    // Exit 0 means that the Service answered within the probe bound.
    assert_eq!(output.status.code(), Some(0), "{stdout}{stderr}");
    assert_eq!(
        stdout.lines().find(|line| line.starts_with("holder: ")),
        Some("holder: unknown"),
        "{stdout}"
    );
    assert!(
        held.join().expect("the socket thread ends"),
        "the Service connected to the silent holder"
    );
}

/// An install through a link writes the link path into both Linux units.
///
/// Falsification: let `current_binary` ignore the start word. Both
/// units then name the resolved path, and the first assertion goes RED.
#[test]
fn lan_install_through_a_link_names_the_link() {
    let case = Case::new();
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let links = TempDir::new().unwrap();
    let link = fs::canonicalize(links.path()).unwrap().join("lptr");
    std::os::unix::fs::symlink(lptr_bin(), &link).unwrap();
    let tools = FakeTools::builder().write();

    let output = case
        .cmd(&tools, &link)
        .args(["service", "install"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stdout}\n{stderr}");
    let service = UnitFile {
        binary: link.clone(),
        data_dir: Some(case.data_dir().to_path_buf()),
    };
    assert_eq!(
        fs::read_to_string(case.unit_path()).unwrap(),
        service.text()
    );
    let holder = HolderServiceUnit {
        binary: link.clone(),
        data_dir: std::path::absolute(case.data_dir()).unwrap(),
    };
    assert_eq!(
        fs::read_to_string(case.unit_file("lptr-holder.service")).unwrap(),
        holder.text()
    );
}

/// A Service that starts through a link gives the link path to the
/// holder. A restart of the holder then runs the image at the link path.
///
/// The holder starts from the resolved path first. After the restart the
/// same process runs with the link path as its first argument word.
///
/// Falsification: let `service_binary` give the resolved path. The
/// holder then runs from that path, and the argument assertion goes
/// RED.
#[test]
fn lan_a_service_started_through_a_link_moves_the_holder_to_the_link() {
    let case = Case::new();
    let links = TempDir::new().unwrap();
    let link = fs::canonicalize(links.path()).unwrap().join("lptr");
    std::os::unix::fs::symlink(lptr_bin(), &link).unwrap();
    let _holder = start_holder(&lptr_bin(), case.data_dir(), lptr_build::BUILD);
    let pids = common::holders::holder_pids(case.data_dir());
    let pid = pids[0];
    let before = process_args(pid);
    assert!(
        before.starts_with(&format!("{} ", lptr_bin().display())),
        "the holder starts from the resolved path: {before}"
    );

    let _svc = ServiceProcess::builder(case.data_dir())
        .program(&link)
        .without_local_discovery()
        .start();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let result: lptr_ipc::HolderRestartResult = runtime.block_on(async {
        let params = lptr_ipc::encode_body(&lptr_ipc::HolderRestartParams::default())
            .expect("the params encode");
        let body =
            lptr::client::call_with_params(case.data_dir(), lptr_ipc::CMD_HOLDER_RESTART, &params)
                .await
                .expect("the restart answers")
                .expect("the answer holds a body");
        lptr_ipc::decode_body(&body).expect("the answer decodes")
    });
    assert!(result.running && result.restarted, "{result:?}");
    assert_eq!(
        common::holders::holder_pids(case.data_dir()),
        pids,
        "the holder moves in place"
    );
    let after = process_args(pid);
    assert!(
        after.starts_with(&format!("{} --data-dir ", link.display())),
        "the holder runs from the link path: {after}"
    );
}

/// A LaunchAgent that is installed and not loaded still names its
/// binary. The status reads the program path from the plist, and a
/// removed binary reads as missing.
///
/// Falsification: leave the binary of an agent that is not loaded
/// empty in `Launchd::status`. The binary line then goes, and the line
/// assertion goes RED.
#[test]
fn an_unloaded_agent_names_a_missing_binary() {
    let case = LaunchdCase::new();
    let bin_dir = TempDir::new().unwrap();
    let gone = bin_dir.path().join("lptr");
    let plist = case.plist_path();
    fs::create_dir_all(plist.parent().unwrap()).unwrap();
    let text = Plist {
        binary: gone.clone(),
        data_dir: Some(case.data_dir().to_path_buf()),
    }
    .text();
    fs::write(&plist, text).unwrap();
    let tools = FakeTools::builder()
        .without_systemctl()
        .launchctl(false, &gone)
        .write();

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "status"])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_eq!(output.status.code(), Some(3), "no Service runs: {stdout}");
    assert!(
        stdout.contains(&format!(
            "binary: {} is missing, running unknown\n",
            gone.display()
        )),
        "{stdout}"
    );

    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "status", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["manager"]["active_state"], "not loaded");
    assert_eq!(json["binary"]["path"], gone.display().to_string());
    assert_eq!(json["binary"]["missing"], true);
}

/// The lines of an output that name a move of the session holder.
fn restart_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.contains("the session holder moved"))
        .collect()
}

/// An install of another build restarts the holder in place.
///
/// After a first install, the holder runs build `build-a` with one
/// session. The install path then names build `build-b`. The second
/// install exits 0 and prints the restart line of `holder restart` with
/// both builds and the count 1. The holder and the shell keep their
/// process IDs, and the shell runs on.
///
/// Falsification: drop the upgrade step from `run_install`. The install
/// then prints no restart line, and that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn install_of_another_build_restarts_the_holder() {
    use common::holders::alive;
    let bench = UpgradeBench::installed_with_a_session("build-a").await;
    let holder = bench.holder_pid();
    let sessions = bench.sessions().await;
    assert_eq!(sessions.len(), 1, "{sessions:?}");

    bench.set_install_path("build-b", &bench.build_body("build-b"));
    let (code, stdout, stderr) = bench.install().await;
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    let lines = restart_lines(&stdout);
    assert_eq!(lines.len(), 1, "one restart line: {stdout}");
    assert!(
        lines[0].starts_with(
            "the session holder moved from build-a to build-b in place with 1 session in "
        ) && lines[0].ends_with(" ms"),
        "{}",
        lines[0]
    );
    assert!(
        !stderr.contains("error:") && !stderr.contains("warning:"),
        "{stderr}"
    );
    assert_eq!(
        bench.holder_pid(),
        holder,
        "the holder keeps its process ID"
    );
    assert_eq!(
        bench.sessions().await,
        sessions,
        "the session keeps its ID and its shell process ID"
    );
    let shell = i32::try_from(sessions[0].2).unwrap();
    assert!(alive(shell), "the shell {shell} runs on");
}

/// An install with a failed check warns, exits 0, and keeps the old
/// holder.
///
/// After a first install, the holder runs build `build-a` with one
/// session. The install path then prints `state 2-2 holder 1-4` for
/// `holder formats`, so the state check fails. The second install exits
/// 0. Its stderr holds the `state_version` line, then the warning line
/// with `lptr holder restart --force`. It prints no restart line. The
/// holder keeps its process ID, and the session runs on.
///
/// Falsification: let the install skip the warning line. The stderr
/// assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn install_with_a_failed_check_warns_and_exits_zero() {
    use common::holders::alive;
    let bench = UpgradeBench::installed_with_a_session("build-a").await;
    let holder = bench.holder_pid();
    let sessions = bench.sessions().await;
    assert_eq!(sessions.len(), 1, "{sessions:?}");

    bench.set_install_path(
        "other-format",
        &format!(
            "if [ \"$3 $4\" = \"holder formats\" ]; then echo 'state 2-2 holder 1-4'; exit 0; fi\nexec {} \"$@\"",
            lptr_bin().display()
        ),
    );
    let (code, stdout, stderr) = bench.install().await;
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    let lines: Vec<&str> = stderr.lines().collect();
    assert_eq!(
        lines,
        [
            "error: the new binary cannot read the saved state of the running session holder",
            "warning: the session holder keeps the earlier build, because its check failed; \
             the sessions stay. To end them and start the new build, run: lptr holder restart --force",
        ],
        "the state_version line, then the warning line"
    );
    assert!(
        restart_lines(&stdout).is_empty(),
        "no restart line: {stdout}"
    );
    assert_eq!(bench.holder_pid(), holder, "the old holder runs");
    assert_eq!(bench.sessions().await, sessions, "the session stays");
    let shell = i32::try_from(sessions[0].2).unwrap();
    assert!(alive(shell), "the shell {shell} runs on");
}

/// An install whose step fails after the exec prints the error line alone
/// and exits 0.
///
/// After a first install, the holder runs build `build-a` with one
/// session. The install path then names build `build-b`, whose new image
/// fails its load. The Service answers `holder_lost`, which is no failed
/// check. The second install exits 0. Its stderr holds exactly one line:
/// the `holder_lost` line, with no warning line. It prints no restart
/// line.
///
/// Falsification: let the install print the warning for every IPC error,
/// or exit 1 on such an error. The stderr assertion or the exit code then
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn install_with_another_failure_prints_the_error_line_alone() {
    let bench = UpgradeBench::installed_with_a_session("build-a").await;
    assert_eq!(bench.sessions().await.len(), 1);

    bench.set_install_path(
        "fails-its-load",
        &format!(
            "LPTR_TEST_HOLDER_BUILD=build-b LPTR_TEST_HOLDER_RESUME_FAIL=1 exec {} \"$@\"",
            lptr_bin().display()
        ),
    );
    let (code, stdout, stderr) = bench.install().await;
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    let lines: Vec<&str> = stderr.lines().collect();
    assert_eq!(lines.len(), 1, "the error line alone: {stderr}");
    assert!(
        lines[0].starts_with("error: the session holder of the target point ended"),
        "the holder_lost line: {stderr}"
    );
    assert!(
        restart_lines(&stdout).is_empty(),
        "no restart line: {stdout}"
    );
}

/// A same-build reinstall sends no `holder_restart` to the holder.
///
/// The install path is a script that records its arguments and then runs
/// the `lptr` binary of this build. The holder thus reports the build of
/// the Service. After a first install, a session starts, and the record
/// holds the one start of the holder. A second install with the same
/// binary exits 0 with no restart line and no warning. The record still
/// holds that one start: the holder ran no state check (`holder formats`)
/// and no new image (`holder run --resume-fd`). So no `holder_restart`
/// reached it. The holder keeps its process ID, and the session stays.
///
/// Falsification: let the Service skip its test of equal builds
/// (`run_holder_restart`). The holder then restarts in place, and the
/// install prints the restart line. That assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_build_install_sends_no_holder_restart() {
    let bench = UpgradeBench::start(None).await;
    let calls = bench.scripts.path().join("calls");
    bench.set_install_path(
        "same-build",
        &format!(
            "echo \"$@\" >> {}\nexec {} \"$@\"",
            calls.display(),
            lptr_bin().display()
        ),
    );
    let (code, stdout, stderr) = bench.install().await;
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    bench.new_session("keep").await;
    let holder = bench.holder_pid();
    let sessions = bench.sessions().await;
    let record = || fs::read_to_string(&calls).unwrap_or_default();
    let started = record();
    assert_eq!(
        started.lines().count(),
        1,
        "one start of the holder: {started}"
    );
    assert!(
        started.trim_end().ends_with(" holder"),
        "the start of the holder: {started}"
    );

    let (code, stdout, stderr) = bench.install().await;
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        restart_lines(&stdout).is_empty(),
        "no restart line: {stdout}"
    );
    assert!(
        !stderr.contains("error:") && !stderr.contains("warning:"),
        "{stderr}"
    );
    assert_eq!(
        record(),
        started,
        "the holder ran no state check and no new image"
    );
    assert_eq!(
        bench.holder_pid(),
        holder,
        "the holder keeps its process ID"
    );
    assert_eq!(bench.sessions().await, sessions, "the session stays");
}

/// An install with no holder or with a holder of the same build prints no
/// restart line.
///
/// The first install runs before any session, so no holder runs. It
/// prints no line about the holder, and it starts no holder. Then a
/// session starts on the `lptr` binary of this build, the build of the
/// Service. The second install prints no restart line and no warning,
/// and the holder keeps its process ID.
///
/// Falsification: let the install send `only_other_build: false`. The
/// second install then restarts the holder and prints the restart line,
/// and that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn install_of_the_same_build_prints_no_restart_line() {
    let bench = UpgradeBench::start(None).await;
    let (code, stdout, stderr) = bench.install().await;
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    for text in [&stdout, &stderr] {
        assert!(
            !text.contains("session holder"),
            "no holder line without a holder: {text}"
        );
    }
    assert!(
        common::holders::holder_pids(&bench.dir()).is_empty(),
        "the install starts no holder"
    );

    bench.new_session("keep").await;
    let holder = bench.holder_pid();
    let sessions = bench.sessions().await;
    let (code, stdout, stderr) = bench.install().await;
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        restart_lines(&stdout).is_empty(),
        "no restart line: {stdout}"
    );
    assert!(
        !stderr.contains("error:") && !stderr.contains("warning:"),
        "{stderr}"
    );
    assert_eq!(
        bench.holder_pid(),
        holder,
        "the holder keeps its process ID"
    );
    assert_eq!(bench.sessions().await, sessions, "the session stays");
}

/// One CBOR body that decodes as a `service_info` result, as a
/// `holder_restart` result, and as a `process_list` result. A socket of
/// [`SilentService::answering`] gives one frame to each request. Thus the
/// steps of `service upgrade` read their answers from this one body.
fn upgrade_answer(build: &str, holder_state: Option<&str>) -> Vec<u8> {
    upgrade_answer_with(build, None, holder_state)
}

/// An answer of [`upgrade_answer`] that names `holder_build` as the build
/// of the running holder.
fn upgrade_answer_with(
    build: &str,
    holder_build: Option<&str>,
    holder_state: Option<&str>,
) -> Vec<u8> {
    let mut body = serde_json::json!({
        "state": "running",
        "version": "0.1.0",
        "uptime_seconds": 1,
        "build": build,
        "running": true,
        "restarted": false,
        "processes": [],
    });
    if let Some(state) = holder_state {
        body["holder_state"] = serde_json::Value::from(state);
    }
    if let Some(holder) = holder_build {
        body["holder_build"] = serde_json::Value::from(holder);
    }
    lptr_ipc::encode_frame(&lptr_ipc::ServerMsg::Final {
        ok: true,
        result: Some(lptr_ipc::encode_body(&body).expect("the body must encode")),
        error: None,
        build: Some(build.into()),
    })
    .expect("the final must encode")
}

/// An answer of [`upgrade_answer`] with one terminal session row and the
/// holder state `running`.
fn upgrade_answer_with_a_session(build: &str) -> Vec<u8> {
    let body = serde_json::json!({
        "state": "running",
        "version": "0.1.0",
        "uptime_seconds": 1,
        "build": build,
        "running": true,
        "restarted": false,
        "processes": [{
            "id": "0000000a",
            "kind": "terminal",
            "controller_short_id": "aaaaaaaa",
            "controller_name": "desk",
            "started": "2026-01-01T00:00:00Z",
            "state": "running",
            "command": "/bin/sh",
            "cwd": "/",
        }],
        "holder_state": "running",
    });
    lptr_ipc::encode_frame(&lptr_ipc::ServerMsg::Final {
        ok: true,
        result: Some(lptr_ipc::encode_body(&body).expect("the body must encode")),
        error: None,
        build: Some(build.into()),
    })
    .expect("the final must encode")
}

/// Report whether a record of the fake tools changes a unit.
fn changes_a_unit(records: &[String]) -> bool {
    records.iter().any(|line| {
        [
            "daemon-reload",
            "enable",
            "restart",
            "stop",
            "start",
            "kickstart",
        ]
        .iter()
        .any(|verb| line.split_whitespace().any(|word| word == *verb))
    })
}

/// Run `service upgrade` with `args` and give the exit code, stdout, and
/// stderr.
fn run_upgrade(case: &Case, tools: &FakeTools, args: &[&str]) -> (Option<i32>, String, String) {
    let output = case
        .cmd(tools, &lptr_bin())
        .args(["service", "upgrade"])
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// The unit files of a case and their texts.
fn unit_texts(case: &Case) -> Vec<(String, String)> {
    let mut texts: Vec<(String, String)> = fs::read_dir(case.unit_path().parent().unwrap())
        .map(|entries| {
            entries
                .map(|entry| {
                    let entry = entry.unwrap();
                    (
                        entry.file_name().to_string_lossy().into_owned(),
                        fs::read_to_string(entry.path()).unwrap(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    texts.sort();
    texts
}

/// With the Service, the holder, and the unit text of this build, the
/// step changes nothing. It says that the build is current and exits 0.
/// The JSON form names the action `none`, the reason `current`, both
/// builds, and the session count.
///
/// Wrong product: a step that runs the reinstall in each state. The
/// record assertion goes RED.
#[test]
fn upgrade_with_equal_builds_changes_nothing() {
    let case = Case::new();
    case.write_units(&lptr_bin());
    let _service =
        SilentService::answering(case.data_dir(), upgrade_answer(lptr_build::BUILD, None));
    let tools = FakeTools::builder()
        .show(&running_show(&lptr_bin()))
        .write();
    let before = unit_texts(&case);

    let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        format!(
            "the build {} is current; nothing changed\n",
            lptr_build::BUILD
        )
    );
    assert!(!changes_a_unit(&tools.records()), "{:?}", tools.records());
    assert_eq!(unit_texts(&case), before, "no write");

    let (code, stdout, stderr) = run_upgrade(&case, &tools, &["--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("one JSON object");
    let parts = lptr_build::parse(lptr_build::BUILD).expect("the own build parses");
    let build = serde_json::json!({
        "version": parts.version,
        "commit": parts.commit,
        "dirty": parts.dirty,
    });
    assert_eq!(
        json,
        serde_json::json!({
            "action": "none",
            "reason": "current",
            "before": build,
            "after": build,
            "sessions": 0,
        })
    );
    assert!(!changes_a_unit(&tools.records()), "{:?}", tools.records());
}

/// With no unit file, the step says that no Service is installed and
/// exits 0. It calls no manager tool. The JSON result names no count and
/// no build.
///
/// The second case holds the holder lock, and no Service answers. A probe
/// would read an unknown count there. The step reads no count, so each
/// form gives the same result.
///
/// Wrong product: a step that installs when no unit exists. The record
/// assertion goes RED. A step that probes the Service first counts zero
/// sessions in the first case, and refuses in the second case. The JSON
/// assertion goes RED.
#[test]
fn upgrade_with_no_unit_changes_nothing() {
    use lptr_cap_terminal::holder::socket::lock_path;
    let case = Case::new();
    for held in [false, true] {
        let lock = fs::File::create(lock_path(case.data_dir())).unwrap();
        if held {
            lock.try_lock().expect("the test holds the holder lock");
        }
        let tools = FakeTools::builder().write();
        let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
        assert_eq!(code, Some(0), "held {held}: {stderr}");
        assert_eq!(stdout, NOT_INSTALLED_LINE);
        assert_eq!(tools.records(), [""; 0]);
        assert!(!case.unit_path().exists(), "no write");

        let tools = FakeTools::builder().write();
        let (code, stdout, stderr) = run_upgrade(&case, &tools, &["--json"]);
        assert_eq!(code, Some(0), "held {held}: {stderr}");
        let json: serde_json::Value = serde_json::from_str(&stdout).expect("one JSON object");
        assert_eq!(
            json,
            serde_json::json!({
                "action": "none",
                "reason": "not_installed",
                "before": null,
                "after": null,
                "sessions": null,
            }),
            "held {held}"
        );
        assert_eq!(tools.records(), [""; 0]);
    }
}

/// A host where the manager check fails.
struct UnreachableManager {
    /// The cause that the refusal line names.
    cause: &'static str,
    /// The fake tools of the host.
    tools: FakeTools,
    /// True when `XDG_RUNTIME_DIR` is set.
    runtime_dir: bool,
}

impl UnreachableManager {
    /// A host with no `XDG_RUNTIME_DIR`.
    fn no_runtime_dir() -> Self {
        UnreachableManager {
            cause: "XDG_RUNTIME_DIR is not set; \
                    no user service manager is reachable from this session",
            tools: FakeTools::builder().write(),
            runtime_dir: false,
        }
    }

    /// A host with no `systemctl` on `PATH`.
    fn no_systemctl() -> Self {
        UnreachableManager {
            cause: "no systemd user manager on this host (systemctl is not on PATH)",
            tools: FakeTools::builder().without_systemctl().write(),
            runtime_dir: true,
        }
    }

    /// A host whose manager gives a state word that the check refuses.
    fn refused_state() -> Self {
        UnreachableManager {
            cause: "no systemd user manager on this host \
                    (systemctl --user is-system-running answered \"offline\")",
            tools: FakeTools::builder().state("offline").write(),
            runtime_dir: true,
        }
    }

    /// Run `service upgrade` with `args` on this host and give the exit
    /// code, stdout, and stderr. `PATH` holds the fake tools alone.
    fn upgrade(&self, case: &Case, args: &[&str]) -> (Option<i32>, String, String) {
        let mut cmd = case.cmd(&self.tools, &lptr_bin());
        cmd.env("PATH", self.tools.path_env(true));
        if !self.runtime_dir {
            cmd.env_remove("XDG_RUNTIME_DIR");
        }
        let output = cmd
            .args(["service", "upgrade"])
            .args(args)
            .output()
            .unwrap();
        (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }
}

/// With no unit file, `service upgrade` on `host` prints the line or the
/// JSON result of no installed Service. It exits 0 and calls no tool.
fn assert_not_installed(host: &UnreachableManager) {
    let case = Case::new();
    let (code, stdout, stderr) = host.upgrade(&case, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout, NOT_INSTALLED_LINE);
    assert_eq!(stderr, "");

    let (code, stdout, stderr) = host.upgrade(&case, &["--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("one JSON object");
    assert_eq!(
        json,
        serde_json::json!({
            "action": "none",
            "reason": "not_installed",
            "before": null,
            "after": null,
            "sessions": null,
        })
    );
    assert_eq!(stderr, "");

    assert_eq!(host.tools.records(), [""; 0], "no tool call");
    assert!(!case.unit_path().exists(), "no write");
}

/// With no unit file, the step needs no `XDG_RUNTIME_DIR`.
///
/// Wrong product: a step that runs the manager check before it looks for
/// the unit file. It refuses, and the exit code assertion goes RED.
#[test]
fn upgrade_with_no_unit_needs_no_runtime_dir() {
    assert_not_installed(&UnreachableManager::no_runtime_dir());
}

/// With no unit file, the step needs no `systemctl`.
///
/// Wrong product: a step that runs the manager check before it looks for
/// the unit file. It refuses, and the exit code assertion goes RED.
#[test]
fn upgrade_with_no_unit_needs_no_systemctl() {
    assert_not_installed(&UnreachableManager::no_systemctl());
}

/// With no unit file, the step does not read the state of the manager.
///
/// Wrong product: a step that runs the manager check before it looks for
/// the unit file. It refuses, and the exit code assertion goes RED.
#[test]
fn upgrade_with_no_unit_reads_no_manager_state() {
    assert_not_installed(&UnreachableManager::refused_state());
}

/// The restore of the mode of a folder at the end of a case.
struct ModeGuard(PathBuf);

impl Drop for ModeGuard {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
    }
}

/// A unit folder that the user cannot search hides the unit file. The
/// step cannot say that the file is absent, so the manager check runs.
/// With no `XDG_RUNTIME_DIR`, that check refuses and the exit code is 1.
/// With a manager that answers, the step gives the result of no
/// installed Service, after the manager check alone.
///
/// Wrong product: a step that reads each lookup error as an absent file.
/// It exits 0 on the first host, and the exit code assertion goes RED. A
/// step that goes on after the manager check with a hidden file prints
/// another line. The assertion on that line goes RED.
#[test]
fn upgrade_with_a_hidden_unit_runs_the_manager_check() {
    if uid() == 0 {
        eprintln!("skip: the user root searches a folder of mode 000");
        return;
    }
    let case = Case::new();
    case.write_units(&lptr_bin());
    let units = unit_texts(&case);
    let folder = case.unit_path().parent().unwrap().to_path_buf();
    let guard = ModeGuard(folder.clone());
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o000)).unwrap();

    let host = UnreachableManager::no_runtime_dir();
    for args in [&[][..], &["--json"][..]] {
        let (code, stdout, stderr) = host.upgrade(&case, args);
        assert_eq!(code, Some(1), "{args:?}: {stdout}");
        assert_eq!(stderr, refusal_line(host.cause), "{args:?}");
        assert!(!stdout.contains("not_installed"), "{args:?}: {stdout}");
        assert!(!stdout.contains(NOT_INSTALLED_LINE), "{args:?}: {stdout}");
    }

    let tools = FakeTools::builder().write();
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout, NOT_INSTALLED_LINE);
    assert_eq!(tools.records(), [MANAGER_CHECK.to_string()]);

    drop(guard);
    assert_eq!(unit_texts(&case), units, "the units stay");
}

/// With a unit file and no reachable manager, the step refuses in both
/// forms. It prints the refusal line of the install, then the unit text,
/// and exits 1. The units stay.
///
/// Wrong product: a step that reads each failed manager check as no
/// installed Service. It exits 0, and the exit code assertion goes RED.
#[test]
fn upgrade_with_a_unit_and_no_manager_refuses() {
    let case = Case::new();
    case.write_units(&lptr_bin());
    let units = unit_texts(&case);
    let expected = UnitFile {
        binary: lptr_bin(),
        data_dir: Some(case.data_dir().to_path_buf()),
    }
    .text();
    for host in [
        UnreachableManager::no_runtime_dir(),
        UnreachableManager::no_systemctl(),
        UnreachableManager::refused_state(),
    ] {
        let cause = host.cause;
        for args in [&[][..], &["--json"][..]] {
            let (code, stdout, stderr) = host.upgrade(&case, args);
            assert_eq!(code, Some(1), "{cause} {args:?}: {stdout}");
            assert_eq!(stderr, refusal_line(cause), "{args:?}");
            assert_eq!(stdout, expected, "{cause} {args:?}");
        }
        assert!(!changes_a_unit(&host.tools.records()), "{cause}");
        assert_eq!(unit_texts(&case), units, "{cause}: the units stay");
    }
}

/// A Service that answers while the manager runs no main process runs
/// outside the manager. The step says so, starts no second Service, and
/// exits 0. The same input with the build of another binary at the
/// unit path takes this first check.
///
/// Wrong product: a step that runs the identity check of the unit path
/// first. The second run then names the unit path, and its line
/// assertion goes RED.
#[test]
fn upgrade_beside_a_hand_run_service_starts_nothing() {
    let case = Case::new();
    case.write_units(&lptr_bin());
    let _service =
        SilentService::answering(case.data_dir(), upgrade_answer(lptr_build::BUILD, None));
    let tools = FakeTools::builder()
        .show("ActiveState=inactive\nSubState=dead\n")
        .write();
    let before = unit_texts(&case);
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        "a service runs outside the service manager; no second service starts, and nothing changed\n"
    );
    assert!(!changes_a_unit(&tools.records()), "{:?}", tools.records());
    assert_eq!(unit_texts(&case), before, "no write");

    let other = TempDir::new().unwrap();
    let other_binary = other.path().join("lptr");
    fs::copy(lptr_bin(), &other_binary).unwrap();
    let tools = FakeTools::builder()
        .show(&format!(
            "ActiveState=inactive\nSubState=dead\nExecStart={{ path={} ; argv[]={} service run ; ignore_errors=no }}\n",
            other_binary.display(),
            other_binary.display()
        ))
        .write();
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &["--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("one JSON object");
    assert_eq!(json["reason"], "outside_manager", "the first check wins");
    assert!(!changes_a_unit(&tools.records()), "{:?}", tools.records());
}

/// The manager runs a Service of the old unit form for another data
/// directory. A Service that a person started by hand answers on the
/// socket of this data directory, with zero sessions. Its process is not
/// the main process of the unit, so the step reads a Service outside the
/// manager. It counts no session, changes no unit, and exits 0.
///
/// The main process of the unit is a live process, so a running main
/// process alone is no proof.
///
/// Wrong product: a step that takes each answer as the answer of the
/// managed Service. It counts zero sessions, stops `lptr.service`, and
/// the record assertion goes RED.
#[test]
fn upgrade_beside_a_service_of_another_folder_changes_nothing() {
    let case = Case::new();
    let other = TempDir::new().unwrap();
    case.write_unit_for(&lptr_bin(), other.path());
    let _service =
        SilentService::answering(case.data_dir(), upgrade_answer("0.1.0+aaaaaaaaa", None));
    let mut main = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("the main process starts");
    let tools = FakeTools::builder()
        .show(&running_show_with_pid(&lptr_bin(), main.id()))
        .write();
    let before = unit_texts(&case);

    let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
    let records = tools.records();
    let _ = main.kill();
    let _ = main.wait();
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        "a service runs outside the service manager; no second service starts, and nothing changed\n"
    );
    assert!(!changes_a_unit(&records), "{records:?}");
    assert_eq!(unit_texts(&case), before, "no write");
}

/// A main process that gives no answer is no proof of "no Service".
///
/// The manager runs a Service of the old unit form for data directory A.
/// Its main process serves A with one session. The step runs for the
/// empty data directory B, where nothing answers. The count is then not
/// known. Each run prints the error line with the cause and exits 1.
/// Stdout stays empty. No call stops a unit, and no unit file changes.
///
/// Wrong product: a step that reads a failed connect as no Service. It
/// counts zero sessions and stops `lptr.service`, and the record
/// assertion goes RED.
#[test]
fn upgrade_for_another_folder_of_the_main_process_exits_1() {
    let case = Case::new();
    let folder_a = TempDir::new().unwrap();
    case.write_unit_for(&lptr_bin(), folder_a.path());
    let _service = SilentService::answering(
        folder_a.path(),
        upgrade_answer_with_a_session("0.1.0+aaaaaaaaa"),
    );
    let before = unit_texts(&case);
    for args in [&[][..], &["--json"][..]] {
        let tools = FakeTools::builder()
            .show(&running_show(&lptr_bin()))
            .write();
        let (code, stdout, stderr) = run_upgrade(&case, &tools, args);
        let records = tools.records();
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        assert_eq!(stdout, "", "{args:?}: no result");
        assert_eq!(stderr, NO_ANSWER_LINE, "{args:?}");
        assert!(!changes_a_unit(&records), "{args:?}: {records:?}");
        assert!(
            !records.iter().any(|line| line.contains("stop")),
            "{args:?}: no stop call: {records:?}"
        );
        assert_eq!(unit_texts(&case), before, "{args:?}: no write");
    }
}

/// The error line of a count that no answer proves.
const NO_ANSWER_LINE: &str =
    "error: the session count is not known: the service gave no usable answer\n";

/// An unknown session count is not zero.
///
/// Before the step, the Service, the holder, and the units are current,
/// and the list reads `needs_restart`. The run with no argument and the
/// `--json` run refuse with the line of the unknown count and exit 1.
/// Stdout stays empty, and no unit changes. After the step, the Service unit holds an older text, so
/// the step runs the reinstall and the holder step. The six answers up to
/// the holder step permit a count. The list after the step reads
/// `needs_restart`. Each run then prints the error line and exits 1, and
/// stdout stays empty.
///
/// Wrong product: a step that counts an unknown list as zero sessions.
/// It prints the result and exits 0, and the exit code assertion goes
/// RED.
#[test]
fn upgrade_with_an_unknown_count_exits_1() {
    let case = Case::new();
    case.write_units(&lptr_bin());
    let service = SilentService::answering(
        case.data_dir(),
        upgrade_answer(lptr_build::BUILD, Some("needs_restart")),
    );
    for args in [&[][..], &["--json"][..]] {
        let tools = FakeTools::builder()
            .show(&running_show(&lptr_bin()))
            .write();
        let (code, stdout, stderr) = run_upgrade(&case, &tools, args);
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        assert_eq!(stdout, "", "{args:?}: no result before the step");
        assert!(
            stderr.contains("the session count is not known"),
            "{args:?}: {stderr}"
        );
        assert!(!changes_a_unit(&tools.records()), "{:?}", tools.records());
    }

    drop(service);
    let counted = upgrade_answer(lptr_build::BUILD, None);
    let unknown = upgrade_answer(lptr_build::BUILD, Some("needs_restart"));
    for args in [&[][..], &["--json"][..]] {
        let mut answers = vec![counted.clone(); 6];
        answers.push(unknown.clone());
        let _service = SilentService::answering_each(case.data_dir(), answers);
        fs::write(case.unit_path(), "[Unit]\nDescription=old\n").unwrap();
        let tools = FakeTools::builder()
            .show(&running_show(&lptr_bin()))
            .write();
        let (code, stdout, stderr) = run_upgrade(&case, &tools, args);
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        assert_eq!(stdout, "", "{args:?}: no result after the step");
        assert!(
            stderr.contains("the session count is not known"),
            "{stderr}"
        );
        assert!(
            tools.records().contains(&systemctl("restart lptr.service")),
            "the step ran: {:?}",
            tools.records()
        );
    }
}

/// The current check reads each part on its own. One part that is not
/// current makes the step run the reinstall, and the Service restarts.
///
/// 1. The builds are current, and only the text of `lptr-holder.socket`
///    differs. The holder runs. The step keeps the old socket unit,
///    prints the one warning that names `service install --force`, and
///    exits 0.
/// 2. The Service runs another build, and the holder and the units are
///    current.
/// 3. The Service and the units are current. A holder holds the lock,
///    and the Service names no build of it.
///
/// Wrong product: a check that compares the text of `lptr.service`
/// alone. The first case then reads as current, and the restart
/// assertion goes RED. A check with no Service build reads the second
/// case as current. A check that takes an unknown holder as current
/// reads the third case so.
#[test]
fn upgrade_reads_each_part_of_the_current_check() {
    let restarted =
        |tools: &FakeTools| tools.records().contains(&systemctl("restart lptr.service"));

    let case = Case::new();
    case.write_units(&lptr_bin());
    let socket_unit = case.unit_file("lptr-holder.socket");
    let changed = format!("{}# changed\n", fs::read_to_string(&socket_unit).unwrap());
    fs::write(&socket_unit, &changed).unwrap();
    let service = SilentService::answering(
        case.data_dir(),
        upgrade_answer_with(lptr_build::BUILD, Some(lptr_build::BUILD), None),
    );
    let tools = FakeTools::builder()
        .show(&running_show(&lptr_bin()))
        .write();
    tools.set_holder_active("active");
    tools.set_holder_socket_active("active");
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    assert!(restarted(&tools), "the socket text: {:?}", tools.records());
    let warnings: Vec<&str> = stderr
        .lines()
        .filter(|line| line.starts_with("warning:"))
        .collect();
    assert_eq!(warnings.len(), 1, "{stderr}");
    assert!(
        warnings[0].contains("lptr service install --force"),
        "{stderr}"
    );
    assert_eq!(
        fs::read_to_string(&socket_unit).unwrap(),
        changed,
        "the old socket unit stays"
    );
    drop(service);

    let case = Case::new();
    case.write_units(&lptr_bin());
    let service = SilentService::answering(
        case.data_dir(),
        upgrade_answer_with("0.1.0+aaaaaaaaa", Some(lptr_build::BUILD), None),
    );
    let tools = FakeTools::builder()
        .show(&running_show(&lptr_bin()))
        .write();
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        restarted(&tools),
        "the Service build: {:?}",
        tools.records()
    );
    assert!(
        stdout.contains("the service moved from 0.1.0+aaaaaaaaa to"),
        "{stdout}"
    );
    drop(service);

    let case = Case::new();
    case.write_units(&lptr_bin());
    let _stand_in = StandIn::start(case.data_dir());
    let _service = SilentService::answering(
        case.data_dir(),
        upgrade_answer_with(lptr_build::BUILD, None, Some("running")),
    );
    let tools = FakeTools::builder()
        .show(&running_show(&lptr_bin()))
        .write();
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    assert!(
        restarted(&tools),
        "the unknown holder: {:?}",
        tools.records()
    );
}

/// The JSON form of a done step names both builds and the count of the
/// sessions after the step.
///
/// The Service answers in order. The first two answers name an older
/// build and no session. They come before the reinstall. The answers
/// after the restart name this build and one terminal session. The JSON
/// object then names the action `upgraded`, the older build before, this
/// build after, and one session.
///
/// Wrong product: a step that counts the sessions before the reinstall.
/// The count then reads 0, and the JSON assertion goes RED.
#[test]
fn upgrade_json_names_both_builds_and_the_count_after_the_step() {
    let case = Case::new();
    case.write_units(&lptr_bin());
    fs::write(case.unit_path(), "[Unit]\nDescription=old\n").unwrap();
    let older = "0.1.0+aaaaaaaaa";
    let _service = SilentService::answering_each(
        case.data_dir(),
        vec![
            upgrade_answer(older, None),
            upgrade_answer(older, None),
            upgrade_answer_with_a_session(lptr_build::BUILD),
        ],
    );
    let tools = FakeTools::builder()
        .show(&running_show(&lptr_bin()))
        .write();
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &["--json"]);
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("one JSON object");
    let parts = lptr_build::parse(lptr_build::BUILD).expect("the own build parses");
    assert_eq!(
        json,
        serde_json::json!({
            "action": "upgraded",
            "reason": "upgraded",
            "before": {"version": "0.1.0", "commit": "aaaaaaaaa", "dirty": false},
            "after": {
                "version": parts.version,
                "commit": parts.commit,
                "dirty": parts.dirty,
            },
            "sessions": 1,
        })
    );
    assert!(
        tools.records().contains(&systemctl("restart lptr.service")),
        "{:?}",
        tools.records()
    );
}

/// The variable that makes [`stand_in_service_entry`] run. It holds the
/// data directory of the stand-in Service.
const STAND_IN_SERVICE_VAR: &str = "LPTR_TEST_STAND_IN_SERVICE";

/// The child entry of a stand-in Service of this test binary.
///
/// Without the variable the case does nothing, so a plain run of the
/// suite passes it at once. With it, the child waits until the socket of
/// the data directory is gone. It then binds that socket and answers each
/// connection with one terminal session of this build. It ends when its
/// standard input closes.
#[test]
fn stand_in_service_entry() {
    use std::io::Read;
    let Some(data_dir) = std::env::var_os(STAND_IN_SERVICE_VAR) else {
        return;
    };
    let data_dir = PathBuf::from(data_dir);
    let socket = data_dir.join("lptr.sock");
    let gone = common::holders::wait_until(Duration::from_secs(60), || !socket.exists());
    assert!(gone, "the first Service leaves the socket");
    let _service =
        SilentService::answering(&data_dir, upgrade_answer_with_a_session(lptr_build::BUILD));
    let mut input = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut input);
    std::process::exit(0);
}

/// The proof after the step reads the new main process of the unit.
///
/// The Service unit holds an older text, so the step runs the reinstall.
/// A Service in the test process answers the two reads before the step,
/// with an older build and no session. Then it leaves the socket. A child
/// process of the test takes the socket and answers each later read with
/// one session. The manager names the test process before the restart,
/// and the child after it. The step exits 0, and the JSON result counts
/// the session of the child.
///
/// Wrong product: a proof after the step with the main process of the
/// first read. The child is then another process, and the exit code
/// assertion goes RED.
#[test]
fn upgrade_reads_the_new_main_process_after_the_restart() {
    let case = Case::new();
    case.write_units(&lptr_bin());
    fs::write(case.unit_path(), "[Unit]\nDescription=old\n").unwrap();
    let older = "0.1.0+aaaaaaaaa";
    let _first =
        SilentService::answering_then_gone(case.data_dir(), vec![upgrade_answer(older, None); 2]);
    let exe = std::env::current_exe().expect("the test binary has a path");
    let child = std::process::Command::new(exe)
        .args([
            "--exact",
            "stand_in_service_entry",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(STAND_IN_SERVICE_VAR, case.data_dir())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the stand-in Service starts");
    let child = common::services::Guard::new(child);
    let pid = u32::try_from(child.pid().expect("the child runs")).expect("a process ID fits");
    let tools = FakeTools::builder()
        .show(&running_show(&lptr_bin()))
        .show_after_restart(&running_show_with_pid(&lptr_bin(), pid))
        .write();
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &["--json"]);
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("one JSON object");
    let parts = lptr_build::parse(lptr_build::BUILD).expect("the own build parses");
    assert_eq!(
        json,
        serde_json::json!({
            "action": "upgraded",
            "reason": "upgraded",
            "before": {"version": "0.1.0", "commit": "aaaaaaaaa", "dirty": false},
            "after": {
                "version": parts.version,
                "commit": parts.commit,
                "dirty": parts.dirty,
            },
            "sessions": 1,
        })
    );
    assert!(
        tools.records().contains(&systemctl("restart lptr.service")),
        "{:?}",
        tools.records()
    );
}

/// The unit path stays under the step. The unit names a link to the
/// running program, so the identity check passes. The reinstall writes
/// the path of the link, not the path of the running program.
///
/// Wrong product: a reinstall with the path of the running program. The
/// unit then names that path, and the text assertion goes RED.
#[test]
fn upgrade_keeps_the_unit_path_of_a_link() {
    let case = Case::new();
    let links = TempDir::new().unwrap();
    let link = links.path().join("lptr");
    std::os::unix::fs::symlink(lptr_bin(), &link).unwrap();
    case.write_units(&link);
    fs::write(case.unit_path(), "[Unit]\nDescription=old\n").unwrap();
    let _service =
        SilentService::answering(case.data_dir(), upgrade_answer("0.1.0+aaaaaaaaa", None));
    let tools = FakeTools::builder().show(&running_show(&link)).write();
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    let expected = UnitFile {
        binary: link.clone(),
        data_dir: Some(case.data_dir().to_path_buf()),
    };
    assert_eq!(
        fs::read_to_string(case.unit_path()).unwrap(),
        expected.text(),
        "the unit names the link"
    );
}

/// A Service that answers while no unit exists takes the first check. The
/// step says that no Service is installed, changes nothing, and exits 0.
///
/// Wrong product: a step that runs the check of a Service outside the
/// manager first. It then prints that line, and the line assertion goes
/// RED.
#[test]
fn upgrade_with_no_unit_and_a_service_changes_nothing() {
    let case = Case::new();
    let _service =
        SilentService::answering(case.data_dir(), upgrade_answer(lptr_build::BUILD, None));
    let tools = FakeTools::builder().write();
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout, NOT_INSTALLED_LINE);
    assert_eq!(tools.records(), [""; 0]);
    assert!(!case.unit_path().exists(), "no write");
}

/// A holder step that fails for another cause than the state check
/// gives exit code 1. The answer of `holder_restart` is an error of
/// another code. The step prints the error line, and stdout stays empty,
/// also with `--json`. The count after the holder step would answer, so
/// only the failed holder step gives the exit code.
///
/// Wrong product: a step that exits 1 only for a failed state check. It
/// then prints the result and exits 0, and the exit code assertion goes
/// RED.
#[test]
fn upgrade_with_a_failed_holder_step_exits_1() {
    let failed = lptr_ipc::encode_frame(&lptr_ipc::ServerMsg::Final {
        ok: false,
        result: None,
        error: Some(lptr_ipc::IpcError::simple(
            "invalid_params",
            "error-invalid-params",
        )),
        build: Some(lptr_build::BUILD.into()),
    })
    .expect("the final must encode");
    for args in [&[][..], &["--json"][..]] {
        let case = Case::new();
        case.write_units(&lptr_bin());
        fs::write(case.unit_path(), "[Unit]\nDescription=old\n").unwrap();
        let answer = upgrade_answer(lptr_build::BUILD, None);
        let _service = SilentService::answering_each(
            case.data_dir(),
            vec![
                answer.clone(),
                answer.clone(),
                answer.clone(),
                answer.clone(),
                failed.clone(),
                answer,
            ],
        );
        let tools = FakeTools::builder()
            .show(&running_show(&lptr_bin()))
            .write();
        let (code, stdout, stderr) = run_upgrade(&case, &tools, args);
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        assert_eq!(stdout, "", "{args:?}: no result");
        assert!(stderr.starts_with("error:"), "{args:?}: {stderr}");
    }
}

/// The line of an outside Service on stdout.
const OUTSIDE_LINE: &str =
    "a service runs outside the service manager; no second service starts, and nothing changed\n";

/// A first read that passes its bound proves nothing.
///
/// The manager runs a Service of the old unit form, and its main process
/// is a live process. A Service that a person started by hand answers on
/// this data directory. Its first `service_info` read passes the bound of
/// the read. Each later read gives zero sessions. The process of the
/// connection is not the main process of the unit. The step reads a
/// Service outside the manager. It stops nothing, changes no unit, and
/// exits 0 in the text form and in the JSON form. The JSON form names no
/// count and no build.
///
/// Wrong product: a step that skips the process check when the first
/// read fails. It counts zero sessions and stops `lptr.service`, and the
/// record assertion goes RED.
#[test]
fn upgrade_after_a_silent_first_read_changes_nothing() {
    use common::holders::alive;
    let case = Case::new();
    case.write_unit(&lptr_bin());
    // The guard ends the main process on a panic too.
    let main = common::services::Guard::new(
        std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("the main process starts"),
    );
    let main_pid = main.pid().expect("the main process runs");
    let main_id = u32::try_from(main_pid).expect("a process ID fits");
    let before = unit_texts(&case);
    for args in [&[][..], &["--json"][..]] {
        let _service = SilentService::answering_each(
            case.data_dir(),
            vec![Vec::new(), upgrade_answer("0.1.0+aaaaaaaaa", None)],
        );
        let tools = FakeTools::builder()
            .show(&running_show_with_pid(&lptr_bin(), main_id))
            .write();
        let (code, stdout, stderr) = run_upgrade(&case, &tools, args);
        let records = tools.records();
        assert_eq!(code, Some(0), "{args:?}: {stderr}");
        if args.is_empty() {
            assert_eq!(stdout, OUTSIDE_LINE);
        } else {
            let json: serde_json::Value = serde_json::from_str(&stdout).expect("one JSON object");
            assert_eq!(
                json,
                serde_json::json!({
                    "action": "none",
                    "reason": "outside_manager",
                    "before": null,
                    "after": null,
                    "sessions": null,
                })
            );
        }
        assert!(!changes_a_unit(&records), "{args:?}: {records:?}");
        assert!(
            !records.iter().any(|line| line.contains("stop")),
            "{args:?}: no stop call: {records:?}"
        );
        assert_eq!(unit_texts(&case), before, "{args:?}: no write");
        assert!(alive(main_pid), "{args:?}: the main process runs on");
    }
}

/// No Service after the step, while a holder holds the holder lock, is
/// no count of zero.
///
/// The Service unit holds an older text, so the step runs the reinstall.
/// The test holds the holder lock. The Service gives its five answers up
/// to a `holder_restart` that passes. Then it exits, and no Service
/// answers. After the restart, the manager names no main process. Each
/// run prints the error line with the cause and exits 1. Stdout holds no
/// result.
///
/// Wrong product: a step that reads no Service after the step as zero
/// sessions. It prints the result and exits 0, and the exit code
/// assertion goes RED.
#[test]
fn upgrade_with_no_service_after_the_step_and_a_held_lock_exits_1() {
    use lptr_cap_terminal::holder::socket::lock_path;
    let case = Case::new();
    case.write_units(&lptr_bin());
    let lock = fs::File::create(lock_path(case.data_dir())).unwrap();
    lock.try_lock().expect("the test holds the holder lock");
    let answer = upgrade_answer_with(lptr_build::BUILD, Some(lptr_build::BUILD), Some("running"));
    for args in [&[][..], &["--json"][..]] {
        fs::write(case.unit_path(), "[Unit]\nDescription=old\n").unwrap();
        let _service = SilentService::answering_then_gone(case.data_dir(), vec![answer.clone(); 5]);
        let tools = FakeTools::builder()
            .show(&running_show(&lptr_bin()))
            .show_after_restart("ActiveState=activating\nSubState=auto-restart\nMainPID=0\n")
            .write();
        let (code, stdout, stderr) = run_upgrade(&case, &tools, args);
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        assert_eq!(stdout, "", "{args:?}: no result");
        assert!(
            stderr.lines().any(|line| line
                == "error: the session count is not known: a session holder runs, and no service answers"),
            "{args:?}: {stderr}"
        );
        assert!(
            tools.records().contains(&systemctl("restart lptr.service")),
            "{args:?}: the step ran: {:?}",
            tools.records()
        );
    }
}

/// A silent main process before the step is no count of zero.
///
/// The unit folder holds the old unit form, so a reinstall stops
/// `lptr.service` and ends its holder. The main process of the unit holds
/// the connection and gives no answer. Each run prints the error line
/// with the cause and exits 1. Stdout stays empty, no call stops a unit,
/// and no unit file changes.
///
/// Wrong product: a step that reads no answer as zero sessions. It stops
/// `lptr.service`, and the exit code assertion goes RED.
#[test]
fn upgrade_beside_a_silent_main_process_exits_1() {
    let case = Case::new();
    case.write_unit(&lptr_bin());
    let before = unit_texts(&case);
    let _service = SilentService::listen(case.data_dir());
    for args in [&[][..], &["--json"][..]] {
        let tools = FakeTools::builder()
            .show(&running_show(&lptr_bin()))
            .write();
        let (code, stdout, stderr) = run_upgrade(&case, &tools, args);
        let records = tools.records();
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        assert_eq!(stdout, "", "{args:?}: no result");
        assert_eq!(stderr, NO_ANSWER_LINE, "{args:?}");
        assert!(
            !records.iter().any(|line| line.contains("stop")),
            "{args:?}: no stop call: {records:?}"
        );
        assert_eq!(unit_texts(&case), before, "{args:?}: no write");
    }
}

/// No Service under a held holder lock before the step is no count of
/// zero.
///
/// The unit folder holds the old unit form. The manager names no main
/// process, no Service answers, and the test holds the holder lock. Each
/// run prints the error line with the cause and exits 1. Stdout stays
/// empty, no call stops a unit, and no unit file changes.
///
/// Wrong product: a step that reads the held lock as zero sessions. It
/// stops `lptr.service`, and the exit code assertion goes RED.
#[test]
fn upgrade_with_no_service_and_a_held_lock_exits_1() {
    use lptr_cap_terminal::holder::socket::lock_path;
    let case = Case::new();
    case.write_unit(&lptr_bin());
    let before = unit_texts(&case);
    let lock = fs::File::create(lock_path(case.data_dir())).unwrap();
    lock.try_lock().expect("the test holds the holder lock");
    for args in [&[][..], &["--json"][..]] {
        let tools = FakeTools::builder()
            .show(&running_show_with_pid(&lptr_bin(), 0))
            .write();
        let (code, stdout, stderr) = run_upgrade(&case, &tools, args);
        let records = tools.records();
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        assert_eq!(stdout, "", "{args:?}: no result");
        assert_eq!(
            stderr,
            "error: the session count is not known: a session holder runs, and no service answers\n",
            "{args:?}"
        );
        assert!(
            !records.iter().any(|line| line.contains("stop")),
            "{args:?}: no stop call: {records:?}"
        );
        assert_eq!(unit_texts(&case), before, "{args:?}: no write");
    }
}

/// A Service that is silent at the last read after the step is no count
/// of zero.
///
/// The Service unit holds an older text, so the step runs the reinstall.
/// The holder units keep the holder, so the step stops no unit. The six
/// answers up to the holder step name one open session. The list after
/// the step gives no answer. Each run prints the error line with the
/// cause and exits 1. Stdout holds no result.
///
/// The old unit form cannot reach this read with a session: the step
/// refuses open sessions before its reinstall.
///
/// Wrong product: a step that reads no answer after the step as zero
/// sessions. It prints the result and exits 0, and the exit code
/// assertion goes RED.
#[test]
fn upgrade_with_a_silent_last_read_exits_1() {
    let case = Case::new();
    case.write_units(&lptr_bin());
    for args in [&[][..], &["--json"][..]] {
        fs::write(case.unit_path(), "[Unit]\nDescription=old\n").unwrap();
        let mut answers = vec![upgrade_answer_with_a_session(lptr_build::BUILD); 6];
        answers.push(Vec::new());
        let _service = SilentService::answering_each(case.data_dir(), answers);
        let tools = FakeTools::builder()
            .show(&running_show(&lptr_bin()))
            .write();
        let (code, stdout, stderr) = run_upgrade(&case, &tools, args);
        let records = tools.records();
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        assert_eq!(stdout, "", "{args:?}: no result");
        assert_eq!(stderr, NO_ANSWER_LINE, "{args:?}");
        assert!(
            records.contains(&systemctl("restart lptr.service")),
            "{args:?}: the step ran: {records:?}"
        );
        assert!(
            !records.iter().any(|line| line.contains("stop")),
            "{args:?}: no stop call: {records:?}"
        );
    }
}

/// An unknown count refuses the step before any write.
///
/// The Service unit holds an older text, so the step would run the
/// reinstall. The holder units keep the holder, so the reinstall ends no
/// session. The list reads `needs_restart`. Each run prints the error
/// line with the cause and exits 1. No unit file changes, and no manager
/// call changes a unit.
///
/// Wrong product: a step that counts only for a reinstall that ends the
/// holder. It rewrites the unit file first, and the text assertion goes
/// RED.
#[test]
fn upgrade_refuses_an_unknown_count_before_any_write() {
    let case = Case::new();
    case.write_units(&lptr_bin());
    fs::write(case.unit_path(), "[Unit]\nDescription=old\n").unwrap();
    let before = unit_texts(&case);
    let _service = SilentService::answering(
        case.data_dir(),
        upgrade_answer(lptr_build::BUILD, Some("needs_restart")),
    );
    for args in [&[][..], &["--json"][..]] {
        let tools = FakeTools::builder()
            .show(&running_show(&lptr_bin()))
            .write();
        let (code, stdout, stderr) = run_upgrade(&case, &tools, args);
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        assert_eq!(stdout, "", "{args:?}: no result");
        assert_eq!(
            stderr,
            "error: the session count is not known: the service cannot list the sessions of its session holder\n",
            "{args:?}"
        );
        assert_eq!(unit_texts(&case), before, "{args:?}: no write");
        assert!(!changes_a_unit(&tools.records()), "{:?}", tools.records());
    }
}

/// Open sessions refuse a step whose reinstall ends the holder.
///
/// The unit folder holds the old unit form. The reinstall then moves the
/// host to the holder units and ends the holder. The main process of the
/// unit answers one terminal session. Each run refuses with its own line
/// of open sessions and exits 1. The line names no option, because the
/// step has none. No unit changes, and stdout stays empty.
///
/// Wrong product: a step with no session refusal. It then runs the
/// reinstall and stops `lptr.service`, and the record assertion goes RED.
/// A step with the line of `service stop` names `--force`, and the line
/// assertion goes RED.
#[test]
fn upgrade_of_the_old_form_with_open_sessions_changes_nothing() {
    let case = Case::new();
    case.write_unit(&lptr_bin());
    let before = unit_texts(&case);
    let _service = SilentService::answering(
        case.data_dir(),
        upgrade_answer_with_a_session("0.1.0+aaaaaaaaa"),
    );
    for args in [&[][..], &["--json"][..]] {
        let tools = FakeTools::builder()
            .show(&running_show(&lptr_bin()))
            .write();
        let (code, stdout, stderr) = run_upgrade(&case, &tools, args);
        assert_eq!(code, Some(1), "{args:?}: {stderr}");
        assert_eq!(stdout, "", "{args:?}: no result");
        assert_eq!(
            stderr,
            "error: one session is open on this point, and this upgrade ends it; nothing changed\n",
            "{args:?}"
        );
        assert!(!changes_a_unit(&tools.records()), "{:?}", tools.records());
        assert_eq!(unit_texts(&case), before, "{args:?}: no write");
    }
}

/// A Service outside the manager gets no count, also in the JSON form.
///
/// The main process of the unit is a live process. A Service that a
/// person started by hand answers `service_info`, and its list passes
/// the bound of the read. The `--json` run exits 0 with the reason
/// `outside_manager` and no count. No unit changes.
///
/// Wrong product: a JSON form that counts the sessions of that Service.
/// The list passes its bound, the step exits 1, and the exit code
/// assertion goes RED.
#[test]
fn upgrade_json_beside_a_service_outside_the_manager_exits_0() {
    let case = Case::new();
    case.write_units(&lptr_bin());
    let _service = SilentService::answering_each(
        case.data_dir(),
        vec![upgrade_answer(lptr_build::BUILD, None), Vec::new()],
    );
    let mut main = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("the main process starts");
    let tools = FakeTools::builder()
        .show(&running_show_with_pid(&lptr_bin(), main.id()))
        .write();
    let before = unit_texts(&case);
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &["--json"]);
    let records = tools.records();
    let _ = main.kill();
    let _ = main.wait();
    assert_eq!(code, Some(0), "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("one JSON object");
    assert_eq!(json["reason"], "outside_manager");
    assert_eq!(json["sessions"], serde_json::Value::Null, "no count");
    assert!(!changes_a_unit(&records), "{records:?}");
    assert_eq!(unit_texts(&case), before, "no write");
}

/// `service upgrade` has no `--force` option. The parser refuses it with
/// exit code 2 and names the option.
///
/// Wrong product: a parser that takes `--force` for the step. It then
/// runs the step, and the exit code assertion goes RED.
#[test]
fn upgrade_takes_no_force_option() {
    let case = Case::new();
    let tools = FakeTools::builder().write();
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &["--force"]);
    assert_eq!(code, Some(2), "{stderr}");
    assert_eq!(stdout, "");
    assert!(stderr.contains("--force"), "{stderr}");
    assert!(tools.records().is_empty(), "no manager call");
}

/// A unit path that names another file than the running program changes
/// nothing. The step prints that path and exits 0.
///
/// The manager names the test process as the main process, and no Service
/// answers. The count is thus not known. The reading changes nothing, so
/// it needs no count. The JSON form exits 0 and names no count and no
/// build.
///
/// Wrong product: a step with no identity check. It then reads the other
/// build as old and runs the reinstall, and the record assertion goes RED.
/// A JSON form that refuses an unknown count exits 1, and its exit code
/// assertion goes RED.
#[test]
fn upgrade_from_another_binary_changes_nothing() {
    let case = Case::new();
    let other = TempDir::new().unwrap();
    let other_binary = other.path().join("lptr");
    fs::copy(lptr_bin(), &other_binary).unwrap();
    case.write_units(&other_binary);
    let tools = FakeTools::builder()
        .show(&running_show(&other_binary))
        .write();
    let before = unit_texts(&case);
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        format!(
            "the unit names {}, which is not this program; nothing changed\n",
            other_binary.display()
        )
    );
    assert!(!changes_a_unit(&tools.records()), "{:?}", tools.records());
    assert_eq!(unit_texts(&case), before, "no write");

    let (code, stdout, stderr) = run_upgrade(&case, &tools, &["--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).expect("one JSON object");
    assert_eq!(
        json,
        serde_json::json!({
            "action": "none",
            "reason": "other_binary",
            "before": null,
            "after": null,
            "sessions": null,
        })
    );
    assert!(!changes_a_unit(&tools.records()), "{:?}", tools.records());
    assert_eq!(unit_texts(&case), before, "no write");
}

/// The step runs no program at the unit path.
///
/// The unit path names a script that writes a marker file when it runs.
/// In the first run, the manager names the script, so the step reads
/// another binary. In the second run, the manager names no main process,
/// and a Service of another process answers. The step reads a Service
/// outside the manager. After each run the marker is absent.
///
/// The reading "current" needs a unit path that names this program, so
/// no script can stand at that path.
///
/// Wrong product: a status read that runs `<path> --version`. The script
/// then writes the marker, and the marker assertion goes RED.
#[test]
fn upgrade_runs_no_program_at_the_unit_path() {
    let case = Case::new();
    let dir = TempDir::new().unwrap();
    let marker = dir.path().join("ran");
    let script = dir.path().join("lptr");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\ntouch '{}'\necho 'lptr 0.1.0+aaaaaaaaa'\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    case.write_units(&script);

    let tools = FakeTools::builder().show(&running_show(&script)).write();
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        format!(
            "the unit names {}, which is not this program; nothing changed\n",
            script.display()
        )
    );
    assert!(!marker.exists(), "the other binary read runs no program");

    let _service =
        SilentService::answering(case.data_dir(), upgrade_answer(lptr_build::BUILD, None));
    let tools = FakeTools::builder()
        .show(&format!(
            "ActiveState=inactive\nSubState=dead\nExecStart={{ path={} ; argv[]={} service run ; ignore_errors=no }}\n",
            script.display(),
            script.display()
        ))
        .write();
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(stdout, OUTSIDE_LINE);
    assert!(!marker.exists(), "the outside read runs no program");
}

/// An installed unit that the manager has not loaded gives no start path.
/// The step then reads the path from the unit file. That path names
/// another file than the running program, so the step prints it, changes
/// nothing, and exits 0.
///
/// Wrong product: a step that reads the start path from the manager
/// alone. It then prints `unknown` for the path, and the line assertion
/// goes RED.
#[test]
fn upgrade_reads_the_path_of_a_unit_that_is_not_loaded() {
    let case = Case::new();
    let other = TempDir::new().unwrap();
    let other_binary = other.path().join("my lptr");
    fs::copy(lptr_bin(), &other_binary).unwrap();
    case.write_units(&other_binary);
    let tools = FakeTools::builder()
        .show("LoadState=not-found\nUnitFileState=\nActiveState=inactive\nSubState=dead\n")
        .write();
    let before = unit_texts(&case);
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        format!(
            "the unit names {}, which is not this program; nothing changed\n",
            other_binary.display()
        )
    );
    assert!(!changes_a_unit(&tools.records()), "{:?}", tools.records());
    assert_eq!(unit_texts(&case), before, "no write");
}

/// A unit file with more than one `ExecStart=` line gives no path. The
/// unit is not loaded, so the step reads the file. The step prints the
/// unknown word for the path, changes nothing, and exits 0.
///
/// The first line names the running program, and a reset line and a line
/// of another binary follow. systemd starts the other binary.
///
/// Wrong product: a reader that takes the first line. The step then reads
/// the running program and runs the reinstall, and the record assertion
/// goes RED.
#[test]
fn upgrade_with_more_than_one_start_line_changes_nothing() {
    let case = Case::new();
    case.write_units(&lptr_bin());
    let text = fs::read_to_string(case.unit_path()).unwrap().replace(
        "service run\n",
        "service run\nExecStart=\nExecStart=/other/lptr service run\n",
    );
    fs::write(case.unit_path(), &text).unwrap();
    let tools = FakeTools::builder()
        .show("LoadState=not-found\nUnitFileState=\nActiveState=inactive\nSubState=dead\n")
        .write();
    let before = unit_texts(&case);
    let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(
        stdout,
        "the unit names unknown, which is not this program; nothing changed\n"
    );
    assert!(!changes_a_unit(&tools.records()), "{:?}", tools.records());
    assert_eq!(unit_texts(&case), before, "no write");
}

/// A changed socket unit text with a running holder keeps the old socket
/// unit file under the step. The step writes the other two unit files and
/// prints the warning that names `service install --force`. No call stops
/// the holder. The step then moves on and exits 0.
///
/// Wrong product: a step that passes `force` to the reinstall. The holder
/// service then stops, and the record assertion goes RED.
#[test]
fn upgrade_keeps_the_socket_unit_of_a_running_holder() {
    let case = Case::new();
    case.write_units(&lptr_bin());
    let socket_unit = case.unit_file("lptr-holder.socket");
    let changed = format!("{}# changed\n", fs::read_to_string(&socket_unit).unwrap());
    fs::write(&socket_unit, &changed).unwrap();
    // Older texts of the Service unit and of the holder service unit make
    // the step run the reinstall.
    fs::write(case.unit_path(), "[Unit]\nDescription=old\n").unwrap();
    let holder_unit = case.unit_file("lptr-holder.service");
    fs::write(&holder_unit, "[Unit]\nDescription=old holder\n").unwrap();
    let _service =
        SilentService::answering(case.data_dir(), upgrade_answer("0.1.0+aaaaaaaaa", None));
    let tools = FakeTools::builder()
        .show(&running_show(&lptr_bin()))
        .write();
    tools.set_holder_active("active");
    tools.set_holder_socket_active("active");

    let (code, stdout, stderr) = run_upgrade(&case, &tools, &[]);
    assert_eq!(code, Some(0), "stdout: {stdout}\nstderr: {stderr}");
    let warnings: Vec<&str> = stderr
        .lines()
        .filter(|line| line.starts_with("warning:"))
        .collect();
    assert_eq!(warnings.len(), 1, "{stderr}");
    assert!(
        warnings[0].contains("lptr service install --force"),
        "{stderr}"
    );
    assert_eq!(
        fs::read_to_string(&socket_unit).unwrap(),
        changed,
        "the old socket unit stays"
    );
    let expected = UnitFile {
        binary: lptr_bin(),
        data_dir: Some(case.data_dir().to_path_buf()),
    };
    assert_eq!(
        fs::read_to_string(case.unit_path()).unwrap(),
        expected.text()
    );
    let holder_expected = HolderServiceUnit {
        binary: lptr_bin(),
        data_dir: std::path::absolute(case.data_dir()).unwrap(),
    };
    assert_eq!(
        fs::read_to_string(&holder_unit).unwrap(),
        holder_expected.text(),
        "the step writes the holder service unit"
    );
    let records = tools.records();
    assert!(
        !records.iter().any(|line| line.contains("stop lptr-holder")),
        "no call stops the holder: {records:?}"
    );
    assert!(
        records.contains(&systemctl("restart lptr.service")),
        "the reinstall restarts the Service: {records:?}"
    );
    assert!(
        stdout.contains("the service moved from 0.1.0+aaaaaaaaa to"),
        "{stdout}"
    );
}

/// Take a forced install of a changed socket unit under a running holder.
/// It stops `lptr-holder.socket` first, then `lptr-holder.service`. Then
/// it starts `lptr-holder.socket`. No connect can start a holder in the gap.
///
/// The holder service is active, and the socket unit is inactive. The
/// fake `systemctl` refuses a start of the socket unit while the service
/// is active, as systemd does. No Service answers, so the install fails
/// after its wait. The calls before the wait are the subject.
///
/// Falsification: stop the holder service before the socket unit. The
/// order assertion goes RED. Start the socket unit before the two stops.
/// The fake refuses that start, and the order assertion goes RED.
#[test]
fn force_stops_the_socket_unit_first() {
    let case = Case::new();
    case.write_units(&lptr_bin());
    let socket_unit = case.unit_file("lptr-holder.socket");
    let text = fs::read_to_string(&socket_unit).unwrap();
    fs::write(&socket_unit, format!("{text}# changed\n")).unwrap();
    let tools = FakeTools::builder().write();
    tools.set_holder_active("active");
    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "install", "--force"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1), "no Service answers");
    let records = tools.records();
    let socket_calls: Vec<&String> = records
        .iter()
        .filter(|line| {
            [
                "stop lptr-holder.socket",
                "stop lptr-holder.service",
                "start lptr-holder.socket",
                "enable --now lptr-holder.socket",
                "restart lptr-holder.socket",
            ]
            .iter()
            .any(|call| line.ends_with(call))
        })
        .collect();
    assert_eq!(
        socket_calls,
        [
            &systemctl("stop lptr-holder.socket"),
            &systemctl("stop lptr-holder.service"),
            &systemctl("enable --now lptr-holder.socket"),
        ],
        "{records:?}"
    );
    assert_eq!(
        fs::read_to_string(&socket_unit).unwrap(),
        text,
        "the new text"
    );
}

/// A call that fails after the stop of the socket unit gets one start
/// try of the socket unit.
///
/// 1. The stop of `lptr-holder.service` fails. The service stays active,
///    so the fake refuses the start try. The error line names the stop
///    failure and the failed start try.
/// 2. The stop passes, and `enable --now lptr-holder.socket` fails. The
///    start try passes, so the socket unit runs again. The error line
///    names the first failure alone.
///
/// Each install exits 1 and starts no Service.
///
/// Wrong product: no start try after the failure. The record of the
/// start goes missing, and the record assertion goes RED.
#[test]
fn a_failure_after_the_socket_stop_tries_one_start() {
    for (failing, start_fails) in [
        ("--user stop lptr-holder.service", true),
        ("--user enable --now lptr-holder.socket", false),
    ] {
        let case = Case::new();
        case.write_units(&lptr_bin());
        let socket_unit = case.unit_file("lptr-holder.socket");
        let text = fs::read_to_string(&socket_unit).unwrap();
        fs::write(&socket_unit, format!("{text}# changed\n")).unwrap();
        let tools = FakeTools::builder().fail(failing, 1, "Job failed.").write();
        tools.set_holder_active("active");
        tools.set_holder_socket_active("active");
        let output = case
            .cmd(&tools, &lptr_bin())
            .args(["service", "install", "--force"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{failing}: {stderr}");
        let records = tools.records();
        let after_stop: Vec<String> = records
            .iter()
            .skip_while(|line| **line != systemctl("stop lptr-holder.socket"))
            .cloned()
            .collect();
        let mut expected = vec![
            systemctl("stop lptr-holder.socket"),
            systemctl("stop lptr-holder.service"),
        ];
        if !start_fails {
            expected.push(systemctl("enable --now lptr-holder.socket"));
        }
        expected.push(systemctl("start lptr-holder.socket"));
        assert_eq!(after_stop, expected, "{failing}: {records:?}");
        let first = "error: systemctl exited with code 1: Job failed.";
        let line = stderr.lines().find(|line| line.starts_with("error:"));
        if start_fails {
            let start = "systemctl exited with code 1: Job for lptr-holder.socket failed: its service is active.";
            assert_eq!(
                line,
                Some(
                    format!("{first}; the start of lptr-holder.socket after its stop failed too: {start}")
                        .as_str()
                ),
                "{failing}: {stderr}"
            );
        } else {
            assert_eq!(line, Some(first), "{failing}: {stderr}");
        }
    }
}

/// The fake manager refuses a start of the socket unit in some states of
/// the holder service. These are the states that the product reads as
/// active: all words but `inactive` and `failed`.
///
/// Wrong fake: a refusal for the word `active` alone. The start in
/// `activating` then passes, and the assertion goes RED.
#[test]
fn the_fake_manager_refuses_a_start_in_each_active_state() {
    for (word, refused) in [
        ("active", true),
        ("activating", true),
        ("deactivating", true),
        ("inactive", false),
        ("failed", false),
    ] {
        let tools = FakeTools::builder().write();
        tools.set_holder_active(word);
        for args in [
            &["--user", "start", "lptr-holder.socket"][..],
            &["--user", "restart", "lptr-holder.socket"][..],
        ] {
            let status = std::process::Command::new("systemctl")
                .args(args)
                .env("PATH", tools.path_env(false))
                .output()
                .unwrap()
                .status;
            assert_eq!(!status.success(), refused, "{word}: {args:?}");
        }
    }
}

/// The move from the old unit form asks for the state of the socket unit
/// before any signal. An active socket unit means that systemd is the
/// peer of the holder socket, so the move sends no signal.
///
/// The unit folder holds the old `lptr.service` alone. A stand-in holds
/// the holder lock and the holder socket, and SIGTERM ends it. The
/// install then fails at the lock bound, and the stand-in runs on.
///
/// Falsification: drop the socket unit check of `end_old_holder`. The
/// SIGTERM then ends the stand-in, and the first assertion goes RED.
#[test]
fn the_old_form_move_asks_for_the_socket_unit_state() {
    use common::holders::alive;
    let case = Case::new();
    case.write_unit(&lptr_bin());
    let stand_in = StandIn::start_with(case.data_dir(), false);
    let tools = FakeTools::builder().write();
    tools.set_holder_socket_active("active");
    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "install", "--force"])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        alive(stand_in.pid()),
        "no signal reaches the peer: {stderr}"
    );
    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert_eq!(
        tools.records(),
        [
            MANAGER_CHECK.to_string(),
            systemctl("stop lptr.service"),
            systemctl("is-active lptr-holder.socket"),
        ],
        "the move asks for the socket unit"
    );
}

/// A list with no holder state is no count while a holder holds the
/// holder lock. A Service of an older build sends such a list. A list
/// that reads `absent` is no count either: the mirror did not reach the
/// holder. The install of the old form refuses with the line of
/// `sessions_unknown`, stops nothing, and the holder runs on. A list that
/// reads `running` counts its rows. With no holder lock, a list with no
/// state counts its rows too.
///
/// Wrong product: a count that reads a list with no state as zero
/// sessions. The install then goes on, and the exit code assertion goes
/// RED.
#[test]
fn a_list_with_no_holder_state_is_no_count_under_the_lock() {
    use common::holders::alive;
    let case = Case::new();
    case.write_unit(&lptr_bin());
    let stand_in = StandIn::start(case.data_dir());
    let count = || {
        lptr::service_manager::answered_session_count(case.data_dir()).map_err(|error| error.code())
    };
    for state in [None, Some("absent")] {
        let _service =
            SilentService::answering(case.data_dir(), upgrade_answer(lptr_build::BUILD, state));
        assert_eq!(count(), Err("sessions_unknown"), "{state:?}");
        let tools = FakeTools::builder().write();
        let output = case
            .cmd(&tools, &lptr_bin())
            .args(["service", "install"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{state:?}: {stderr}");
        assert!(
            stderr.contains("the session count is not known"),
            "{stderr}"
        );
        assert_eq!(tools.records(), [MANAGER_CHECK.to_string()], "no stop");
        assert!(alive(stand_in.pid()), "the holder runs on");
    }
    {
        let _service = SilentService::answering(
            case.data_dir(),
            upgrade_answer(lptr_build::BUILD, Some("running")),
        );
        assert_eq!(count(), Ok(Some(0)), "the state of a followed holder");
    }
    drop(stand_in);
    let _service =
        SilentService::answering(case.data_dir(), upgrade_answer(lptr_build::BUILD, None));
    assert_eq!(count(), Ok(Some(0)), "no holder holds the lock");
}

/// A real Service follows a holder whose `hello` fails. Its list is no
/// count of zero sessions.
///
/// The test holds the holder lock and listens on the holder socket. First
/// it answers each `hello` with the range 5..=5, so the version check of
/// the Service fails. The list of the Service reads `needs_restart`.
/// Then a second Service starts, and the holder answers a frame that
/// decodes to no `hello`. The mirror of that Service keeps its first
/// state, `absent`. In both cases the install of the old form refuses
/// with the line of `sessions_unknown`. It stops nothing, and the holder
/// lock stays held.
///
/// Wrong product: let `answered_session_count` ignore the holder state.
/// The empty list then counts zero, the install goes on, and the exit
/// code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_a_failed_hello_does_not_read_as_no_session() {
    use lptr_cap_terminal::holder::socket;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::AsyncWriteExt;
    let case = Case::new();
    case.write_unit(&lptr_bin());
    socket::ensure_data_dir(case.data_dir()).unwrap();
    let listener = tokio::net::UnixListener::bind(socket::socket_path(case.data_dir())).unwrap();
    let lock = socket::take_lock(case.data_dir())
        .unwrap()
        .expect("no holder runs");
    let garbage = Arc::new(AtomicBool::new(false));
    let mode = Arc::clone(&garbage);
    let holder = tokio::spawn(async move {
        let _lock = lock;
        while let Ok((mut connection, _)) = listener.accept().await {
            let garbage = mode.load(Ordering::SeqCst);
            tokio::spawn(async move {
                if garbage {
                    // A frame of three bytes that no decode reads.
                    let _ = connection.write_all(&[0, 0, 0, 3, 0xff, 0xff, 0xff]).await;
                } else {
                    let range = socket::VersionRange { min: 5, max: 5 };
                    let _ = socket::exchange_hello(&mut connection, range).await;
                }
                std::future::pending::<()>().await;
            });
        }
    });

    for (state, garbage_hello) in [("needs_restart", false), ("absent", true)] {
        garbage.store(garbage_hello, Ordering::SeqCst);
        let service = ServiceProcess::builder(case.data_dir())
            .without_local_discovery()
            .start();
        let params = lptr_ipc::encode_body(&lptr_ipc::ProcessListParams { kind: None }).unwrap();
        let body =
            lptr::client::call_with_params(case.data_dir(), lptr_ipc::CMD_PROCESS_LIST, &params)
                .await
                .expect("the Service answers")
                .expect("the answer holds a body");
        let list: lptr_ipc::ProcessListResult = lptr_ipc::decode_body(&body).unwrap();
        assert_eq!(list.holder_state.as_deref(), Some(state));
        assert!(list.processes.is_empty(), "no row");

        let tools = FakeTools::builder().write();
        let mut cmd = case.cmd(&tools, &lptr_bin());
        let output =
            tokio::task::spawn_blocking(move || cmd.args(["service", "install"]).output().unwrap())
                .await
                .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{state}: {stderr}");
        assert!(
            stderr.contains("the session count is not known"),
            "{stderr}"
        );
        assert_eq!(tools.records(), [MANAGER_CHECK.to_string()], "no stop");
        assert_eq!(
            socket::lock_held(case.data_dir()).ok(),
            Some(true),
            "the holder lock stays held"
        );
        drop(service);
    }
    holder.abort();
}
