//! CLI tests for `service install`, `uninstall`, `start`, `stop`, and
//! `status` with fake `systemctl` and `loginctl` scripts on `PATH`.
//!
//! The fake tools record their calls and answer as each case sets them.
//! A real Service of the harness answers `service_info` where a case
//! needs one. Every case runs on Linux: the manager is systemd.

#![cfg(target_os = "linux")]

mod common;

use assert_cmd::Command;
use common::{FakeTools, ServiceProcess, SilentService, write_identity};
use lptr::service_manager::files::UnitFile;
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
        let path = self.unit_path();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let unit = UnitFile {
            binary: binary.to_path_buf(),
            data_dir: Some(self.data_dir().to_path_buf()),
        };
        fs::write(&path, unit.text()).unwrap();
    }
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
    let entries: Vec<String> = fs::read_dir(unit_path.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, ["lptr.service"], "no temporary file stays");
    let expected = UnitFile {
        binary: lptr_bin(),
        data_dir: Some(case.data_dir().to_path_buf()),
    };
    assert_eq!(fs::read_to_string(&unit_path).unwrap(), expected.text());

    let records = tools.records();
    let reload = record_index(&records, "systemctl --user daemon-reload").expect("daemon-reload");
    let enable =
        record_index(&records, "systemctl --user enable --now lptr.service").expect("enable --now");
    let linger = record_index(&records, "loginctl enable-linger").expect("enable-linger");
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
        serde_json::json!({ "path": null, "version_on_disk": null })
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
/// on disk of that path beside the running version.
///
/// Falsification: drop the `restart` call of the reinstall branch in
/// `Systemd::install`. The restart record assertion goes RED.
#[test]
fn reinstall_rewrites_and_restarts() {
    let case = Case::new();
    let bin_dir = TempDir::new().unwrap();
    let new_bin = bin_dir.path().join("lptr");
    fs::copy(lptr_bin(), &new_bin).unwrap();
    let new_bin = fs::canonicalize(&new_bin).unwrap();
    case.write_unit(Path::new("/old/path/lptr"));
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
    let version = env!("CARGO_PKG_VERSION");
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
fn status_reads_the_version_from_the_unit_binary() {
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
    let running = env!("CARGO_PKG_VERSION");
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
    assert_eq!(json["service"]["version"], running);
}

/// A binary that does not answer `--version` does not hold `service
/// status`. The call ends at its bound. The disk version reads as
/// unknown in the text and as null in the JSON. A fake executable at the
/// unit path writes its pid and then sleeps for 30 seconds. After each
/// status, that process is gone: killed and reaped. A direct call of
/// `version_on_disk` from the test process also leaves no zombie child.
///
/// Falsification: run `--version` with no bound in `version_on_disk`.
/// The status then waits 30 seconds, and the time assertion goes RED.
/// Remove the kill and the reap at the bound in `run_bounded`. The probe
/// then stays alive, and the process assertion goes RED. Remove the reap
/// only. The direct call then leaves a zombie, and the same assertion
/// goes RED.
#[test]
fn status_shows_an_unknown_disk_version_when_the_binary_hangs() {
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
    let running = env!("CARGO_PKG_VERSION");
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
    assert_eq!(json["service"]["version"], running);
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
/// outlive `service status`. Each fake binary at the unit path starts a
/// `sleep 30` that keeps the streams, and records both pids. One fake
/// waits for the sleep. The other prints a version and exits at once.
/// After each status, the disk version reads as unknown. The fake is
/// gone and reaped, and its sleep is no longer alive.
///
/// Falsification: kill only the direct child at the bound in
/// `run_bounded`, with no group kill. The sleep of the waiting fake then
/// stays alive, and the child assertion goes RED. Remove the group kill
/// where the tool ended but a stream stays open. The sleep of the
/// exiting fake then stays alive, and the same assertion goes RED.
#[test]
fn status_stops_the_children_of_a_hung_version_probe() {
    let case = Case::new();
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let bin_dir = TempDir::new().unwrap();
    let running = env!("CARGO_PKG_VERSION");
    let bound = lptr::service_manager::VERSION_PROBE_WAIT + Duration::from_secs(4);
    let fakes = [("waits", "wait\n"), ("exits", "echo 'lptr 9.9.9'\n")];
    for (name, tail) in fakes {
        let fake_bin = bin_dir.path().join(name).join("lptr");
        fs::create_dir_all(fake_bin.parent().unwrap()).unwrap();
        let script =
            format!("#!/bin/sh\necho $$ > \"$0.pid\"\nsleep 30 &\necho $! > \"$0.child\"\n{tail}");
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
        let child_file = PathBuf::from(format!("{}.child", fake_bin.display()));
        let child_pid = take_pid(&child_file);
        let child_alive = wait_until_not_alive(child_pid, Duration::from_secs(1));
        if child_alive {
            // SAFETY: the pid is the sleep of this fake; SIGKILL ends a
            // child that the code under test left alive.
            unsafe {
                libc::kill(child_pid, libc::SIGKILL);
            }
        }
        assert_probe_gone(
            &PathBuf::from(format!("{}.pid", fake_bin.display())),
            &format!("{name}: the status"),
        );
        assert!(
            !child_alive,
            "{name}: the sleep {child_pid} of the probe is not alive after the status"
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

/// A child of the version probe that leaves both output streams does not
/// outlive `service status`. The fake binary at the unit path starts a
/// `sleep 30` with both streams sent to `/dev/null`, and records both
/// pids. The fake then prints a version and exits. The status reads that
/// version before the bound. After the status, the fake is gone and
/// reaped, and its sleep is no longer alive. A direct call of
/// `version_on_disk` from the test process gives the same result.
///
/// Falsification: skip the group kill when the tool exits with both
/// streams read in `run_bounded`. The sleep then stays alive, and the
/// child assertion goes RED.
#[test]
fn status_stops_a_version_probe_child_that_left_the_streams() {
    let case = Case::new();
    let _svc = ServiceProcess::builder(case.data_dir())
        .without_local_discovery()
        .start();
    let bin_dir = TempDir::new().unwrap();
    let fake_bin = bin_dir.path().join("lptr");
    fs::write(
        &fake_bin,
        "#!/bin/sh\necho $$ > \"$0.pid\"\nsleep 30 > /dev/null 2>&1 &\n\
         echo $! > \"$0.child\"\necho 'lptr 9.9.9'\n",
    )
    .unwrap();
    fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();
    case.write_unit(&fake_bin);
    let pid_file = PathBuf::from(format!("{}.pid", fake_bin.display()));
    let child_file = PathBuf::from(format!("{}.child", fake_bin.display()));
    let show = format!(
        "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\n\
         MainPID=4242\nNRestarts=0\nExecMainCode=0\nExecMainStatus=0\n\
         ExecStart={{ path={} ; argv[]={} service run ; ignore_errors=no }}\n",
        fake_bin.display(),
        fake_bin.display()
    );
    let tools = FakeTools::builder().show(&show).write();
    let running = env!("CARGO_PKG_VERSION");

    let started = Instant::now();
    let output = case
        .cmd(&tools, &lptr_bin())
        .args(["service", "status"])
        .output()
        .unwrap();
    let elapsed = started.elapsed();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert_child_stopped(&child_file, "the status");
    assert_probe_gone(&pid_file, "the status");
    assert_eq!(output.status.code(), Some(0), "stdout: {stdout}");
    assert!(
        elapsed < lptr::service_manager::VERSION_PROBE_WAIT,
        "the status does not wait for the version bound: {elapsed:?}"
    );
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

    let version =
        lptr::service_manager::version_on_disk(&lptr::service_manager::ToolRunner, &fake_bin);
    assert_child_stopped(&child_file, "the direct call");
    assert_probe_gone(&pid_file, "the direct call");
    assert_eq!(version.as_deref(), Some("9.9.9"), "the direct call");
}

/// Assert that the child whose pid is in `child_file` is no longer alive
/// within 1 s. The child is then gone, or a zombie of its new parent.
fn assert_child_stopped(child_file: &Path, step: &str) {
    let pid = take_pid(child_file);
    let alive = wait_until_not_alive(pid, Duration::from_secs(1));
    if alive {
        // SAFETY: the pid is the sleep of the fake probe. SIGKILL ends a
        // child that the code under test left alive.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }
    assert!(
        !alive,
        "{step}: the sleep {pid} of the probe is not alive after the call"
    );
}

/// Wait up to `limit` until process `pid` is gone or a zombie. Returns
/// true when the process is still alive at the limit.
fn wait_until_not_alive(pid: i32, limit: Duration) -> bool {
    let until = Instant::now() + limit;
    loop {
        if matches!(process_state(pid), None | Some('Z' | 'X')) {
            return false;
        }
        if Instant::now() >= until {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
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
