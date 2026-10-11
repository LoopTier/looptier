//! The systemd user manager: the unit file, `systemctl --user`, and
//! `loginctl`.

use super::files::{UnitFile, unit_dir};
use super::{
    BinaryInfo, HostCondition, InstallReport, IoOperation, LastExit, LingerState, Manager,
    ManagerError, ManagerStatus, Preflight, ToolRunner, UNIT_NAME,
};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The tool that manages the user units.
const SYSTEMCTL: &str = "systemctl";
/// The tool that sets linger.
const LOGINCTL: &str = "loginctl";
/// The state words of a reachable user manager.
const MANAGER_STATES: &[&str] = &["initializing", "starting", "running", "degraded"];
/// The active states under which the manager owns the running Service.
const MANAGED_STATES: &[&str] = &["active", "activating", "reloading"];
/// The properties of the status read.
const SHOW_PROPERTIES: &str = "LoadState,UnitFileState,ActiveState,SubState,MainPID,\
NRestarts,ExecMainCode,ExecMainStatus,ExecStart";

/// The systemd user manager of one Service.
pub struct Systemd {
    runner: ToolRunner,
    unit: UnitFile,
    data_dir: PathBuf,
}

impl Systemd {
    /// The manager for the Service of `data_dir`, started from `binary`.
    ///
    /// The unit names the data directory unless it is the HOME-based
    /// default. The user manager carries no variable of the install
    /// shell, so a directory under `XDG_DATA_HOME` counts as custom.
    pub fn new(binary: PathBuf, data_dir: &Path) -> Self {
        let default = super::default_data_dir();
        let custom = default.as_deref() != Some(data_dir);
        Self {
            runner: ToolRunner,
            unit: UnitFile {
                binary,
                data_dir: custom.then(|| data_dir.to_path_buf()),
            },
            data_dir: data_dir.to_path_buf(),
        }
    }

    /// The path of the unit file.
    fn unit_path(&self) -> Result<PathBuf, ManagerError> {
        let dir = unit_dir().ok_or(ManagerError::NoHome)?;
        Ok(dir.join(UNIT_NAME))
    }

    /// The manager check: `XDG_RUNTIME_DIR`, then `is-system-running`.
    ///
    /// The exit code of `is-system-running` is 0 only for `running`;
    /// the state word on stdout decides.
    fn check_manager(&self) -> Result<(), ManagerError> {
        match std::env::var_os("XDG_RUNTIME_DIR") {
            Some(dir) if !dir.is_empty() => {}
            _ => return Err(ManagerError::NoRuntimeDir),
        }
        let output = self
            .runner
            .run(SYSTEMCTL, &["--user", "is-system-running"])?
            .ok_or(ManagerError::NoUserManager(HostCondition::NoSystemctl))?;
        let state = output.stdout.trim().to_string();
        if MANAGER_STATES.contains(&state.as_str()) {
            Ok(())
        } else {
            Err(ManagerError::NoUserManager(HostCondition::ManagerState(
                state,
            )))
        }
    }

    /// A Service that answers while the unit is not active runs outside
    /// the manager. A managed start would then fail on the lock.
    fn refuse_foreground_service(&self) -> Result<(), ManagerError> {
        if super::probe_service(&self.data_dir).is_none() {
            return Ok(());
        }
        let properties = self.show(&["ActiveState"])?;
        let active = properties.get("ActiveState").map(String::as_str);
        if active.is_some_and(|state| MANAGED_STATES.contains(&state)) {
            Ok(())
        } else {
            Err(ManagerError::ForegroundService)
        }
    }

    /// `systemctl --user show -p <properties> lptr.service` as a map.
    fn show(&self, properties: &[&str]) -> Result<Properties, ManagerError> {
        let list = properties.join(",");
        let output = self
            .runner
            .run_ok(SYSTEMCTL, &["--user", "show", "-p", &list, UNIT_NAME])?;
        Ok(parse_properties(&output.stdout))
    }

    /// Run `loginctl enable-linger` and read the result back.
    fn enable_linger(&self) -> Result<LingerState, ManagerError> {
        // The refusal of polkit is the expected failure here. The tool
        // exit code says nothing about the state; the readback does.
        let _ = self.runner.run(LOGINCTL, &["enable-linger"])?;
        let uid = current_uid().to_string();
        let linger = self
            .runner
            .run(LOGINCTL, &["show-user", &uid, "-p", "Linger"])?
            .filter(|output| output.ok())
            .map(|output| parse_properties(&output.stdout))
            .and_then(|properties| properties.get("Linger").cloned());
        if linger.as_deref() == Some("yes") {
            Ok(LingerState::Enabled)
        } else {
            Ok(LingerState::Refused {
                user: current_user_name(),
            })
        }
    }
}

impl Manager for Systemd {
    fn file_text(&self) -> String {
        self.unit.text()
    }

    fn preflight(&self) -> Result<Preflight, ManagerError> {
        self.check_manager()?;
        let path = self.unit_path()?;
        let installed = path.is_file();
        Ok(Preflight { path, installed })
    }

    fn ends_terminal_sessions(&self) -> bool {
        // The unit sets no `KillMode=`. The default `control-group`
        // kills every process of the unit at a stop, the holder too.
        true
    }

    fn install(&self, preflight: &Preflight) -> Result<InstallReport, ManagerError> {
        self.refuse_foreground_service()?;
        let path = preflight.path().to_path_buf();
        let reinstalled = preflight.is_installed();
        write_unit(&path, &self.unit.text())?;
        self.runner
            .run_ok(SYSTEMCTL, &["--user", "daemon-reload"])?;
        self.runner
            .run_ok(SYSTEMCTL, &["--user", "enable", "--now", UNIT_NAME])?;
        if reinstalled {
            self.runner
                .run_ok(SYSTEMCTL, &["--user", "restart", UNIT_NAME])?;
        }
        let linger = self.enable_linger()?;
        Ok(InstallReport {
            path,
            reinstalled,
            linger: Some(linger),
        })
    }

    fn uninstall(&self, preflight: &Preflight) -> Result<(), ManagerError> {
        let path = preflight.require_installed()?;
        self.runner
            .run_ok(SYSTEMCTL, &["--user", "disable", "--now", UNIT_NAME])?;
        fs::remove_file(path).map_err(|source| ManagerError::Io {
            operation: IoOperation::RemoveFile(path.to_path_buf()),
            source,
        })?;
        self.runner
            .run_ok(SYSTEMCTL, &["--user", "daemon-reload"])?;
        Ok(())
    }

    fn start(&self, preflight: &Preflight) -> Result<(), ManagerError> {
        preflight.require_installed()?;
        self.refuse_foreground_service()?;
        self.runner
            .run_ok(SYSTEMCTL, &["--user", "enable", "--now", UNIT_NAME])?;
        Ok(())
    }

    fn stop(&self, preflight: &Preflight) -> Result<(), ManagerError> {
        preflight.require_installed()?;
        self.runner
            .run_ok(SYSTEMCTL, &["--user", "disable", "--now", UNIT_NAME])?;
        Ok(())
    }

    fn restart(&self, preflight: &Preflight) -> Result<(), ManagerError> {
        preflight.require_installed()?;
        self.runner
            .run_ok(SYSTEMCTL, &["--user", "enable", UNIT_NAME])?;
        self.runner
            .run_ok(SYSTEMCTL, &["--user", "restart", UNIT_NAME])?;
        Ok(())
    }

    fn status(&self) -> Result<ManagerStatus, ManagerError> {
        self.check_manager()?;
        let installed = self.unit_path()?.is_file();
        let mut status = ManagerStatus {
            kind: "systemd",
            name: UNIT_NAME.to_string(),
            installed,
            enabled: None,
            active_state: None,
            sub_state: None,
            pid: None,
            restarts: None,
            last_exit: None,
            binary: None,
        };
        if !installed {
            return Ok(status);
        }
        let properties = self.show(&[SHOW_PROPERTIES])?;
        let get = |key: &str| properties.get(key).map(String::as_str).unwrap_or("");
        status.enabled = match get("UnitFileState") {
            "enabled" | "enabled-runtime" | "static" | "alias" => Some(true),
            "" => None,
            _ => Some(false),
        };
        status.active_state = non_empty(get("ActiveState"));
        status.sub_state = non_empty(get("SubState"));
        status.pid = get("MainPID").parse::<u32>().ok().filter(|pid| *pid != 0);
        status.restarts = get("NRestarts").parse::<u64>().ok();
        status.last_exit = parse_last_exit(get("ExecMainCode"), get("ExecMainStatus"));
        status.binary = exec_start_path(get("ExecStart")).map(|path| BinaryInfo {
            version_on_disk: super::version_on_disk(&self.runner, &path),
            path,
        });
        Ok(status)
    }
}

/// The property map of one `show` output.
type Properties = std::collections::HashMap<String, String>;

/// Parse `Key=value` lines into a map.
fn parse_properties(text: &str) -> Properties {
    text.lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
        .collect()
}

/// A property value, or `None` when it is empty.
fn non_empty(value: &str) -> Option<String> {
    (!value.is_empty()).then(|| value.to_string())
}

/// The last exit from `ExecMainCode` and `ExecMainStatus`.
///
/// `systemctl show` prints the code as a number. 0 means no exit yet.
/// 1 means an exit, 2 a signal, and 3 a signal with a core dump. The
/// words `exited`, `killed`, and `dumped` are accepted as well.
fn parse_last_exit(code: &str, status: &str) -> Option<LastExit> {
    let status: i32 = status.parse().ok()?;
    match code {
        "1" | "exited" => Some(LastExit::Code(status)),
        "2" | "3" | "killed" | "dumped" => Some(LastExit::Signal(status)),
        _ => None,
    }
}

/// The `path=` field of an `ExecStart` property.
///
/// The property reads `{ path=/abs/lptr ; argv[]=... ; ... }`.
fn exec_start_path(value: &str) -> Option<PathBuf> {
    let start = value.find("path=")? + "path=".len();
    let rest = &value[start..];
    let end = rest.find(" ;").unwrap_or(rest.len());
    let path = rest[..end].trim();
    (!path.is_empty()).then(|| PathBuf::from(path))
}

/// Write the unit file with mode 0644 under the home of the user.
///
/// The text goes to a temporary file in the same folder, private at
/// first. The mode is set, then the rename replaces the unit in one
/// step. The manager never reads a half-written unit.
fn write_unit(path: &Path, text: &str) -> Result<(), ManagerError> {
    let dir = path.parent().ok_or_else(|| ManagerError::Io {
        operation: IoOperation::WriteFile(path.to_path_buf()),
        source: std::io::Error::other("the unit path has no folder"),
    })?;
    fs::create_dir_all(dir).map_err(|source| ManagerError::Io {
        operation: IoOperation::CreateFolder(dir.to_path_buf()),
        source,
    })?;
    let temp = temp_unit_path(dir);
    // A killed install can leave a temporary file of a recycled pid.
    // The open below creates a new file only, so remove such a file.
    match fs::remove_file(&temp) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(ManagerError::Io {
                operation: IoOperation::RemoveFile(temp),
                source,
            });
        }
    }
    let result = write_temp_unit(&temp, text).and_then(|()| {
        fs::rename(&temp, path).map_err(|source| ManagerError::Io {
            operation: IoOperation::WriteFile(path.to_path_buf()),
            source,
        })
    });
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// The temporary file of one unit write in `dir`. The name carries the
/// pid, so two installs at one time never share it.
fn temp_unit_path(dir: &Path) -> PathBuf {
    dir.join(format!(".{UNIT_NAME}.{}.tmp", std::process::id()))
}

/// Write the text of the unit to the temporary file and set mode 0644.
fn write_temp_unit(temp: &Path, text: &str) -> Result<(), ManagerError> {
    let io_error = |source| ManagerError::Io {
        operation: IoOperation::WriteFile(temp.to_path_buf()),
        source,
    };
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(temp)
        .map_err(io_error)?;
    file.write_all(text.as_bytes()).map_err(io_error)?;
    file.sync_all().map_err(io_error)?;
    file.set_permissions(fs::Permissions::from_mode(0o644))
        .map_err(io_error)
}

/// The uid of the caller.
fn current_uid() -> u32 {
    // SAFETY: `getuid` reads one value of the process and never fails.
    unsafe { libc::getuid() }
}

/// The user name of the caller for the manual linger command.
///
/// `USER`, then `LOGNAME`, then the uid as a number; `loginctl` accepts
/// each form.
fn current_user_name() -> String {
    ["USER", "LOGNAME"]
        .iter()
        .filter_map(|key| std::env::var(key).ok())
        .find(|name| !name.is_empty())
        .unwrap_or_else(|| current_uid().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The last exit reads the numeric and the word forms of the code.
    #[test]
    fn last_exit_reads_both_code_forms() {
        assert_eq!(parse_last_exit("0", "0"), None);
        assert_eq!(parse_last_exit("1", "1"), Some(LastExit::Code(1)));
        assert_eq!(parse_last_exit("exited", "3"), Some(LastExit::Code(3)));
        assert_eq!(parse_last_exit("2", "9"), Some(LastExit::Signal(9)));
        assert_eq!(parse_last_exit("killed", "15"), Some(LastExit::Signal(15)));
        assert_eq!(parse_last_exit("", ""), None);
    }

    /// A temporary file that a killed install left under the pid of this
    /// process does not block the write. The unit gets the new text with
    /// mode 0644, and no temporary file stays.
    ///
    /// Falsification: drop the removal of the leftover file in
    /// `write_unit`. The open with `create_new` then fails and the first
    /// assertion goes RED.
    #[test]
    fn a_leftover_temporary_unit_is_replaced() {
        let dir = tempfile::TempDir::new().expect("a unit folder");
        let path = dir.path().join(UNIT_NAME);
        let temp = temp_unit_path(dir.path());
        fs::write(&temp, "stale").expect("a leftover temporary file");

        let result = write_unit(&path, "[Unit]\n");
        assert!(result.is_ok(), "the write passes: {result:?}");
        assert_eq!(fs::read_to_string(&path).ok().as_deref(), Some("[Unit]\n"));
        let mode = fs::metadata(&path).map(|meta| meta.permissions().mode() & 0o777);
        assert_eq!(mode.ok(), Some(0o644));
        assert!(!temp.exists(), "no temporary file stays");
    }

    /// The binary path comes from the `path=` field of `ExecStart`.
    #[test]
    fn exec_start_path_reads_the_path_field() {
        let value = "{ path=/usr/local/bin/lptr ; argv[]=/usr/local/bin/lptr service run ; \
                     ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; \
                     code=(null) ; status=0/0 }";
        assert_eq!(
            exec_start_path(value),
            Some(PathBuf::from("/usr/local/bin/lptr"))
        );
        assert_eq!(exec_start_path(""), None);
    }
}
