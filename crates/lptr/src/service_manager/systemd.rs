//! The systemd user manager: the unit file, `systemctl --user`, and
//! `loginctl`.

use super::files::{HolderServiceUnit, HolderSocketUnit, UnitFile, unit_dir, write_manager_file};
use super::{
    BinaryInfo, HOLDER_SERVICE_UNIT, HOLDER_SOCKET_UNIT, HolderUnitsDetail, HostCondition,
    InstallReport, IoOperation, LastExit, LingerState, Manager, ManagerError, ManagerStatus,
    Preflight, SessionCommand, ToolRunner, UNIT_NAME, current_uid,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The tool that manages the user units.
const SYSTEMCTL: &str = "systemctl";
/// The tool that sets linger.
const LOGINCTL: &str = "loginctl";
/// The state words of a reachable user manager.
const MANAGER_STATES: &[&str] = &["initializing", "starting", "running", "degraded"];
/// The active states under which the manager owns the running Service.
const MANAGED_STATES: &[&str] = &["active", "activating", "reloading"];
/// The bound of the wait for the end of a holder of the old unit form.
const OLD_HOLDER_BOUND: Duration = Duration::from_secs(5);
/// The pause between two tests of the holder lock in that wait.
const OLD_HOLDER_PAUSE: Duration = Duration::from_millis(50);
/// The properties of the status read.
const SHOW_PROPERTIES: &str = "LoadState,UnitFileState,ActiveState,SubState,MainPID,\
NRestarts,ExecMainCode,ExecMainStatus,ExecStart";

/// The systemd user manager of one Service.
///
/// The install writes three units: `lptr.service` for the Service, and
/// `lptr-holder.socket` and `lptr-holder.service` for the session holder.
/// systemd starts the holder at the first connect to its socket, so the
/// holder lives in its own unit. A stop, a restart, and a reinstall of the
/// Service then keep every session.
pub struct Systemd {
    runner: ToolRunner,
    unit: UnitFile,
    holder_socket: HolderSocketUnit,
    holder_service: HolderServiceUnit,
    data_dir: PathBuf,
}

impl Systemd {
    /// The manager for the Service of `data_dir`, started from `binary`.
    ///
    /// The unit names the data directory unless it is the HOME-based
    /// default. The user manager carries no variable of the install
    /// shell, so a directory under `XDG_DATA_HOME` counts as custom.
    ///
    /// The holder units name the absolute data directory always, also the
    /// default one.
    pub fn new(binary: PathBuf, data_dir: &Path) -> Self {
        let absolute = std::path::absolute(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
        Self {
            runner: ToolRunner,
            unit: UnitFile {
                binary: binary.clone(),
                data_dir: super::custom_data_dir(data_dir),
            },
            holder_socket: HolderSocketUnit {
                data_dir: absolute.clone(),
            },
            holder_service: HolderServiceUnit {
                binary,
                data_dir: absolute,
            },
            data_dir: data_dir.to_path_buf(),
        }
    }

    /// The path of the unit file.
    fn unit_path(&self) -> Result<PathBuf, ManagerError> {
        let dir = unit_dir().ok_or(ManagerError::NoHome)?;
        Ok(dir.join(UNIT_NAME))
    }

    /// The path of one holder unit, beside the unit file.
    fn holder_unit_path(&self, name: &str) -> Result<PathBuf, ManagerError> {
        let dir = unit_dir().ok_or(ManagerError::NoHome)?;
        Ok(dir.join(name))
    }

    /// Report whether the host has the holder units.
    ///
    /// The old unit form has `lptr.service` and no `lptr-holder.socket`.
    /// Its holder lives in the control group of `lptr.service`, or it runs
    /// apart from any unit.
    fn has_holder_units(&self) -> bool {
        self.holder_unit_path(HOLDER_SOCKET_UNIT)
            .is_ok_and(|path| path.is_file())
    }

    /// End a holder of the old unit form, and remove a stale socket file.
    ///
    /// The install calls this only when the socket unit file is absent
    /// before the write. A held lock then names such a holder. The call
    /// sends SIGTERM to the process ID of the peer of the holder socket.
    /// That ID must be greater than 1 (see
    /// [`lptr_cap_terminal::holder::activation::signal_target`]). Before
    /// the signal it asks the user manager for the state of the socket
    /// unit. An active socket unit gets no signal. It then waits up to
    /// [`OLD_HOLDER_BOUND`] for the free lock. A lock that stays held
    /// fails with the detail `holder_lock`, and nothing changes in the
    /// unit folder. With the free lock, the call removes a stale
    /// `holder.sock`, so systemd binds a clean path.
    fn end_old_holder(&self) -> Result<(), ManagerError> {
        use lptr_cap_terminal::holder::socket;
        let held = || super::holder_lock_held(&self.data_dir);
        if held() {
            // An active socket unit means that systemd is the peer of the
            // socket. A signal to that peer would reach the manager, so
            // the move sends none.
            let manager_peer = self.unit_active(HOLDER_SOCKET_UNIT)?;
            if !manager_peer && let Some(pid) = old_holder_pid(&self.data_dir) {
                // SAFETY: `kill` only sends a signal and touches no memory.
                // The pid is the peer of the holder socket, and the peer
                // check found the user of this process.
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
            }
            let deadline = Instant::now() + OLD_HOLDER_BOUND;
            while held() {
                if Instant::now() >= deadline {
                    return Err(ManagerError::HolderUnits {
                        detail: HolderUnitsDetail::HolderLock,
                    });
                }
                std::thread::sleep(OLD_HOLDER_PAUSE);
            }
        }
        let path = socket::socket_path(&self.data_dir);
        match fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(ManagerError::Io {
                operation: IoOperation::RemoveFile(path),
                source,
            }),
        }
    }

    /// Report whether the user unit `unit` is active, from `systemctl
    /// --user is-active`.
    ///
    /// The words `inactive` and `failed` mean not active. Every other
    /// answer counts as active, such as `activating`. systemd refuses the
    /// start of the socket unit while its service is in those states too.
    fn unit_active(&self, unit: &str) -> Result<bool, ManagerError> {
        let output = self
            .runner
            .run(SYSTEMCTL, &["--user", "is-active", unit])?
            .ok_or(ManagerError::NoUserManager(HostCondition::NoSystemctl))?;
        Ok(!matches!(output.stdout.trim(), "inactive" | "failed"))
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

    /// Run `loginctl --no-ask-password enable-linger` and read the
    /// result back.
    ///
    /// Without the option, `loginctl` starts a text password agent when
    /// the process has a controlling terminal. The agent then waits for
    /// a password that the install never sends.
    fn enable_linger(&self) -> Result<LingerState, ManagerError> {
        // The refusal of polkit is the expected failure here. The tool
        // exit code says nothing about the state; the readback does.
        let _ = self
            .runner
            .run(LOGINCTL, &["--no-ask-password", "enable-linger"])?;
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
    fn name(&self) -> &'static str {
        UNIT_NAME
    }

    fn file_text(&self) -> String {
        self.unit.text()
    }

    fn file_path(&self) -> Result<PathBuf, ManagerError> {
        self.unit_path()
    }

    fn install_files(&self) -> Result<Vec<(PathBuf, String)>, ManagerError> {
        Ok(vec![
            (self.unit_path()?, self.unit.text()),
            (
                self.holder_unit_path(HOLDER_SOCKET_UNIT)?,
                self.holder_socket.text()?,
            ),
            (
                self.holder_unit_path(HOLDER_SERVICE_UNIT)?,
                self.holder_service.text(),
            ),
        ])
    }

    fn preflight(&self) -> Result<Preflight, ManagerError> {
        self.check_manager()?;
        let path = self.unit_path()?;
        let installed = path.is_file();
        Ok(Preflight { path, installed })
    }

    fn ends_sessions(&self, command: SessionCommand) -> bool {
        match command {
            // The stop of `lptr-holder.service` ends the holder. The unit
            // sets no `KillMode=`, so the default `control-group` kills
            // every process of the holder unit.
            SessionCommand::Uninstall => true,
            // Under the holder units the holder lives in its own unit. In
            // the old form it lives in the control group of
            // `lptr.service`. An install of the new form then ends it.
            SessionCommand::Install | SessionCommand::Stop | SessionCommand::Restart => {
                !self.has_holder_units()
            }
        }
    }

    fn install(&self, preflight: &Preflight, force: bool) -> Result<InstallReport, ManagerError> {
        self.refuse_foreground_service()?;
        let path = preflight.path().to_path_buf();
        let reinstalled = preflight.is_installed();
        // A socket path that does not fit fails before any change.
        let socket_text = self.holder_socket.text()?;
        let socket_path = self.holder_unit_path(HOLDER_SOCKET_UNIT)?;
        let service_path = self.holder_unit_path(HOLDER_SERVICE_UNIT)?;
        // The move from the old unit form runs only when the socket unit
        // file is absent before the write. The caller ran the sessions
        // guard, or the lock test when no Service answered. The old holder
        // ends, so systemd binds a clean path.
        let migrated = !socket_path.is_file();
        // A changed socket unit applies its new text at its restart.
        let socket_changed = !migrated
            && fs::read_to_string(&socket_path).ok().as_deref() != Some(socket_text.as_str());
        // systemd refuses to start a socket unit while its service is
        // active. A running holder thus keeps the old socket unit, unless
        // `force` ends the holder first.
        let holder_active = socket_changed && self.unit_active(HOLDER_SERVICE_UNIT)?;
        let keep_socket = holder_active && !force;
        if migrated {
            if reinstalled {
                self.runner
                    .run_ok(SYSTEMCTL, &["--user", "stop", UNIT_NAME])?;
            }
            self.end_old_holder()?;
        }
        write_manager_file(&path, &self.unit.text())?;
        if !keep_socket {
            write_manager_file(&socket_path, &socket_text)?;
        }
        write_manager_file(&service_path, &self.holder_service.text())?;
        self.runner
            .run_ok(SYSTEMCTL, &["--user", "daemon-reload"])?;
        // The socket unit stops first, so no connect starts a holder in
        // the gap. The stop of the service then ends the holder and its
        // sessions. Both stops come before any start of the socket unit:
        // systemd refuses that start while the service is active.
        let socket_stopped = socket_changed && holder_active && !keep_socket;
        if socket_stopped {
            self.runner
                .run_ok(SYSTEMCTL, &["--user", "stop", HOLDER_SOCKET_UNIT])?;
        }
        // The socket unit starts here, after a forced stop too.
        let started = if socket_stopped {
            self.runner
                .run_ok(SYSTEMCTL, &["--user", "stop", HOLDER_SERVICE_UNIT])
                .map(drop)
        } else {
            Ok(())
        }
        .and_then(|()| {
            self.runner
                .run_ok(
                    SYSTEMCTL,
                    &["--user", "enable", "--now", HOLDER_SOCKET_UNIT],
                )
                .map(drop)
        });
        if let Err(first) = started {
            // A stopped socket unit takes one start try, so a connect can
            // start a holder again. The error names a failed try too.
            if !socket_stopped {
                return Err(first);
            }
            return Err(
                match self
                    .runner
                    .run_ok(SYSTEMCTL, &["--user", "start", HOLDER_SOCKET_UNIT])
                {
                    Ok(_) => first,
                    Err(start) => ManagerError::SocketNotStarted {
                        first: Box::new(first),
                        start: Box::new(start),
                    },
                },
            );
        }
        if socket_changed && !holder_active {
            self.runner
                .run_ok(SYSTEMCTL, &["--user", "restart", HOLDER_SOCKET_UNIT])?;
        }
        self.runner
            .run_ok(SYSTEMCTL, &["--user", "enable", "--now", UNIT_NAME])?;
        // A reinstall restarts the Service and keeps `lptr-holder.service`
        // as it runs. After a move from the old form, the stopped Service
        // started once at the enable call above.
        if reinstalled && !migrated {
            self.runner
                .run_ok(SYSTEMCTL, &["--user", "restart", UNIT_NAME])?;
        }
        let linger = self.enable_linger()?;
        Ok(InstallReport {
            path,
            reinstalled,
            linger: Some(linger),
            holder_socket_kept: keep_socket,
        })
    }

    fn uninstall(&self, preflight: &Preflight) -> Result<(), ManagerError> {
        let path = preflight.require_installed()?;
        let holder_paths = [
            self.holder_unit_path(HOLDER_SOCKET_UNIT)?,
            self.holder_unit_path(HOLDER_SERVICE_UNIT)?,
        ];
        if self.has_holder_units() {
            self.runner.run_ok(
                SYSTEMCTL,
                &["--user", "disable", "--now", UNIT_NAME, HOLDER_SOCKET_UNIT],
            )?;
            // The stop ends the holder and its sessions: the default
            // `KillMode=control-group` kills every process of the unit.
            self.runner
                .run_ok(SYSTEMCTL, &["--user", "stop", HOLDER_SERVICE_UNIT])?;
        } else {
            // The old form has no holder unit for systemctl to name.
            self.runner
                .run_ok(SYSTEMCTL, &["--user", "disable", "--now", UNIT_NAME])?;
        }
        fs::remove_file(path).map_err(|source| ManagerError::Io {
            operation: IoOperation::RemoveFile(path.to_path_buf()),
            source,
        })?;
        for holder_path in holder_paths {
            match fs::remove_file(&holder_path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => {
                    return Err(ManagerError::Io {
                        operation: IoOperation::RemoveFile(holder_path),
                        source,
                    });
                }
            }
        }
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
        status.binary = exec_start_path(get("ExecStart")).map(BinaryInfo::read);
        Ok(status)
    }
}

/// The process ID of the peer of the holder socket of `data_dir`, when
/// the move may signal it.
///
/// The move asks only when the socket unit file is absent before the
/// write. The call connects and reads the credentials of the kernel. It
/// sends no byte. A peer of another user gives nothing, so the install
/// never signals a process of another user. A missing socket gives
/// nothing. The answer passes
/// [`lptr_cap_terminal::holder::activation::signal_target`].
fn old_holder_pid(data_dir: &Path) -> Option<i32> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    let pid = runtime.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(2),
            lptr_cap_terminal::client::socket_peer_pid(data_dir),
        )
        .await
        .ok()?
        .ok()
        .flatten()
    });
    runtime.shutdown_background();
    lptr_cap_terminal::holder::activation::signal_target(pid)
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
