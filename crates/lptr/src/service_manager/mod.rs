//! The service manager of the platform: install, control, and read the
//! managed Service.
//!
//! The CLI owns this work. Each platform has one [`Manager`] that builds
//! command lines for its tool and runs them through [`ToolRunner`]. The
//! runner finds the tool on `PATH`. A test puts fake scripts first on
//! `PATH` and reads what they record. On Linux the manager is the systemd
//! user manager ([`systemd`]). The macOS manager comes in a later phase.

use lptr_ipc::{ProcessListParams, ProcessListResult, ServiceInfoResult};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use thiserror::Error;

pub mod files;
#[cfg(target_os = "linux")]
pub mod systemd;

/// The name of the managed unit on Linux.
pub const UNIT_NAME: &str = "lptr.service";

/// The bound for the first `service_info` answer after a managed start.
pub const START_WAIT: Duration = Duration::from_secs(15);

/// The bound for one `service_info` probe of a Service that may run.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// A failure of the manager work.
#[derive(Debug, Error)]
pub enum ManagerError {
    /// `XDG_RUNTIME_DIR` is unset or empty, so no user manager is reachable.
    #[error("XDG_RUNTIME_DIR is not set")]
    NoRuntimeDir,
    /// The host has no systemd user manager. The value names the condition.
    #[error("no user manager: {0:?}")]
    NoUserManager(HostCondition),
    /// A Service runs outside the manager.
    #[error("a service runs outside the manager")]
    ForegroundService,
    /// No unit file or plist exists.
    #[error("the service is not installed")]
    NotInstalled,
    /// Terminal sessions are open and the command would end them.
    #[error("{count} terminal sessions are open")]
    SessionsOpen {
        /// The number of open terminal sessions of this Point.
        count: usize,
    },
    /// A manager tool exited with an error.
    #[error("{tool} exited with code {code}")]
    ManagerFailed {
        /// The tool name.
        tool: String,
        /// The exit code of the tool, or -1 when a signal ended it.
        code: i32,
        /// The last line that the tool wrote on stderr, when it wrote one.
        detail: Option<String>,
    },
    /// The platform has no manager implementation yet.
    #[error("the service manager of this platform is not supported")]
    Unsupported,
    /// A file or process error with its context.
    #[error("{context}: {source}")]
    Io {
        /// What the call did.
        context: String,
        /// The error of the operating system.
        #[source]
        source: std::io::Error,
    },
}

/// The host condition that a `no_user_manager` refusal names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostCondition {
    /// `systemctl` is not on `PATH`.
    NoSystemctl,
    /// `systemctl --user is-system-running` printed this word, or nothing.
    ManagerState(String),
}

/// The error code of a failure, as the specification names it.
impl ManagerError {
    /// The stable code of this failure.
    pub fn code(&self) -> &'static str {
        match self {
            ManagerError::NoRuntimeDir => "no_runtime_dir",
            ManagerError::NoUserManager(_) => "no_user_manager",
            ManagerError::ForegroundService => "foreground_service",
            ManagerError::NotInstalled => "not_installed",
            ManagerError::SessionsOpen { .. } => "sessions_open",
            ManagerError::ManagerFailed { .. } => "manager_failed",
            ManagerError::Unsupported => "unsupported",
            ManagerError::Io { .. } => "io",
        }
    }
}

/// The output of one tool run.
#[derive(Debug)]
pub struct ToolOutput {
    /// The exit code, or -1 when a signal ended the tool.
    pub code: i32,
    /// The standard output as text.
    pub stdout: String,
    /// The standard error as text.
    pub stderr: String,
}

impl ToolOutput {
    /// True when the tool exited with code 0.
    pub fn ok(&self) -> bool {
        self.code == 0
    }

    /// The last line of stderr that is not blank, for a failure message.
    pub fn last_stderr_line(&self) -> Option<String> {
        self.stderr
            .lines()
            .map(str::trim)
            .rfind(|line| !line.is_empty())
            .map(str::to_string)
    }
}

/// Runs one platform tool found on `PATH`.
#[derive(Debug, Default, Clone)]
pub struct ToolRunner;

impl ToolRunner {
    /// Run `tool` with `args`, with stdin closed and both streams read.
    ///
    /// `Ok(None)` means the tool is not on `PATH`. A tool that exits
    /// with an error gives `Ok(Some(output))` with its code; the caller
    /// decides whether that is a failure.
    pub fn run(&self, tool: &str, args: &[&str]) -> Result<Option<ToolOutput>, ManagerError> {
        let result = Command::new(tool)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();
        let output = match result {
            Ok(output) => output,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(ManagerError::Io {
                    context: format!("run {tool}"),
                    source: error,
                });
            }
        };
        Ok(Some(ToolOutput {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }))
    }

    /// Run the manager tool `tool` and fail on an error exit.
    ///
    /// An error exit is `manager_failed` with the code and the last
    /// stderr line of the tool. A missing tool is `no_user_manager`:
    /// the host has no manager to talk to.
    pub fn run_ok(&self, tool: &str, args: &[&str]) -> Result<ToolOutput, ManagerError> {
        match self.run(tool, args)? {
            Some(output) if output.ok() => Ok(output),
            Some(output) => Err(ManagerError::ManagerFailed {
                tool: tool.to_string(),
                code: output.code,
                detail: output.last_stderr_line(),
            }),
            None => Err(ManagerError::NoUserManager(HostCondition::NoSystemctl)),
        }
    }
}

/// The last exit of the managed Service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LastExit {
    /// The Service exited with this code.
    Code(i32),
    /// A signal with this number ended the Service.
    Signal(i32),
}

/// The binary that the manager starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinaryInfo {
    /// The path from the unit file or the plist.
    pub path: PathBuf,
    /// The version that `<path> --version` prints, without the name.
    pub version_on_disk: Option<String>,
}

/// The state of the managed Service as the manager reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagerStatus {
    /// The manager kind: `systemd` or `launchd`.
    pub kind: &'static str,
    /// The unit or label name.
    pub name: String,
    /// True when the unit file or the plist exists.
    pub installed: bool,
    /// True when the manager starts the Service at boot or login.
    pub enabled: Option<bool>,
    /// The active state word of the manager.
    pub active_state: Option<String>,
    /// The sub state word of the manager.
    pub sub_state: Option<String>,
    /// The main pid, when the Service runs.
    pub pid: Option<u32>,
    /// The restart count of the manager, when it keeps one.
    pub restarts: Option<u64>,
    /// The last exit, when the Service ran before.
    pub last_exit: Option<LastExit>,
    /// The binary of the unit file or the plist.
    pub binary: Option<BinaryInfo>,
}

/// The linger state after an install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LingerState {
    /// The user manager stays alive after the last logout.
    Enabled,
    /// The host refused self-linger. The value names the user for the
    /// manual command.
    Refused {
        /// The user name of the caller.
        user: String,
    },
}

/// The result of one install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallReport {
    /// The unit file or the plist.
    pub path: PathBuf,
    /// True when the file existed before and the Service restarted.
    pub reinstalled: bool,
    /// The linger state on Linux. macOS has no linger.
    pub linger: Option<LingerState>,
}

/// One service manager of a platform.
pub trait Manager {
    /// The text of the unit file or the plist for this host.
    fn file_text(&self) -> String;
    /// True when the unit file or the plist exists.
    fn is_installed(&self) -> bool;
    /// True when a stop, a restart, or an uninstall under this manager
    /// ends the session holder and its terminal sessions.
    ///
    /// The systemd unit kills its whole control group at a stop. A
    /// LaunchAgent with `AbandonProcessGroup` leaves the holder alive.
    fn ends_terminal_sessions(&self) -> bool;
    /// Write the file, register it, enable the start at boot, and start.
    fn install(&self) -> Result<InstallReport, ManagerError>;
    /// Stop, disable, and remove the file. The data stays.
    fn uninstall(&self) -> Result<(), ManagerError>;
    /// Enable and start.
    fn start(&self) -> Result<(), ManagerError>;
    /// Stop and disable, so the Service stays down through a reboot.
    fn stop(&self) -> Result<(), ManagerError>;
    /// Enable and restart.
    fn restart(&self) -> Result<(), ManagerError>;
    /// Read the state of the managed Service.
    fn status(&self) -> Result<ManagerStatus, ManagerError>;
}

/// The manager of this platform for the Service of `data_dir`.
///
/// `binary` is the running binary; the manager starts that path.
#[cfg(target_os = "linux")]
pub fn platform_manager(
    binary: PathBuf,
    data_dir: &Path,
) -> Result<Box<dyn Manager>, ManagerError> {
    Ok(Box::new(systemd::Systemd::new(binary, data_dir)))
}

/// The manager of this platform for the Service of `data_dir`.
///
/// This platform has no manager yet.
#[cfg(not(target_os = "linux"))]
pub fn platform_manager(
    _binary: PathBuf,
    _data_dir: &Path,
) -> Result<Box<dyn Manager>, ManagerError> {
    Err(ManagerError::Unsupported)
}

/// The absolute path of the running binary.
pub fn current_binary() -> Result<PathBuf, ManagerError> {
    std::env::current_exe().map_err(|source| ManagerError::Io {
        context: "read the path of the running binary".to_string(),
        source,
    })
}

/// The version that `<binary> --version` prints, without the program
/// name. `None` when the binary does not answer.
pub fn version_on_disk(runner: &ToolRunner, binary: &Path) -> Option<String> {
    let output = runner
        .run(&binary.to_string_lossy(), &["--version"])
        .ok()
        .flatten()?;
    if !output.ok() {
        return None;
    }
    let line = output.stdout.lines().next()?.trim();
    let version = line.strip_prefix("lptr ").unwrap_or(line);
    (!version.is_empty()).then(|| version.to_string())
}

/// One `service_info` probe of the Service of `data_dir`.
///
/// `None` means no Service answered within [`PROBE_TIMEOUT`]. The call
/// runs on a runtime of its own, because the manager work is blocking.
pub fn probe_service(data_dir: &Path) -> Option<ServiceInfoResult> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    let answer = runtime.block_on(async {
        let call = crate::client::call_simple(data_dir, lptr_ipc::CMD_SERVICE_INFO);
        match tokio::time::timeout(PROBE_TIMEOUT, call).await {
            Ok(Ok(Some(body))) => lptr_ipc::decode_body::<ServiceInfoResult>(&body).ok(),
            _ => None,
        }
    });
    runtime.shutdown_background();
    answer
}

/// The number of open terminal sessions of the Point of `data_dir`.
///
/// The count comes from the holder mirror of the Service, read with
/// `process_list` for the kind `terminal`. A named session is one row
/// without a `session` field. The hidden session of an ephemeral exec
/// child is such a row as well. The count takes those rows. An exec
/// child inside a named session carries that session and is left out. A Service that
/// gives no answer within [`PROBE_TIMEOUT`] means no sessions.
pub fn terminal_session_count(data_dir: &Path) -> usize {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => return 0,
    };
    let count = runtime.block_on(async {
        let params = lptr_ipc::encode_body(&ProcessListParams {
            kind: Some("terminal".to_string()),
        })
        .unwrap_or_default();
        let call = crate::client::call_with_params(data_dir, lptr_ipc::CMD_PROCESS_LIST, &params);
        match tokio::time::timeout(PROBE_TIMEOUT, call).await {
            Ok(Ok(Some(body))) => lptr_ipc::decode_body::<ProcessListResult>(&body)
                .map(|list| {
                    list.processes
                        .iter()
                        .filter(|process| process.session.is_none())
                        .count()
                })
                .unwrap_or(0),
            _ => 0,
        }
    });
    runtime.shutdown_background();
    count
}

/// Wait for the first `service_info` answer after a managed start.
///
/// The probes repeat until an answer arrives or `bound` passes.
pub fn wait_for_service(data_dir: &Path, bound: Duration) -> Option<ServiceInfoResult> {
    let deadline = std::time::Instant::now() + bound;
    loop {
        if let Some(info) = probe_service(data_dir) {
            return Some(info);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// The default data directory of this platform, when it is known.
///
/// The unit file or the plist names the data directory only when it is
/// not this one. The managed Service runs without the variables of the
/// install shell, so this is the HOME-based default. On Linux it is
/// `~/.local/share/<product>` even when `XDG_DATA_HOME` is set.
pub fn default_data_dir() -> Option<PathBuf> {
    let base = if cfg!(target_os = "linux") {
        dirs::home_dir()?.join(".local").join("share")
    } else {
        dirs::data_dir()?
    };
    Some(base.join(crate::defaults::product_dir_name()))
}
