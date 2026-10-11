//! The service manager of the platform: install, control, and read the
//! managed Service.
//!
//! The CLI owns this work. Each platform has one [`Manager`] that builds
//! command lines for its tool and runs them through [`ToolRunner`]. The
//! runner finds the tool on `PATH`. A test puts fake scripts first on
//! `PATH` and reads what they record. On Linux the manager is the systemd
//! user manager ([`systemd`]). The macOS manager comes in a later phase.

use lptr_ipc::{ProcessListParams, ProcessListResult, ServiceInfoResult};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;
use thiserror::Error;

pub mod files;
pub mod logs;
#[cfg(target_os = "linux")]
pub mod systemd;

/// The name of the managed unit on Linux.
pub const UNIT_NAME: &str = "lptr.service";

/// The bound for the first `service_info` answer after a managed start.
pub const START_WAIT: Duration = Duration::from_secs(15);

/// The bound for one `service_info` probe of a Service that may run.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// The bound for the terminal session count of a reachable Service.
pub const SESSION_COUNT_WAIT: Duration = Duration::from_secs(2);

/// The pause between two probes of the start wait.
const PROBE_PAUSE: Duration = Duration::from_millis(250);

/// The bound for the `--version` call of the binary on disk.
///
/// A binary that does not answer within this bound reads as an unknown
/// version. `service status` thus does not hang on it.
pub const VERSION_PROBE_WAIT: Duration = Duration::from_secs(3);

/// The pause between two checks of a bounded tool run.
const TOOL_POLL_PAUSE: Duration = Duration::from_millis(10);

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
    /// A Service is reachable and gave no usable terminal session count
    /// within [`SESSION_COUNT_WAIT`]. Sessions may be open.
    #[error("the terminal session count is unknown")]
    SessionsUnknown,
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
    /// `HOME` is not set, so the unit folder is unknown.
    #[error("HOME is not set")]
    NoHome,
    /// The log tool of the platform is not on `PATH`. The value names it.
    #[error("{0} is not on PATH")]
    ToolMissing(String),
    /// A file or process error with the operation that failed.
    #[error("{operation}: {source}")]
    Io {
        /// What the call did.
        operation: IoOperation,
        /// The error of the operating system.
        #[source]
        source: std::io::Error,
    },
}

/// The operation of an IO failure. The message names it with the error
/// of the operating system as the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IoOperation {
    /// Run the tool of this name.
    RunTool(String),
    /// Read the path of the running binary.
    BinaryPath,
    /// Create this folder.
    CreateFolder(PathBuf),
    /// Write this file.
    WriteFile(PathBuf),
    /// Remove this file.
    RemoveFile(PathBuf),
}

impl std::fmt::Display for IoOperation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IoOperation::RunTool(tool) => write!(f, "run {tool}"),
            IoOperation::BinaryPath => f.write_str("read the path of the running binary"),
            IoOperation::CreateFolder(path) => write!(f, "create {}", path.display()),
            IoOperation::WriteFile(path) => write!(f, "write {}", path.display()),
            IoOperation::RemoveFile(path) => write!(f, "remove {}", path.display()),
        }
    }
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
            ManagerError::SessionsUnknown => "sessions_unknown",
            ManagerError::ManagerFailed { .. } => "manager_failed",
            ManagerError::Unsupported => "unsupported",
            ManagerError::NoHome => "no_home",
            ManagerError::ToolMissing(_) => "tool_missing",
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
                    operation: IoOperation::RunTool(tool.to_string()),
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

    /// Run `tool` with `args` as [`ToolRunner::run`] does, for `bound` at
    /// most.
    ///
    /// `Ok(None)` means the tool is not on `PATH`, or it did not end
    /// within the bound. The tool runs in a process group of its own. The
    /// call reads the output until the bound only. A child of the tool that
    /// holds a stream open thus does not hold the call. Before the call
    /// returns, it kills that group and then reaps the tool. The kill
    /// thus also ends a child in the group that left the streams. A child
    /// that left the group is out of reach. A read error of a stream is an
    /// error, not a short output.
    pub fn run_bounded(
        &self,
        tool: &str,
        args: &[&str],
        bound: Duration,
    ) -> Result<Option<ToolOutput>, ManagerError> {
        run_in_group(tool, args, bound, kill_group)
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

/// The body of [`ToolRunner::run_bounded`]. `signal_group` gets the
/// group id of the tool once, on each path after the spawn.
///
/// The tool leads a new group, so the group id is the pid of the tool.
/// The call reaps the tool only after `signal_group` returns. An exited
/// tool thus stays a zombie until then, and its pid stays in use. The
/// group id thus cannot name another group when the signal goes out.
fn run_in_group(
    tool: &str,
    args: &[&str],
    bound: Duration,
    signal_group: impl FnOnce(libc::pid_t),
) -> Result<Option<ToolOutput>, ManagerError> {
    use std::os::unix::process::CommandExt;

    let deadline = std::time::Instant::now() + bound;
    let io_error = |source| ManagerError::Io {
        operation: IoOperation::RunTool(tool.to_string()),
        source,
    };
    let mut child = match Command::new(tool)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
    {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error(error)),
    };
    let stdout = child.stdout.take().map(read_in_background);
    let stderr = child.stderr.take().map(read_in_background);
    let streams = wait_for_exit(child.id(), deadline)
        .map(|exited| exited.then(|| (read_until(stdout, deadline), read_until(stderr, deadline))));
    // Each path after the spawn comes here, with the tool not reaped.
    if let Ok(group) = libc::pid_t::try_from(child.id()) {
        signal_group(group);
    }
    let _ = child.kill();
    let status = child.wait();
    let Some((stdout, stderr)) = streams.map_err(io_error)? else {
        // The tool did not end within the bound.
        return Ok(None);
    };
    let status = status.map_err(io_error)?;
    let (Some(stdout), Some(stderr)) = (stdout, stderr) else {
        // The tool ended, but a child of it held a stream open.
        return Ok(None);
    };
    Ok(Some(ToolOutput {
        code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout.map_err(io_error)?).into_owned(),
        stderr: String::from_utf8_lossy(&stderr.map_err(io_error)?).into_owned(),
    }))
}

/// Send `SIGKILL` to the process group `group`.
fn kill_group(group: libc::pid_t) {
    // SAFETY: `killpg` only sends a signal and touches no memory of this
    // process. `run_in_group` calls this while the group leader is not
    // reaped. The id thus names the group of the tool.
    unsafe {
        libc::killpg(group, libc::SIGKILL);
    }
}

/// Wait until the child `pid` exits, until `deadline` at most.
///
/// True means the child exited. The call does not reap the child.
fn wait_for_exit(pid: u32, deadline: std::time::Instant) -> std::io::Result<bool> {
    loop {
        if has_exited(pid)? {
            return Ok(true);
        }
        if std::time::Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(TOOL_POLL_PAUSE);
    }
}

/// True when the child `pid` exited. The child stays unreaped.
///
/// `WNOWAIT` keeps the child a zombie, so its pid stays in use. On a
/// `WNOHANG` miss, macOS does not write the record. The record is thus
/// zero before each call, and a pid of zero means no exit.
fn has_exited(pid: u32) -> std::io::Result<bool> {
    loop {
        // SAFETY: `siginfo_t` is plain data. All zero bytes are a valid
        // value of it.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a valid, writable record that lives for the
        // whole call. `waitid` writes only into that record.
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result == 0 {
            // SAFETY: `info` is all zero, or `waitid` filled it for a
            // child. Both cases hold the pid field that `si_pid` reads.
            return Ok(unsafe { info.si_pid() } != 0);
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

/// Read `pipe` to its end on a thread of its own.
///
/// The receiver gets the bytes, or the read error, when the read ends.
fn read_in_background(
    mut pipe: impl std::io::Read + Send + 'static,
) -> std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = pipe.read_to_end(&mut bytes).map(|_| bytes);
        let _ = sender.send(result);
    });
    receiver
}

/// The result of a pipe that [`read_in_background`] reads, until
/// `deadline` at most.
///
/// No stream reads as empty. `None` means the pipe stayed open past the
/// deadline.
fn read_until(
    bytes: Option<std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>>,
    deadline: std::time::Instant,
) -> Option<std::io::Result<Vec<u8>>> {
    match bytes {
        Some(bytes) => bytes
            .recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
            .ok(),
        None => Some(Ok(Vec::new())),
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

/// The result of the manager check of one command.
///
/// The manager answers, and the unit file or the plist is at `path` or
/// not. Only a [`Manager`] makes this value, so a manager call that
/// takes it cannot run before the check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Preflight {
    path: PathBuf,
    installed: bool,
}

impl Preflight {
    /// The path of the unit file or the plist.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// True when the unit file or the plist existed at the check.
    pub fn is_installed(&self) -> bool {
        self.installed
    }

    /// The path of the file, or `not_installed` when it did not exist.
    pub fn require_installed(&self) -> Result<&Path, ManagerError> {
        if self.installed {
            Ok(&self.path)
        } else {
            Err(ManagerError::NotInstalled)
        }
    }
}

/// One service manager of a platform.
pub trait Manager {
    /// The text of the unit file or the plist for this host.
    fn file_text(&self) -> String;
    /// Run the manager check and look for the unit file or the plist.
    ///
    /// Every command except `status` starts here. A command applies its
    /// own rules, such as the terminal session rule, after this check
    /// and before the manager call.
    fn preflight(&self) -> Result<Preflight, ManagerError>;
    /// True when a stop, a restart, or an uninstall under this manager
    /// ends the session holder and its terminal sessions.
    ///
    /// The systemd unit kills its whole control group at a stop. A
    /// LaunchAgent with `AbandonProcessGroup` leaves the holder alive.
    fn ends_terminal_sessions(&self) -> bool;
    /// Write the file, register it, enable the start at boot, and start.
    /// A file that existed at the check makes this a reinstall.
    fn install(&self, preflight: &Preflight) -> Result<InstallReport, ManagerError>;
    /// Stop, disable, and remove the file. The data stays.
    fn uninstall(&self, preflight: &Preflight) -> Result<(), ManagerError>;
    /// Enable and start.
    fn start(&self, preflight: &Preflight) -> Result<(), ManagerError>;
    /// Stop and disable, so the Service stays down through a reboot.
    fn stop(&self, preflight: &Preflight) -> Result<(), ManagerError>;
    /// Enable and restart.
    fn restart(&self, preflight: &Preflight) -> Result<(), ManagerError>;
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
        operation: IoOperation::BinaryPath,
        source,
    })
}

/// The version that `<binary> --version` prints, without the program
/// name. `None` when the binary does not answer within
/// [`VERSION_PROBE_WAIT`].
pub fn version_on_disk(runner: &ToolRunner, binary: &Path) -> Option<String> {
    let output = runner
        .run_bounded(
            &binary.to_string_lossy(),
            &["--version"],
            VERSION_PROBE_WAIT,
        )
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
        tokio::time::timeout(PROBE_TIMEOUT, probe_once(data_dir))
            .await
            .ok()
            .flatten()
    });
    runtime.shutdown_background();
    answer
}

/// One `service_info` read with no bound of its own. The caller bounds it.
async fn probe_once(data_dir: &Path) -> Option<ServiceInfoResult> {
    match crate::client::call_simple(data_dir, lptr_ipc::CMD_SERVICE_INFO).await {
        Ok(Some(body)) => lptr_ipc::decode_body::<ServiceInfoResult>(&body).ok(),
        _ => None,
    }
}

/// The number of open terminal sessions of the Point of `data_dir`.
///
/// The count comes from the holder mirror of the Service, read with
/// `process_list` for the kind `terminal`. A named session is one row
/// without a `session` field. The hidden session of an ephemeral exec
/// child is such a row as well. The count takes those rows. An exec
/// child inside a named session carries that session and is left out.
///
/// A Service that is not reachable has no sessions: no socket, or a
/// refused connection, gives zero. A reachable Service that gives no
/// usable count within [`SESSION_COUNT_WAIT`] is uncertain. A timeout,
/// an IPC error, or a decode error therefore gives
/// [`ManagerError::SessionsUnknown`].
pub fn terminal_session_count(data_dir: &Path) -> Result<usize, ManagerError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ManagerError::SessionsUnknown)?;
    let count = runtime.block_on(async {
        let params = lptr_ipc::encode_body(&ProcessListParams {
            kind: Some("terminal".to_string()),
        })
        .map_err(|_| ManagerError::SessionsUnknown)?;
        let call = crate::client::call_with_params(data_dir, lptr_ipc::CMD_PROCESS_LIST, &params);
        match tokio::time::timeout(SESSION_COUNT_WAIT, call).await {
            Ok(Ok(Some(body))) => lptr_ipc::decode_body::<ProcessListResult>(&body)
                .map(|list| {
                    list.processes
                        .iter()
                        .filter(|process| process.session.is_none())
                        .count()
                })
                .map_err(|_| ManagerError::SessionsUnknown),
            Ok(Err(crate::client::ClientError::NoService)) => Ok(0),
            _ => Err(ManagerError::SessionsUnknown),
        }
    });
    runtime.shutdown_background();
    count
}

/// Wait for the first `service_info` answer after a managed start.
///
/// The probes repeat on one runtime until an answer arrives or `bound`
/// passes. No probe and no pause runs past the bound.
pub fn wait_for_service(data_dir: &Path, bound: Duration) -> Option<ServiceInfoResult> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    let answer = runtime.block_on(wait_for_answer(bound, || probe_once(data_dir)));
    runtime.shutdown_background();
    answer
}

/// The probe loop of [`wait_for_service`] on the current runtime.
///
/// `probe` starts one read. Each probe gets [`PROBE_TIMEOUT`] at most,
/// and never more than the remaining time. Each pause is [`PROBE_PAUSE`]
/// at most, and never more than the remaining time. The loop therefore
/// ends at `bound` at the latest.
async fn wait_for_answer<F, Fut, T>(bound: Duration, mut probe: F) -> Option<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + bound;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        if let Ok(Some(answer)) = tokio::time::timeout(remaining.min(PROBE_TIMEOUT), probe()).await
        {
            return Some(answer);
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        tokio::time::sleep(remaining.min(PROBE_PAUSE)).await;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A paused-time runtime for the probe loop.
    fn paused_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .expect("a paused runtime")
    }

    /// A probe that never answers ends the wait at the bound exactly.
    /// The last probe and the last pause are cut to the remaining time.
    /// A probe that answers ends the wait at once.
    ///
    /// Falsification: give each probe the full `PROBE_TIMEOUT`. The
    /// elapsed time passes the bound and the first assertion goes RED.
    #[test]
    fn the_start_wait_ends_at_the_bound() {
        let runtime = paused_runtime();
        let bound = Duration::from_secs(15);
        let probes = AtomicUsize::new(0);
        let (answer, elapsed) = runtime.block_on(async {
            let start = tokio::time::Instant::now();
            let answer = wait_for_answer(bound, || {
                probes.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<Option<()>>()
            })
            .await;
            (answer, start.elapsed())
        });
        assert_eq!(answer, None);
        assert_eq!(elapsed, bound, "the wait ends at the bound exactly");
        assert_eq!(
            probes.load(Ordering::SeqCst),
            7,
            "seven probes fit in the bound"
        );

        let probes = AtomicUsize::new(0);
        let (answer, elapsed) = runtime.block_on(async {
            let start = tokio::time::Instant::now();
            let answer = wait_for_answer(bound, || {
                let count = probes.fetch_add(1, Ordering::SeqCst);
                async move { (count == 2).then_some(7) }
            })
            .await;
            (answer, start.elapsed())
        });
        assert_eq!(answer, Some(7));
        assert_eq!(
            elapsed,
            PROBE_PAUSE * 2,
            "two pauses before the third probe"
        );
    }

    /// The state letter of process `pid` in `/proc`, or `None` when the
    /// process is gone and reaped. A zombie reads as `Some('Z')`.
    #[cfg(target_os = "linux")]
    fn process_state(pid: libc::pid_t) -> Option<char> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        stat.rsplit_once(") ")?.1.chars().next()
    }

    /// The group signal of a bounded run finds the tool not reaped. The
    /// group id thus still names the group of the tool. Each case ends on
    /// another path. The tool exits at once and is a zombie at the
    /// signal. The tool hangs past the bound and is alive at the signal.
    /// The tool exits while its child holds the streams, and is a zombie
    /// at the signal. After each call, the tool is reaped.
    ///
    /// Falsification: reap the tool when it exits, before the signal.
    /// The tool is then gone at the signal, and the state assertion of
    /// the first case goes RED. Signal the group only when the run fails.
    /// The first case then sends no signal, and the signal assertion
    /// goes RED.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_group_signal_finds_the_tool_not_reaped() {
        let bound = Duration::from_secs(2);
        let cases = [
            ("exits", "echo 'lptr 1.2.3'", true),
            ("hangs", "exec sleep 30", false),
            ("holds", "sleep 30 & echo 'lptr 1.2.3'", false),
        ];
        for (name, script, has_output) in cases {
            let mut signals = Vec::new();
            let result = run_in_group("/bin/sh", &["-c", script], bound, |group| {
                signals.push((group, process_state(group)));
                kill_group(group);
            });
            assert_eq!(signals.len(), 1, "{name}: one group signal: {signals:?}");
            let (group, state) = signals[0];
            match name {
                "hangs" => assert!(
                    matches!(state, Some(letter) if letter != 'Z' && letter != 'X'),
                    "{name}: the tool is alive at the signal: {state:?}"
                ),
                _ => assert_eq!(
                    state,
                    Some('Z'),
                    "{name}: the tool is an unreaped zombie at the signal"
                ),
            }
            assert_eq!(
                process_state(group),
                None,
                "{name}: the call reaps the tool"
            );
            let output = result.expect("the bounded run");
            assert_eq!(output.is_some(), has_output, "{name}: {output:?}");
            if let Some(output) = output {
                assert_eq!(output.code, 0, "{name}");
                assert_eq!(output.stdout, "lptr 1.2.3\n", "{name}");
            }
        }
    }
}
