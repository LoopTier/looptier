//! The service manager of the platform: install, control, and read the
//! managed Service.
//!
//! The CLI owns this work. Each platform has one [`Manager`] that builds
//! command lines for its tool and runs them through [`ToolRunner`]. The
//! runner finds the tool on `PATH`. A test puts fake scripts first on
//! `PATH` and reads what they record. On Linux the manager is the systemd
//! user manager ([`systemd`]). On macOS it is launchd ([`launchd`]).
//!
//! The launchd module compiles on every target. Only the selection of the
//! manager of the running system depends on the platform.

use lptr_ipc::{ProcessListParams, ProcessListResult, ServiceInfoResult};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};
use thiserror::Error;

pub mod files;
pub mod launchd;
pub mod logs;
#[cfg(target_os = "linux")]
pub mod systemd;

/// The name of the managed unit on Linux.
pub const UNIT_NAME: &str = "lptr.service";

/// The name of the socket unit of the session holder on Linux.
pub const HOLDER_SOCKET_UNIT: &str = lptr_cap_terminal::holder::activation::SOCKET_UNIT;

/// The name of the service unit of the session holder on Linux.
///
/// The socket unit of the same name starts it (systemd.socket(5)).
pub const HOLDER_SERVICE_UNIT: &str = "lptr-holder.service";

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
    /// Sessions are open and the command would end them. The count holds
    /// the terminal sessions and the Agent sessions.
    #[error("{count} sessions are open")]
    SessionsOpen {
        /// The number of open sessions of this Point.
        count: usize,
    },
    /// No usable session count exists, and sessions may be open.
    ///
    /// A reachable Service gave no count within [`SESSION_COUNT_WAIT`].
    /// Or a session holder runs, and the move to the holder units ends it.
    #[error("the session count is unknown")]
    SessionsUnknown,
    /// A manager tool exited with an error.
    #[error("{tool} exited with code {code}")]
    ManagerFailed {
        /// The tool name.
        tool: String,
        /// The exit code of the tool, or -1 when a signal ended it.
        code: i32,
        /// One line that the tool wrote on stderr, when it wrote one. It is
        /// the last line of `systemctl` and the first line of `launchctl`.
        detail: Option<String>,
    },
    /// `launchctl bootout` exited 0, and launchd still held the agent
    /// at the bound of the wait.
    #[error("launchd still holds the agent {secs} s after launchctl bootout")]
    BootoutPastBound {
        /// The bound of the wait in seconds.
        secs: u64,
        /// The `state` word of the last `print`, such as `SIGTERMed`.
        state: Option<String>,
    },
    /// The holder units cannot take over the session holder. The code is
    /// `manager_failed`, and the detail names the cause.
    #[error("the holder units cannot start: {}", detail.word())]
    HolderUnits {
        /// The cause.
        detail: HolderUnitsDetail,
    },
    /// A call failed after the stop of the holder socket unit. The one
    /// start try of that unit failed too. The code is the code of the
    /// first failure.
    #[error("{first}; the start of the holder socket unit failed too: {start}")]
    SocketNotStarted {
        /// The failure after the stop.
        first: Box<ManagerError>,
        /// The failure of the start try.
        start: Box<ManagerError>,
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

/// The cause of a [`ManagerError::HolderUnits`] failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HolderUnitsDetail {
    /// A holder of the old unit form still held its lock at the bound of
    /// the wait.
    HolderLock,
    /// The socket path does not fit `sun_path`: 107 bytes and a closing
    /// zero (unix(7)). The value is the path.
    SocketPath(PathBuf),
}

impl HolderUnitsDetail {
    /// The detail word of the specification.
    pub fn word(&self) -> &'static str {
        match self {
            HolderUnitsDetail::HolderLock => "holder_lock",
            HolderUnitsDetail::SocketPath(_) => "socket_path",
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
            ManagerError::ManagerFailed { .. }
            | ManagerError::BootoutPastBound { .. }
            | ManagerError::HolderUnits { .. } => "manager_failed",
            ManagerError::SocketNotStarted { first, .. } => first.code(),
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

    /// The first line of stderr that is not blank, for a failure message.
    ///
    /// `launchctl` writes the cause on its first line, such as
    /// `Bootstrap failed: 5: Input/output error`. A hint to run the
    /// command as root follows it.
    pub fn first_stderr_line(&self) -> Option<String> {
        self.stderr
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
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
    /// within the bound. It also means that a stream stayed open past the
    /// bound. The call reads the output until the bound only. A child of
    /// the tool that holds a stream open thus does not hold the call.
    ///
    /// Before the call returns, it kills the tool if the tool still runs.
    /// Then it reaps the tool. The call holds the tool until the reap, so
    /// the pid of the tool cannot name another process. A child of the
    /// tool is out of scope. It can outlive the call.
    ///
    /// A read error of a stream is an error, not a short output. This is
    /// also true when the other stream stays open past the bound.
    pub fn run_bounded(
        &self,
        tool: &str,
        args: &[&str],
        bound: Duration,
    ) -> Result<Option<ToolOutput>, ManagerError> {
        run_with_readers(tool, args, bound, |_, pipe| read_in_background(pipe))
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

/// One output stream of a tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stream {
    /// The standard output.
    Stdout,
    /// The standard error.
    Stderr,
}

/// The pipe of one output stream of a tool.
type Pipe = Box<dyn std::io::Read + Send>;

/// The receiver of one pipe read. It gets the bytes, or the read error,
/// when the read ends.
type PipeRead = std::sync::mpsc::Receiver<std::io::Result<Vec<u8>>>;

/// The body of [`ToolRunner::run_bounded`].
///
/// `start_reader` starts the read of each stream. Production code passes
/// [`read_in_background`]. A test passes a reader that fails.
fn run_with_readers(
    tool: &str,
    args: &[&str],
    bound: Duration,
    start_reader: impl FnMut(Stream, Pipe) -> std::io::Result<PipeRead>,
) -> Result<Option<ToolOutput>, ManagerError> {
    let deadline = Instant::now() + bound;
    let io_error = |source| ManagerError::Io {
        operation: IoOperation::RunTool(tool.to_string()),
        source,
    };
    let mut child = match Command::new(tool)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error(error)),
    };
    let output = start_readers(&mut child, start_reader)
        .and_then(|readers| read_tool(&mut child, deadline, readers));
    // Each path after the spawn comes here: an exit, the bound, a read
    // error, or a failed reader start.
    let stopped = stop_and_reap(&mut child);
    let output = output.map_err(io_error)?;
    stopped.map_err(io_error)?;
    Ok(output)
}

/// Start the read of the stdout and the stderr of `child` with
/// `start_reader`, in this order.
///
/// A stream that `child` does not have gives `None`. The first reader
/// that does not start gives its error.
fn start_readers(
    child: &mut Child,
    mut start_reader: impl FnMut(Stream, Pipe) -> std::io::Result<PipeRead>,
) -> std::io::Result<(Option<PipeRead>, Option<PipeRead>)> {
    let stdout = child
        .stdout
        .take()
        .map(|pipe| start_reader(Stream::Stdout, Box::new(pipe)))
        .transpose()?;
    let stderr = child
        .stderr
        .take()
        .map(|pipe| start_reader(Stream::Stderr, Box::new(pipe)))
        .transpose()?;
    Ok((stdout, stderr))
}

/// Wait for the exit of `child`, and read its output from `readers`,
/// until `deadline` at most.
///
/// `None` means the tool did not exit, or a stream stayed open past the
/// deadline. The call returns a read error before it looks for a
/// missing stream. It does not stop the tool.
fn read_tool(
    child: &mut Child,
    deadline: Instant,
    (stdout, stderr): (Option<PipeRead>, Option<PipeRead>),
) -> std::io::Result<Option<ToolOutput>> {
    let status = wait_for_exit(child, deadline)?;
    let stdout = read_until(stdout, deadline).transpose()?;
    let stderr = read_until(stderr, deadline).transpose()?;
    let (Some(status), Some(stdout), Some(stderr)) = (status, stdout, stderr) else {
        // The tool did not exit, or a child of it held a stream open.
        return Ok(None);
    };
    Ok(Some(ToolOutput {
        code: status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    }))
}

/// Wait until `child` exits, until `deadline` at most.
///
/// `None` means the child still ran at the deadline. A child that exited
/// is reaped, and `child` keeps its status.
fn wait_for_exit(child: &mut Child, deadline: Instant) -> std::io::Result<Option<ExitStatus>> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        let now = Instant::now();
        if now >= deadline {
            return Ok(None);
        }
        std::thread::sleep(TOOL_POLL_PAUSE.min(deadline - now));
    }
}

/// Kill `child` if it still runs, and then reap it.
///
/// A child that exited is reaped with no kill. When the child is not
/// waitable, the call sends no kill, because its pid can be free. A
/// failed kill returns its error with no wait, because the wait could
/// then block.
fn stop_and_reap(child: &mut Child) -> std::io::Result<ExitStatus> {
    if child.try_wait()?.is_none() {
        child.kill()?;
    }
    child.wait()
}

/// Read `pipe` to its end on a thread of its own.
///
/// The receiver gets the bytes, or the read error, when the read ends.
/// A thread that does not start is an error.
fn read_in_background(mut pipe: Pipe) -> std::io::Result<PipeRead> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("lptr-tool-read".to_string())
        .spawn(move || {
            let mut bytes = Vec::new();
            let result = pipe.read_to_end(&mut bytes).map(|_| bytes);
            let _ = sender.send(result);
        })?;
    Ok(receiver)
}

/// The result of a pipe that [`read_in_background`] reads, until
/// `deadline` at most.
///
/// No stream reads as empty. `None` means the pipe stayed open past the
/// deadline.
fn read_until(bytes: Option<PipeRead>, deadline: Instant) -> Option<std::io::Result<Vec<u8>>> {
    match bytes {
        Some(bytes) => bytes
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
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
    /// The build text that `<path> --version` prints, without the name.
    /// An older build prints its package version alone.
    pub version_on_disk: Option<String>,
    /// True when the path names no file. A link whose target is gone
    /// names no file too. The manager then cannot start the Service.
    pub missing: bool,
}

impl BinaryInfo {
    /// Read the binary at `path`: whether a file has that path, and the
    /// build text that it prints. A missing file gets no `--version` call.
    ///
    /// Only a path that names no file is missing. Another error of the
    /// read, such as a folder without the search right, is no proof of a
    /// missing file. The `--version` call then runs and finds no text.
    pub fn read(runner: &ToolRunner, path: PathBuf) -> Self {
        let missing = std::fs::metadata(&path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound);
        let version_on_disk = if missing {
            None
        } else {
            version_on_disk(runner, &path)
        };
        Self {
            path,
            version_on_disk,
            missing,
        }
    }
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
    /// The last exit, when the manager keeps one.
    ///
    /// systemd clears the exit record at each start of the main process,
    /// an automatic restart too. A running unit thus has no last exit.
    /// The exit of a failed start shows in the wait before the restart.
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
    /// True when the socket unit of the holder kept its old text.
    ///
    /// A reinstall found a changed text while the holder ran, and no
    /// `--force` was set. The new text then waits for the next install.
    pub holder_socket_kept: bool,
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

/// A manager command that can end the session holder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionCommand {
    /// `service install`, a first install or a reinstall.
    Install,
    /// `service uninstall`.
    Uninstall,
    /// `service stop`.
    Stop,
    /// `service restart`.
    Restart,
}

/// One service manager of a platform.
pub trait Manager {
    /// The unit name or the label of the managed Service.
    fn name(&self) -> &'static str;
    /// The text of the unit file or the plist for this host.
    fn file_text(&self) -> String;
    /// The path and the text of each file that the install writes.
    ///
    /// On Linux these are the Service unit and the two holder units. On
    /// macOS it is the plist alone.
    fn install_files(&self) -> Result<Vec<(PathBuf, String)>, ManagerError>;
    /// Run the manager check and look for the unit file or the plist.
    ///
    /// Every command except `status` starts here. A command applies its
    /// own rules, such as the terminal session rule, after this check
    /// and before the manager call.
    fn preflight(&self) -> Result<Preflight, ManagerError>;
    /// True when `command` under this manager ends the session holder
    /// and its sessions.
    ///
    /// On Linux under the holder units, the holder lives in its own unit.
    /// A stop, a restart, and a reinstall of the Service then keep it, and
    /// an uninstall ends it. An install that moves the host from the old
    /// unit form ends the holder of the old form too. A LaunchAgent with
    /// `AbandonProcessGroup` leaves the holder alive for each command.
    fn ends_sessions(&self, command: SessionCommand) -> bool;
    /// Write the file, register it, enable the start at boot, and start.
    /// A file that existed at the check makes this a reinstall.
    ///
    /// `force` lets the install end the session holder where a step needs
    /// it. Without it, such a step waits, and the report says so.
    fn install(&self, preflight: &Preflight, force: bool) -> Result<InstallReport, ManagerError>;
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

/// The variable that selects the manager in a test build.
///
/// The value `launchd` selects launchd on any platform. The tests of the
/// launchd calls thus run on Linux with a fake `launchctl`. Only a build
/// with the `test-util` feature reads the variable.
#[cfg(feature = "test-util")]
pub const MANAGER_OVERRIDE_VAR: &str = "LPTR_TEST_SERVICE_MANAGER";

/// The manager of this platform for the Service of `data_dir`.
///
/// `binary` is the running binary; the manager starts that path. Linux
/// gets the systemd user manager and macOS gets launchd. Another platform
/// has no manager.
pub fn platform_manager(
    binary: PathBuf,
    data_dir: &Path,
) -> Result<Box<dyn Manager>, ManagerError> {
    #[cfg(feature = "test-util")]
    if std::env::var_os(MANAGER_OVERRIDE_VAR).is_some_and(|value| value == "launchd") {
        return Ok(Box::new(launchd::Launchd::new(binary, data_dir)));
    }
    system_manager(binary, data_dir)
}

/// The manager of the running Linux system.
#[cfg(target_os = "linux")]
fn system_manager(binary: PathBuf, data_dir: &Path) -> Result<Box<dyn Manager>, ManagerError> {
    Ok(Box::new(systemd::Systemd::new(binary, data_dir)))
}

/// The manager of the running macOS system.
#[cfg(target_os = "macos")]
fn system_manager(binary: PathBuf, data_dir: &Path) -> Result<Box<dyn Manager>, ManagerError> {
    Ok(Box::new(launchd::Launchd::new(binary, data_dir)))
}

/// This platform has no manager.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn system_manager(_binary: PathBuf, _data_dir: &Path) -> Result<Box<dyn Manager>, ManagerError> {
    Err(ManagerError::Unsupported)
}

/// The uid of the caller.
pub(crate) fn current_uid() -> u32 {
    // SAFETY: `getuid` reads one value of the process and never fails.
    unsafe { libc::getuid() }
}

/// The data directory that the unit file or the plist names: `data_dir`
/// unless it is the HOME-based default.
///
/// The manager carries no variable of the install shell, so a directory
/// under `XDG_DATA_HOME` counts as custom.
pub(crate) fn custom_data_dir(data_dir: &Path) -> Option<PathBuf> {
    let default = default_data_dir();
    (default.as_deref() != Some(data_dir)).then(|| data_dir.to_path_buf())
}

/// The path of the running binary that a unit names: its stable path.
///
/// The start word is the first argument word of this process, and the
/// search list is `PATH`. [`stable_path`] holds the rule. A path that
/// names another file gives the resolved path of the running binary.
pub fn current_binary() -> Result<PathBuf, ManagerError> {
    let facts = StartFacts::read()?;
    Ok(match &facts.start_word {
        Some(word) => stable_path(word, facts.path_var.as_deref(), &facts.cwd, &facts.running),
        None => facts.running,
    })
}

/// The path of the holder binary of a Service that starts now.
///
/// [`holder_path`] holds the rule. It reads the same facts of the
/// process as [`current_binary`].
pub fn service_binary() -> Result<PathBuf, ManagerError> {
    let facts = StartFacts::read()?;
    Ok(match &facts.start_word {
        Some(word) => holder_path(word, facts.path_var.as_deref(), &facts.cwd, &facts.running),
        None => facts.running,
    })
}

/// The facts of this process that give its stable path.
struct StartFacts {
    /// The first argument word, when the process has one.
    start_word: Option<std::ffi::OsString>,
    /// The search list `PATH`.
    path_var: Option<std::ffi::OsString>,
    /// The working directory.
    cwd: PathBuf,
    /// The resolved path of the running binary.
    running: PathBuf,
}

impl StartFacts {
    /// Read the facts of this process.
    fn read() -> Result<Self, ManagerError> {
        let running = std::env::current_exe().map_err(|source| ManagerError::Io {
            operation: IoOperation::BinaryPath,
            source,
        })?;
        // With no working directory, a relative start word names no file
        // under the root. The identity check then gives the resolved path.
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        Ok(Self {
            start_word: std::env::args_os().next(),
            path_var: std::env::var_os("PATH"),
            cwd,
            running,
        })
    }
}

/// The holder path of a Service whose first argument word is
/// `start_word`.
///
/// An absolute start word that is UTF-8 text is the answer, with no
/// change. A `..` part after a folder link names the parent of the link
/// target. A lexical clean could thus name another file than the unit.
/// The install already writes a clean path into the unit. The call runs no
/// identity check. A link can
/// move to a new build while the Service starts. The check would then
/// give the resolved path of the old build. A later removal of that build
/// would break the holder. The unit names the link, so the holder
/// follows the link. Every other start word gets the rule of
/// [`stable_path`].
pub fn holder_path(
    start_word: &std::ffi::OsStr,
    path_var: Option<&std::ffi::OsStr>,
    cwd: &Path,
    running: &Path,
) -> PathBuf {
    let word = Path::new(start_word);
    if word.is_absolute() && start_word.to_str().is_some() {
        return word.to_path_buf();
    }
    stable_path(start_word, path_var, cwd, running)
}

/// The stable path of the running program: the path by which a person
/// started it.
///
/// A `start_word` with no `/` is searched in `path_var`. The first folder
/// that holds an executable file of that name wins. A relative path joins
/// `cwd`. The result is absolute and holds no `.` and no `..` part. The
/// call resolves no symbolic link, so a link path stays a link path.
///
/// The result counts only when it names `running`: the device number and
/// the file number of both files are equal. Else, and when no file has
/// that path, the answer is `running`, the resolved path of the program.
/// A result that is not UTF-8 text gets `running` too. A unit file and a
/// plist hold text, so such a path would change its bytes there.
pub fn stable_path(
    start_word: &std::ffi::OsStr,
    path_var: Option<&std::ffi::OsStr>,
    cwd: &Path,
    running: &Path,
) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;

    let word = Path::new(start_word);
    let candidate = if start_word.as_bytes().contains(&b'/') {
        Some(word.to_path_buf())
    } else {
        path_var.and_then(|path_var| search_path(word, path_var, cwd))
    };
    let Some(candidate) = candidate else {
        return running.to_path_buf();
    };
    let stable = lexical_absolute(&candidate, cwd);
    if stable.to_str().is_none() {
        return running.to_path_buf();
    }
    let same_file = match (std::fs::metadata(&stable), std::fs::metadata(running)) {
        (Ok(stable), Ok(running)) => stable.dev() == running.dev() && stable.ino() == running.ino(),
        _ => false,
    };
    if same_file {
        stable
    } else {
        running.to_path_buf()
    }
}

/// The first executable file `<folder>/<name>` of a search list.
///
/// An empty folder of the list is the working directory, as in a shell.
fn search_path(name: &Path, path_var: &std::ffi::OsStr, cwd: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    std::env::split_paths(path_var).find_map(|folder| {
        let folder = if folder.as_os_str().is_empty() {
            cwd.to_path_buf()
        } else {
            folder
        };
        let path = folder.join(name);
        let meta = std::fs::metadata(&path).ok()?;
        (meta.is_file() && meta.permissions().mode() & 0o111 != 0).then_some(path)
    })
}

/// `path` joined to `cwd` when it is relative. Each `.` part goes, and
/// each `..` part takes away the part before it. No link is resolved.
fn lexical_absolute(path: &Path, cwd: &Path) -> PathBuf {
    use std::path::Component;

    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let mut out = PathBuf::new();
    for part in joined.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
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

/// The number of open sessions of the Point of `data_dir`, as the Service
/// answered it.
///
/// The answer is `None` when no Service is reachable: no socket, or a
/// refused connection. A reachable Service that gives no usable count
/// within [`SESSION_COUNT_WAIT`] is uncertain. A timeout, an IPC error,
/// or a decode error therefore gives [`ManagerError::SessionsUnknown`].
/// So does a list that `list_count` refuses.
pub fn answered_session_count(data_dir: &Path) -> Result<Option<usize>, ManagerError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ManagerError::SessionsUnknown)?;
    let count = runtime.block_on(async {
        let params = lptr_ipc::encode_body(&ProcessListParams { kind: None })
            .map_err(|_| ManagerError::SessionsUnknown)?;
        let call = crate::client::call_with_params(data_dir, lptr_ipc::CMD_PROCESS_LIST, &params);
        match tokio::time::timeout(SESSION_COUNT_WAIT, call).await {
            Ok(Ok(Some(body))) => list_count(&body, data_dir)
                .map(Some)
                .ok_or(ManagerError::SessionsUnknown),
            Ok(Err(crate::client::ClientError::NoService)) => Ok(None),
            _ => Err(ManagerError::SessionsUnknown),
        }
    });
    runtime.shutdown_background();
    count
}

/// The count of open sessions in one `process_list` answer, or `None`
/// when the answer permits no count.
///
/// The count takes the rows of the kinds `terminal` and `agent`. A
/// terminal session and an Agent session are each one row without a
/// `session` field. The hidden session of an ephemeral exec child is such
/// a row as well. An exec child inside a session carries that session and
/// is left out.
///
/// A body that does not decode permits no count. Nor does a list whose
/// holder state reads `needs_restart`. That holder failed its `hello`, so
/// the mirror cannot list its sessions. While a holder holds the holder
/// lock, a list with another state than `running` permits no count. A
/// Service of an older build sends no state. A mirror that did not reach
/// the holder reads `absent`. Neither list counts the sessions of that
/// holder.
fn list_count(body: &[u8], data_dir: &Path) -> Option<usize> {
    let list = lptr_ipc::decode_body::<ProcessListResult>(body).ok()?;
    if list.holder_state.as_deref() == Some(HOLDER_NEEDS_RESTART) {
        return None;
    }
    if list.holder_state.as_deref() != Some(HOLDER_RUNNING) && holder_lock_held(data_dir) {
        return None;
    }
    Some(
        list.processes
            .iter()
            .filter(|process| SESSION_KINDS.contains(&process.kind.as_str()))
            .filter(|process| process.session.is_none())
            .count(),
    )
}

/// What one read of the managed Service proves about its sessions.
#[derive(Debug)]
pub enum ManagedSessions {
    /// The main process of the unit gave both answers, and the list
    /// permits a count.
    Counted {
        /// The `service_info` answer.
        info: ServiceInfoResult,
        /// The count of open sessions in the list.
        sessions: usize,
    },
    /// The manager names no main process, no Service is reachable, and
    /// no holder holds the holder lock.
    NoService,
    /// The read proves no count. The doubt names the cause.
    Unknown(CountDoubt),
}

/// Why a read of the managed Service proves no session count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountDoubt {
    /// A process that is not the main process of the unit took the
    /// connection. That Service runs outside the manager.
    OtherProcess,
    /// The kernel named no process for the connection.
    NoCredential,
    /// A read failed, gave no body that decodes, or passed its bound.
    NoAnswer,
    /// No Service is reachable, and a holder holds the holder lock.
    HolderLock,
    /// The list of the Service permits no count of the holder sessions.
    HolderState,
}

/// Read the sessions of the managed Service of `data_dir`, with the proof
/// that the answers came from its main process.
///
/// `main` is the main process that the manager names. The call reads
/// `service_info`, then `process_list`, each on a connection of its own.
/// Each connection must have a peer with the process ID `main`. A peer
/// with another ID ends the read at once: no list of that Service is
/// read. Each read has its bound: [`PROBE_TIMEOUT`] and
/// [`SESSION_COUNT_WAIT`]. The answer is [`ManagedSessions::Counted`]
/// only when both reads pass and the list permits a count. The answer is
/// [`ManagedSessions::NoService`] only when `main` is `None`, nothing
/// answers, and the holder lock is free.
pub fn managed_sessions(data_dir: &Path, main: Option<u32>) -> ManagedSessions {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return ManagedSessions::Unknown(CountDoubt::NoAnswer);
    };
    let read = runtime.block_on(read_managed_sessions(data_dir, main));
    runtime.shutdown_background();
    read
}

/// The reads of [`managed_sessions`] on the current runtime.
async fn read_managed_sessions(data_dir: &Path, main: Option<u32>) -> ManagedSessions {
    let doubt = ManagedSessions::Unknown;
    let info = match main_process_call(
        data_dir,
        main,
        lptr_ipc::CMD_SERVICE_INFO,
        &[],
        PROBE_TIMEOUT,
    )
    .await
    {
        Ok(Some(body)) => body,
        // A main process that gives no answer can serve another data
        // directory. That is no proof of "no Service".
        Ok(None) if main.is_some() => return doubt(CountDoubt::NoAnswer),
        Ok(None) if holder_lock_held(data_dir) => return doubt(CountDoubt::HolderLock),
        Ok(None) => return ManagedSessions::NoService,
        Err(cause) => return doubt(cause),
    };
    let Ok(info) = lptr_ipc::decode_body::<ServiceInfoResult>(&info) else {
        return doubt(CountDoubt::NoAnswer);
    };
    let Ok(params) = lptr_ipc::encode_body(&ProcessListParams { kind: None }) else {
        return doubt(CountDoubt::NoAnswer);
    };
    let list = lptr_ipc::CMD_PROCESS_LIST;
    match main_process_call(data_dir, main, list, &params, SESSION_COUNT_WAIT).await {
        Ok(Some(body)) => match list_count(&body, data_dir) {
            Some(sessions) => ManagedSessions::Counted { info, sessions },
            None => doubt(CountDoubt::HolderState),
        },
        // The Service went away between the two reads.
        Ok(None) => doubt(CountDoubt::NoAnswer),
        Err(cause) => doubt(cause),
    }
}

/// One call whose answer must come from the main process `main`.
///
/// The answer is the result body. `None` means that no Service is
/// reachable: no socket, or a refused connection. The connect has the
/// bound of the client, and the exchange has `bound`.
async fn main_process_call(
    data_dir: &Path,
    main: Option<u32>,
    cmd: &str,
    params: &[u8],
    bound: Duration,
) -> Result<Option<Vec<u8>>, CountDoubt> {
    use crate::client::ClientError;
    let (pid, body) = match crate::client::call_with_peer(data_dir, cmd, params, bound).await {
        Ok(answer) => answer,
        Err(ClientError::NoService) => return Ok(None),
        Err(_) => return Err(CountDoubt::NoAnswer),
    };
    let pid = pid.ok_or(CountDoubt::NoCredential)?;
    if main != Some(pid) {
        return Err(CountDoubt::OtherProcess);
    }
    match body {
        Ok(Some(body)) => Ok(Some(body)),
        _ => Err(CountDoubt::NoAnswer),
    }
}

/// The holder state word of a holder whose `hello` failed.
const HOLDER_NEEDS_RESTART: &str = "needs_restart";

/// The holder state word of a holder that the mirror follows.
const HOLDER_RUNNING: &str = "running";

/// The process kinds whose rows the session count takes.
const SESSION_KINDS: [&str; 2] = ["terminal", "agent"];

/// Report whether a session holder holds the holder lock of `data_dir`.
///
/// A lock that the call cannot test counts as held. No command then ends
/// a holder that it cannot see.
pub fn holder_lock_held(data_dir: &Path) -> bool {
    lptr_cap_terminal::holder::socket::lock_held(data_dir).unwrap_or(true)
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

    /// The folders of the stable path cases.
    ///
    /// `real/lptr` is the program. `bin/lptr` is a link to it. `other/lptr`
    /// is a second file with the same name.
    struct LinkTree {
        root: tempfile::TempDir,
    }

    impl LinkTree {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;
            let root = tempfile::TempDir::new().expect("a folder");
            for folder in ["real", "bin", "other"] {
                std::fs::create_dir(root.path().join(folder)).expect("a folder");
            }
            for file in ["real/lptr", "other/lptr"] {
                let path = root.path().join(file);
                std::fs::write(&path, format!("#!/bin/sh\n# {file}\n")).expect("a file");
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                    .expect("an executable file");
            }
            std::os::unix::fs::symlink("../real/lptr", root.path().join("bin/lptr"))
                .expect("a link");
            Self { root }
        }

        /// The root folder, with its links resolved.
        fn root(&self) -> PathBuf {
            std::fs::canonicalize(self.root.path()).expect("the root resolves")
        }

        /// The resolved path of the running program.
        fn running(&self) -> PathBuf {
            self.root().join("real/lptr")
        }

        /// The stable path of a start word, with no search list.
        fn stable(&self, word: &str) -> PathBuf {
            stable_path(
                std::ffi::OsStr::new(word),
                None,
                &self.root(),
                &self.running(),
            )
        }
    }

    /// A start word that names the link gives the link path, not its
    /// target.
    ///
    /// Falsification: resolve the links of the result in `stable_path`.
    /// The answer is then the target, and the assertion goes RED.
    #[test]
    fn a_link_gives_the_link_path() {
        let tree = LinkTree::new();
        let link = tree.root().join("bin/lptr");
        assert_eq!(tree.stable(&link.to_string_lossy()), link);
    }

    /// A bare name is found in the search list. The first folder with an
    /// executable file of that name wins, and the link stays a link.
    ///
    /// Falsification: let `search_path` take the last folder of the list.
    /// The answer is then the second file, the identity check gives the
    /// resolved path, and the assertion goes RED.
    #[test]
    fn a_bare_name_is_found_in_path() {
        let tree = LinkTree::new();
        let root = tree.root();
        let path_var =
            std::env::join_paths([root.join("none"), root.join("bin"), root.join("other")])
                .expect("a search list");
        let stable = stable_path(
            std::ffi::OsStr::new("lptr"),
            Some(path_var.as_os_str()),
            Path::new("/"),
            &tree.running(),
        );
        assert_eq!(stable, root.join("bin/lptr"));
    }

    /// A relative path with `.` and `..` parts joins the working
    /// directory. The result is absolute and holds neither part.
    ///
    /// Falsification: return the joined path in `lexical_absolute` with
    /// its parts unchanged. The equality assertion goes RED.
    #[test]
    fn a_relative_path_becomes_absolute() {
        let tree = LinkTree::new();
        let stable = tree.stable("./bin/../bin/lptr");
        assert_eq!(stable, tree.root().join("bin/lptr"));
        assert!(stable.is_absolute());
        assert!(
            !stable.components().any(|part| matches!(
                part,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )),
            "{}",
            stable.display()
        );
    }

    /// A start word that names another file, or no file, gives the
    /// resolved path of the running program.
    ///
    /// Falsification: drop the identity check in `stable_path`. The
    /// second file then wins, and the first assertion goes RED.
    #[test]
    fn another_file_gives_the_resolved_path() {
        let tree = LinkTree::new();
        let other = tree.root().join("other/lptr");
        assert_eq!(tree.stable(&other.to_string_lossy()), tree.running());
        let none = tree.root().join("none/lptr");
        assert_eq!(tree.stable(&none.to_string_lossy()), tree.running());
        assert_eq!(tree.stable("lptr"), tree.running(), "no search list");
    }

    /// The `.` and `..` parts of an absolute start word go. A `..` part
    /// takes away the part before it, with no link resolved.
    #[test]
    fn dot_parts_are_removed() {
        let tree = LinkTree::new();
        let root = tree.root();
        let word = format!("{}/./other/../bin/./lptr", root.display());
        assert_eq!(tree.stable(&word), root.join("bin/lptr"));
        assert_eq!(
            lexical_absolute(Path::new("../a/./b/.."), Path::new("/x/y")),
            PathBuf::from("/x/a")
        );
    }

    /// A Service with an absolute start word takes that path as the
    /// holder path. This holds also when the link names another file now. The
    /// install keeps the identity check, and so does a start word that is
    /// not absolute.
    ///
    /// Falsification: let `holder_path` give the answer of `stable_path`
    /// for each start word. The moved link then gives the resolved path,
    /// and the first assertion goes RED.
    #[test]
    fn a_service_takes_its_absolute_start_word() {
        let tree = LinkTree::new();
        let root = tree.root();
        let link = root.join("bin/lptr");
        std::fs::remove_file(&link).expect("the link goes");
        std::os::unix::fs::symlink("../other/lptr", &link).expect("the link moves");
        let holder =
            |word: &str| holder_path(std::ffi::OsStr::new(word), None, &root, &tree.running());
        assert_eq!(holder(&link.to_string_lossy()), link);
        let word = format!("{}/./bin/../bin/lptr", root.display());
        assert_eq!(holder(&word), PathBuf::from(&word), "the word stays");
        assert_eq!(holder("bin/lptr"), tree.running(), "a relative word");
        assert_eq!(
            tree.stable(&link.to_string_lossy()),
            tree.running(),
            "the install keeps the check"
        );
    }

    /// A `..` part after a folder link keeps its place in the holder
    /// path. The kernel resolves the link first, so the holder gets the
    /// same file as the unit.
    ///
    /// Falsification: remove the `.` and `..` parts of the word in
    /// `holder_path`. The answer is then `<root>/srv/lptr`, which names no
    /// file, and the first assertion goes RED.
    #[test]
    fn a_dot_dot_after_a_folder_link_keeps_the_unit_file() {
        use std::os::unix::fs::MetadataExt;
        let tree = LinkTree::new();
        let root = tree.root();
        std::fs::create_dir_all(root.join("opt/build/sub")).expect("the build folders");
        std::fs::create_dir(root.join("srv")).expect("the link folder");
        std::fs::copy(tree.running(), root.join("opt/build/lptr")).expect("the build file");
        std::os::unix::fs::symlink(root.join("opt/build/sub"), root.join("srv/link"))
            .expect("a folder link");
        let word = format!("{}/srv/link/../lptr", root.display());
        let holder = holder_path(std::ffi::OsStr::new(&word), None, &root, &tree.running());
        assert_eq!(holder, PathBuf::from(&word));
        let unit_file = std::fs::metadata(&word).expect("the unit file");
        let holder_file = std::fs::metadata(&holder).expect("the holder file");
        assert_eq!(
            (holder_file.dev(), holder_file.ino()),
            (unit_file.dev(), unit_file.ino()),
            "the holder and the unit name one file"
        );
    }

    /// A link path that is not UTF-8 text gives the resolved path. A unit
    /// file holds text, so it cannot hold that path unchanged.
    ///
    /// Falsification: drop the text check in `stable_path`. The link path
    /// then wins, and the first assertion goes RED.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_path_that_is_not_text_gives_the_resolved_path() {
        use std::os::unix::ffi::OsStrExt;
        let tree = LinkTree::new();
        let root = tree.root();
        let folder = root.join(std::ffi::OsStr::from_bytes(b"\xff"));
        std::fs::create_dir(&folder).expect("a folder with a byte name");
        let link = folder.join("lptr");
        std::os::unix::fs::symlink(tree.running(), &link).expect("a link");
        assert_eq!(
            stable_path(link.as_os_str(), None, &root, &tree.running()),
            tree.running()
        );
        assert_eq!(
            holder_path(link.as_os_str(), None, &root, &tree.running()),
            tree.running(),
            "the Service gets the same fallback"
        );
    }

    /// Only a path that names no file reads as missing. A read error of
    /// another kind is no missing file.
    ///
    /// Falsification: let every read error mark the file as missing. The
    /// file behind the closed folder then reads as missing, and the first
    /// assertion goes RED.
    #[test]
    fn only_an_absent_file_is_missing() {
        use std::os::unix::fs::PermissionsExt;
        let tree = LinkTree::new();
        let closed = tree.root().join("real");
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000))
            .expect("the folder closes");
        let behind = BinaryInfo::read(&ToolRunner, tree.running());
        std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o755))
            .expect("the folder opens");
        assert!(!behind.missing, "a closed folder is no proof");
        assert_eq!(behind.version_on_disk, None);
        let absent = BinaryInfo::read(&ToolRunner, tree.root().join("none/lptr"));
        assert!(absent.missing, "no file has the path");
    }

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

    /// The pid that a shell writes to `path`, within 5 s.
    #[cfg(target_os = "linux")]
    fn read_pid(path: &Path) -> libc::pid_t {
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(line) = std::fs::read_to_string(path)
                .ok()
                .and_then(|text| text.strip_suffix('\n').map(str::to_string))
            {
                return line.parse().expect("a pid");
            }
            assert!(
                Instant::now() < until,
                "the shell writes {}",
                path.display()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Send `SIGKILL` to `pid`, a process that this test started.
    #[cfg(target_os = "linux")]
    fn kill_pid(pid: libc::pid_t) {
        // SAFETY: `kill` only sends a signal and touches no memory of this
        // process. The pid is a process of this test that is not reaped.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    }

    /// End the child of a tool whose pid the tool wrote to `path`. A child
    /// of the tool is out of scope of the run, so the test ends it.
    #[cfg(target_os = "linux")]
    fn kill_tool_child(path: &Path) {
        if path.exists() {
            kill_pid(read_pid(path));
        }
    }

    /// A bounded run kills the tool if it still runs, and then reaps it.
    /// Each case ends on another path. The tool exits at once, and the
    /// call gives its output. The tool hangs past the bound. The tool
    /// exits while its child holds the streams. In the last two cases the
    /// call gives no output and ends at the bound.
    ///
    /// Falsification: in `stop_and_reap`, send no kill. The reap of the
    /// hung tool then waits 30 s, and the time assertion goes RED. In
    /// `stop_and_reap`, skip the wait after the kill. The hung tool is
    /// then not reaped, and the reap assertion goes RED. Let `read_until`
    /// wait with no deadline. The read of the hung tool then waits 30 s,
    /// and the time assertion goes RED. In `read_tool`, read with no
    /// deadline once the tool exits. The held case then gives output, and
    /// the output assertion goes RED.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_bounded_run_stops_and_reaps_the_tool_on_each_path() {
        let folder = tempfile::TempDir::new().expect("a temporary folder");
        let bound = Duration::from_secs(2);
        let cases = [
            ("exits", "echo $$ > \"$1\"; echo 'lptr 1.2.3'", true),
            ("hangs", "echo $$ > \"$1\"; exec sleep 30", false),
            (
                "holds",
                "echo $$ > \"$1\"; sleep 30 & echo $! > \"$1.child\"; echo 'lptr 1.2.3'",
                false,
            ),
        ];
        for (name, script, has_output) in cases {
            let pid_file = folder.path().join(name);
            let pid_path = pid_file.to_string_lossy().into_owned();
            let started = Instant::now();
            let result = ToolRunner.run_bounded("/bin/sh", &["-c", script, "sh", &pid_path], bound);
            let elapsed = started.elapsed();
            let pid = read_pid(&pid_file);
            let state = process_state(pid);
            if state.is_some() {
                kill_pid(pid);
            }
            kill_tool_child(&folder.path().join(format!("{name}.child")));
            assert_eq!(state, None, "{name}: the call kills and reaps the tool");
            let output = result.expect("the bounded run");
            assert_eq!(output.is_some(), has_output, "{name}: {output:?}");
            if let Some(output) = output {
                assert_eq!(output.code, 0, "{name}");
                assert_eq!(output.stdout, "lptr 1.2.3\n", "{name}");
                assert!(
                    elapsed < bound,
                    "{name}: the call ends at the exit: {elapsed:?}"
                );
            } else {
                assert!(
                    elapsed >= bound && elapsed < bound + Duration::from_secs(1),
                    "{name}: the call ends at the bound: {elapsed:?}"
                );
            }
        }
    }

    /// A reader that does not start ends the run with its error. Before
    /// the call returns, it kills and reaps the tool. The reader of each
    /// stream fails in turn, while the tool runs.
    ///
    /// Falsification: in `run_with_readers`, return the start error
    /// before `stop_and_reap`. The tool then stays alive, and the reap
    /// assertion goes RED. In `stop_and_reap`, skip the wait after the
    /// kill. The reap assertion also goes RED. In `stop_and_reap`, send
    /// no kill. The call then waits 30 s for the tool, and the time
    /// assertion goes RED.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_reader_that_does_not_start_stops_and_reaps_the_tool() {
        let folder = tempfile::TempDir::new().expect("a temporary folder");
        let bound = Duration::from_secs(2);
        for failing in [Stream::Stdout, Stream::Stderr] {
            let pid_file = folder.path().join(format!("{failing:?}"));
            let pid_path = pid_file.to_string_lossy().into_owned();
            let mut starts = Vec::new();
            let mut tool_pid = None;
            let started = Instant::now();
            let result = run_with_readers(
                "/bin/sh",
                &["-c", "echo $$ > \"$1\"; exec sleep 30", "sh", &pid_path],
                bound,
                |stream, pipe| {
                    starts.push(stream);
                    if stream == failing {
                        tool_pid = Some(read_pid(&pid_file));
                        return Err(std::io::Error::other("no reader thread"));
                    }
                    read_in_background(pipe)
                },
            );
            let elapsed = started.elapsed();
            let pid = tool_pid.expect("the failing reader reads the pid");
            let state = process_state(pid);
            if state.is_some() {
                kill_pid(pid);
            }
            assert_eq!(
                state, None,
                "{failing:?}: the call kills and reaps the tool"
            );
            match result {
                Err(ManagerError::Io { source, .. }) => {
                    assert_eq!(source.to_string(), "no reader thread", "{failing:?}")
                }
                other => panic!("{failing:?}: the start error, not {other:?}"),
            }
            let expected = match failing {
                Stream::Stdout => vec![Stream::Stdout],
                Stream::Stderr => vec![Stream::Stdout, Stream::Stderr],
            };
            assert_eq!(starts, expected, "{failing:?}: the started readers");
            assert!(
                elapsed < bound,
                "{failing:?}: the call does not wait for the bound: {elapsed:?}"
            );
        }
    }

    /// A read error of one stream ends the run with that error. This is
    /// also true when the other stream stays open past the bound. A child
    /// of the tool holds the other stream open. The read of each stream
    /// fails in turn. The call reaps the tool and ends at the bound at
    /// most.
    ///
    /// Falsification: in `read_tool`, look for a missing stream before
    /// the read errors. The call then gives no output and no error, and
    /// the error assertion goes RED for the stdout read. Make this change
    /// for the stderr read only. The error assertion then goes RED for
    /// the stderr read. Let `read_until` wait with no deadline. The
    /// stderr case then waits 30 s for the held stdout, and the time
    /// assertion goes RED.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_read_error_is_returned_when_the_other_stream_stays_open() {
        let folder = tempfile::TempDir::new().expect("a temporary folder");
        let bound = Duration::from_secs(2);
        for failing in [Stream::Stdout, Stream::Stderr] {
            let pid_file = folder.path().join(format!("{failing:?}"));
            let pid_path = pid_file.to_string_lossy().into_owned();
            let started = Instant::now();
            let result = run_with_readers(
                "/bin/sh",
                &[
                    "-c",
                    "echo $$ > \"$1\"; sleep 30 & echo $! > \"$1.child\"",
                    "sh",
                    &pid_path,
                ],
                bound,
                |stream, pipe| {
                    if stream != failing {
                        return read_in_background(pipe);
                    }
                    drop(pipe);
                    let (sender, receiver) = std::sync::mpsc::channel();
                    let _ = sender.send(Err(std::io::Error::other("the read failed")));
                    Ok(receiver)
                },
            );
            let elapsed = started.elapsed();
            let pid = read_pid(&pid_file);
            let state = process_state(pid);
            if state.is_some() {
                kill_pid(pid);
            }
            kill_tool_child(&PathBuf::from(format!("{pid_path}.child")));
            match result {
                Err(ManagerError::Io { source, .. }) => {
                    assert_eq!(source.to_string(), "the read failed", "{failing:?}")
                }
                other => panic!("{failing:?}: the read error, not {other:?}"),
            }
            assert_eq!(state, None, "{failing:?}: the call reaps the tool");
            assert!(
                elapsed < bound + Duration::from_secs(1),
                "{failing:?}: the call ends at the bound at most: {elapsed:?}"
            );
        }
    }
}
