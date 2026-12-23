//! launchd: the LaunchAgent plist and `launchctl`.
//!
//! The Service runs as a per-user LaunchAgent in the domain of the GUI
//! login, `gui/<uid>`. The manager writes the plist under
//! `~/Library/LaunchAgents/` and drives the agent with `launchctl`.
//!
//! Each command reads `launchctl print` first and ends in the requested
//! state, as systemd does. `bootout` of an unloaded agent and `bootstrap`
//! of a loaded agent fail, so each command skips the call that its state
//! makes wrong. A start of a loaded agent that does not run uses
//! `kickstart` without `-k`.
//!
//! `bootout` returns before launchd removes the agent. Each `bootout`
//! therefore waits until `print` fails, within [`BOOTOUT_WAIT`].
//!
//! This module compiles on every target. The argument lists and the parse
//! of the `launchctl print` output are plain code. The tests run them with
//! a fake `launchctl` on `PATH`. Only the selection of launchd as the
//! manager of the running system is macOS-only.

use super::files::{LAUNCHD_LABEL, PLIST_NAME, Plist, launch_agents_dir, write_manager_file};
use super::{
    BinaryInfo, InstallReport, IoOperation, LastExit, Manager, ManagerError, ManagerStatus,
    Preflight, SessionCommand, ToolOutput, ToolRunner, current_uid,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The tool that drives launchd.
pub const LAUNCHCTL: &str = "launchctl";

/// The manager kind in `service status`.
pub const MANAGER_KIND: &str = "launchd";

/// The state word of `service status` when `launchctl print` exits 0.
pub const LOADED: &str = "loaded";

/// The state word of `service status` when `launchctl print` fails.
pub const NOT_LOADED: &str = "not loaded";

/// The `state` word of `launchctl print` for an agent that runs.
pub const RUNNING: &str = "running";

/// The bound for the removal of the agent after `bootout`.
///
/// `bootout` sends SIGTERM and returns at once. launchd keeps the label,
/// with the state `SIGTERMed`, until the process exits. After the exit
/// timeout of the agent, 5 seconds, launchd ends it with SIGKILL. The
/// bound is twice that time, so a loaded host has a margin.
pub const BOOTOUT_WAIT: Duration = Duration::from_secs(10);

/// The pause between two `print` calls of the wait after `bootout`.
pub const BOOTOUT_POLL_PAUSE: Duration = Duration::from_millis(100);

/// The `launchctl` argument lists of the agent of one user.
///
/// The domain is `gui/<uid>`. The service target is
/// `gui/<uid>/dev.looptier.lptr`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Calls {
    uid: u32,
}

impl Calls {
    /// The argument lists for the user with this uid.
    pub fn new(uid: u32) -> Self {
        Self { uid }
    }

    /// The domain of the GUI login: `gui/<uid>`.
    pub fn domain(&self) -> String {
        format!("gui/{}", self.uid)
    }

    /// The service target: `gui/<uid>/dev.looptier.lptr`.
    pub fn service(&self) -> String {
        format!("gui/{}/{LAUNCHD_LABEL}", self.uid)
    }

    /// `print <service>`: exit 0 means loaded.
    pub fn print(&self) -> Vec<String> {
        vec!["print".to_string(), self.service()]
    }

    /// `bootout <service>`: stop the agent and unload it.
    pub fn bootout(&self) -> Vec<String> {
        vec!["bootout".to_string(), self.service()]
    }

    /// `enable <service>`: permit the load.
    pub fn enable(&self) -> Vec<String> {
        vec!["enable".to_string(), self.service()]
    }

    /// `disable <service>`: refuse the load, also at the next login.
    pub fn disable(&self) -> Vec<String> {
        vec!["disable".to_string(), self.service()]
    }

    /// `bootstrap <domain> <plist>`: load the agent. `RunAtLoad` starts
    /// it.
    pub fn bootstrap(&self, plist: &Path) -> Vec<String> {
        vec![
            "bootstrap".to_string(),
            self.domain(),
            plist.to_string_lossy().into_owned(),
        ]
    }

    /// `kickstart -k <service>`: kill the running agent and start it
    /// again.
    pub fn kickstart(&self) -> Vec<String> {
        vec!["kickstart".to_string(), "-k".to_string(), self.service()]
    }

    /// `kickstart <service>`: start a loaded agent that does not run.
    /// Without `-k` launchd does not kill a running agent.
    pub fn kickstart_stopped(&self) -> Vec<String> {
        vec!["kickstart".to_string(), self.service()]
    }
}

/// The fields of one `launchctl print` output that `service status`
/// reads.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PrintFields {
    /// The `state` word, such as `running` or `not running`.
    pub state: Option<String>,
    /// The pid of the running agent.
    pub pid: Option<u32>,
    /// The last exit, when the agent exited before.
    pub last_exit: Option<LastExit>,
    /// The program path of the agent.
    pub program: Option<PathBuf>,
}

impl PrintFields {
    /// True when the `state` word is [`RUNNING`]. A missing state counts
    /// as not running.
    pub fn is_running(&self) -> bool {
        self.state.as_deref() == Some(RUNNING)
    }
}

/// Parse the output of `launchctl print <service>`.
///
/// The output is one block `<service> = { ... }`. Each field of the
/// service is one `key = value` line at the first level of the block.
/// A line that ends with `{` opens a nested block, and a line that starts
/// with `}` closes it. The opening line can also have the form
/// `key => {`. A nested block can repeat a key, such as `state` in a
/// coalition. The parse therefore reads the first level only.
///
/// `last exit code` holds a number, a number with a name such as
/// `78: EX_CONFIG`, or `(never exited)`. The parse takes the number.
/// After an end by a signal, launchd prints `last terminating signal`.
/// Its value holds the name and the number of the signal, such as
/// `Killed: 9`. The parse takes the number as a signal exit. A signal
/// wins over an exit code.
pub fn parse_print(text: &str) -> PrintFields {
    let mut fields = PrintFields::default();
    let mut exit_code = None;
    let mut signal = None;
    let mut depth = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('}') {
            depth = depth.saturating_sub(1);
            continue;
        }
        if line.ends_with('{') {
            depth += 1;
            continue;
        }
        if depth != 1 {
            continue;
        }
        let Some((key, value)) = line.split_once(" = ") else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match key {
            "state" => fields.state = Some(value.to_string()),
            "pid" => fields.pid = value.parse().ok(),
            "last exit code" => exit_code = parse_exit_code(value),
            "last terminating signal" => signal = parse_signal(value),
            "program" => fields.program = Some(PathBuf::from(value)),
            _ => {}
        }
    }
    fields.last_exit = signal
        .map(LastExit::Signal)
        .or(exit_code.map(LastExit::Code));
    fields
}

/// The number at the start of a `last exit code` value.
fn parse_exit_code(value: &str) -> Option<i32> {
    value.split(':').next()?.trim().parse().ok()
}

/// The number at the end of a `last terminating signal` value, such as
/// the 9 of `Killed: 9`.
fn parse_signal(value: &str) -> Option<i32> {
    value.rsplit(':').next()?.trim().parse().ok()
}

/// The launchd manager of one Service.
pub struct Launchd {
    runner: ToolRunner,
    plist: Plist,
    data_dir: PathBuf,
    calls: Calls,
}

impl Launchd {
    /// The manager for the Service of `data_dir`, started from `binary`.
    ///
    /// The plist names the data directory unless it is the HOME-based
    /// default. The agent carries no variable of the install shell.
    pub fn new(binary: PathBuf, data_dir: &Path) -> Self {
        Self {
            runner: ToolRunner,
            plist: Plist {
                binary,
                data_dir: super::custom_data_dir(data_dir),
            },
            data_dir: data_dir.to_path_buf(),
            calls: Calls::new(current_uid()),
        }
    }

    /// The path of the plist.
    fn plist_path(&self) -> Result<PathBuf, ManagerError> {
        let dir = launch_agents_dir().ok_or(ManagerError::NoHome)?;
        Ok(dir.join(PLIST_NAME))
    }

    /// Run `launchctl` with `args`. A missing tool is an IO failure that
    /// names the tool.
    fn run(&self, args: &[String]) -> Result<ToolOutput, ManagerError> {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        self.runner
            .run(LAUNCHCTL, &args)?
            .ok_or_else(|| ManagerError::Io {
                operation: IoOperation::RunTool(LAUNCHCTL.to_string()),
                source: std::io::Error::from(std::io::ErrorKind::NotFound),
            })
    }

    /// Run `launchctl` with `args` and fail on an error exit with
    /// `manager_failed`. The detail is the first stderr line, which names
    /// the cause.
    fn run_ok(&self, args: &[String]) -> Result<ToolOutput, ManagerError> {
        let output = self.run(args)?;
        if output.ok() {
            Ok(output)
        } else {
            Err(ManagerError::ManagerFailed {
                tool: LAUNCHCTL.to_string(),
                code: output.code,
                detail: output.first_stderr_line(),
            })
        }
    }

    /// The fields of `launchctl print`, or `None` when the agent is not
    /// loaded.
    fn print(&self) -> Result<Option<PrintFields>, ManagerError> {
        let output = self.run(&self.calls.print())?;
        Ok(output.ok().then(|| parse_print(&output.stdout)))
    }

    /// Run `bootout`, then wait until `print` fails.
    ///
    /// A `bootstrap` of the label fails with exit 5 while launchd still
    /// holds the agent. The wait thus keeps the next call, or the next
    /// command, from that failure. At [`BOOTOUT_WAIT`] the call fails with
    /// `manager_failed`. The error names the bound and the `state` word of
    /// the last `print`. `bootout` exited 0, so the error holds no exit
    /// code.
    fn bootout(&self) -> Result<(), ManagerError> {
        self.run_ok(&self.calls.bootout())?;
        let deadline = Instant::now() + BOOTOUT_WAIT;
        loop {
            let output = self.run(&self.calls.print())?;
            if !output.ok() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(ManagerError::BootoutPastBound {
                    secs: BOOTOUT_WAIT.as_secs(),
                    state: parse_print(&output.stdout).state,
                });
            }
            std::thread::sleep(BOOTOUT_POLL_PAUSE);
        }
    }

    /// True when `launchctl print` finds the agent.
    fn loaded(&self) -> Result<bool, ManagerError> {
        Ok(self.print()?.is_some())
    }

    /// A Service that answers while the agent does not run is outside
    /// launchd. This is true for an agent that is not loaded. It is also
    /// true for a loaded agent that does not run. A managed start would
    /// then fail on the lock.
    ///
    /// `fields` is the result of an earlier `print`.
    fn refuse_foreground_service(&self, fields: Option<&PrintFields>) -> Result<(), ManagerError> {
        let managed = fields.is_some_and(PrintFields::is_running);
        if managed || super::probe_service(&self.data_dir).is_none() {
            Ok(())
        } else {
            Err(ManagerError::ForegroundService)
        }
    }

    /// `enable`, then the call that makes the agent run.
    ///
    /// `fields` is the result of an earlier `print`. An agent that is not
    /// loaded gets `bootstrap` of the plist. A loaded agent refuses a
    /// second `bootstrap`. A loaded agent that does not run therefore gets
    /// `kickstart` without `-k`. A running agent needs no other call.
    fn enable_and_run(
        &self,
        plist: &Path,
        fields: Option<&PrintFields>,
    ) -> Result<(), ManagerError> {
        self.run_ok(&self.calls.enable())?;
        match fields {
            None => {
                self.run_ok(&self.calls.bootstrap(plist))?;
            }
            Some(fields) if !fields.is_running() => {
                self.run_ok(&self.calls.kickstart_stopped())?;
            }
            Some(_) => {}
        }
        Ok(())
    }
}

impl Manager for Launchd {
    fn name(&self) -> &'static str {
        LAUNCHD_LABEL
    }

    fn file_text(&self) -> String {
        self.plist.text()
    }

    fn file_path(&self) -> Result<PathBuf, ManagerError> {
        self.plist_path()
    }

    fn install_files(&self) -> Result<Vec<(PathBuf, String)>, ManagerError> {
        Ok(vec![(self.plist_path()?, self.plist.text())])
    }

    fn preflight(&self) -> Result<Preflight, ManagerError> {
        let path = self.plist_path()?;
        let installed = path.is_file();
        Ok(Preflight { path, installed })
    }

    fn ends_sessions(&self, _command: SessionCommand) -> bool {
        // `AbandonProcessGroup` keeps the holder alive when launchd stops
        // the agent. The holder is no launchd job, so no command ends it.
        false
    }

    fn install(&self, preflight: &Preflight, _force: bool) -> Result<InstallReport, ManagerError> {
        let path = preflight.path().to_path_buf();
        let fields = self.print()?;
        self.refuse_foreground_service(fields.as_ref())?;
        if fields.is_some() {
            // A loaded label refuses a second `bootstrap`, so the old
            // agent goes first.
            self.bootout()?;
        }
        write_manager_file(&path, &self.plist.text())?;
        self.run_ok(&self.calls.enable())?;
        self.run_ok(&self.calls.bootstrap(&path))?;
        Ok(InstallReport {
            path,
            reinstalled: preflight.is_installed(),
            linger: None,
            holder_socket_kept: false,
        })
    }

    fn uninstall(&self, preflight: &Preflight) -> Result<(), ManagerError> {
        let path = preflight.require_installed()?;
        // The plist stays until the agent is out, so a failed `bootout`
        // can run again. An agent that is not loaded needs no `bootout`.
        if self.loaded()? {
            self.bootout()?;
        }
        fs::remove_file(path).map_err(|source| ManagerError::Io {
            operation: IoOperation::RemoveFile(path.to_path_buf()),
            source,
        })
    }

    fn start(&self, preflight: &Preflight) -> Result<(), ManagerError> {
        let path = preflight.require_installed()?;
        let fields = self.print()?;
        self.refuse_foreground_service(fields.as_ref())?;
        self.enable_and_run(path, fields.as_ref())
    }

    fn stop(&self, preflight: &Preflight) -> Result<(), ManagerError> {
        preflight.require_installed()?;
        // An agent that is not loaded is already out; `disable` still
        // keeps it down at the next login.
        if self.loaded()? {
            self.bootout()?;
        }
        self.run_ok(&self.calls.disable())?;
        Ok(())
    }

    fn restart(&self, preflight: &Preflight) -> Result<(), ManagerError> {
        let path = preflight.require_installed()?;
        // `kickstart` needs a loaded agent. An agent that is not loaded
        // gets the calls of a start instead.
        if self.loaded()? {
            self.run_ok(&self.calls.kickstart())?;
            Ok(())
        } else {
            self.enable_and_run(path, None)
        }
    }

    fn status(&self) -> Result<ManagerStatus, ManagerError> {
        let installed = self.plist_path()?.is_file();
        let mut status = ManagerStatus {
            kind: MANAGER_KIND,
            name: LAUNCHD_LABEL.to_string(),
            installed,
            enabled: None,
            active_state: None,
            sub_state: None,
            pid: None,
            // launchd keeps no restart count.
            restarts: None,
            last_exit: None,
            binary: None,
        };
        if !installed {
            return Ok(status);
        }
        let Some(fields) = self.print()? else {
            status.active_state = Some(NOT_LOADED.to_string());
            // launchd names no program of an agent that is not loaded. The
            // installed plist names it, so a removed binary still shows.
            status.binary = std::fs::read_to_string(self.plist_path()?)
                .ok()
                .and_then(|text| super::files::plist_program(&text))
                .map(BinaryInfo::read);
            return Ok(status);
        };
        status.active_state = Some(LOADED.to_string());
        status.sub_state = fields.state;
        status.pid = fields.pid;
        status.last_exit = fields.last_exit;
        status.binary = fields.program.map(BinaryInfo::read);
        Ok(status)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `launchctl print` output of the running LoopTier agent. The text
    /// is a copy of a sample of macOS 26.6.1. Only the home folder, the
    /// data folder, the program path, and the socket name are replaced.
    /// Nested blocks repeat `state`, and some use the form `key => value`.
    const PRINT_RUNNING: &str = "gui/501/dev.looptier.lptr = {\n\
        \tactive count = 1\n\
        \tpath = /Users/tester/Library/LaunchAgents/dev.looptier.lptr.plist\n\
        \ttype = LaunchAgent\n\
        \tstate = running\n\
        \n\
        \tprogram = /usr/local/bin/lptr\n\
        \targuments = {\n\
        \t\t/usr/local/bin/lptr\n\
        \t\tservice\n\
        \t\trun\n\
        \t}\n\
        \n\
        \tinherited environment = {\n\
        \t\tSSH_AUTH_SOCK => /var/run/com.apple.launchd.AbCdEfGhIj/Listeners\n\
        \t}\n\
        \n\
        \tdefault environment = {\n\
        \t\tPATH => /usr/bin:/bin:/usr/sbin:/sbin\n\
        \t}\n\
        \n\
        \tenvironment = {\n\
        \t\tOSLogRateLimit => 64\n\
        \t\tLPTR_DATA_DIR => /Users/tester/lptr-data\n\
        \t\tXPC_SERVICE_NAME => dev.looptier.lptr\n\
        \t}\n\
        \n\
        \tdomain = gui/501 [100015]\n\
        \tasid = 100015\n\
        \tminimum runtime = 10\n\
        \texit timeout = 5\n\
        \truns = 1\n\
        \tpid = 25950\n\
        \timmediate reason = speculative\n\
        \tforks = 0\n\
        \texecs = 1\n\
        \tinitialized = 1\n\
        \ttrampolined = 1\n\
        \tstarted suspended = 0\n\
        \tproxy started suspended = 0\n\
        \tchecked allocations = 0 (queried = 1)\n\
        \tchecked allocations reason = no host\n\
        \tchecked allocations flags = 0x0\n\
        \tlast exit code = (never exited)\n\
        \n\
        \tsemaphores = {\n\
        \t\tsuccessful exit => 0\n\
        \t}\n\
        \n\
        \tresource coalition = {\n\
        \t\tID = 178880\n\
        \t\ttype = resource\n\
        \t\tstate = active\n\
        \t\tactive count = 1\n\
        \t\tname = dev.looptier.lptr\n\
        \t}\n\
        \n\
        \tjetsam coalition = {\n\
        \t\tID = 178881\n\
        \t\ttype = jetsam\n\
        \t\tstate = active\n\
        \t\tactive count = 1\n\
        \t\tname = dev.looptier.lptr\n\
        \t}\n\
        \n\
        \tspawn type = interactive (4)\n\
        \tjetsam priority = 40\n\
        \tjetsam memory limit (active) = (unlimited)\n\
        \tjetsam memory limit (inactive) = (unlimited)\n\
        \tjetsamproperties category = daemon\n\
        \tjetsam thread limit = 32\n\
        \tcpumon = default\n\
        \tjob state = running\n\
        \n\
        \tproperties = runatload | abandon process group | inferred program\n\
        }\n";

    /// The output of an agent that is loaded and not running. The layout
    /// follows the same sample; the values are made up.
    const PRINT_STOPPED: &str = "gui/501/dev.looptier.lptr = {\n\
        \tactive count = 0\n\
        \ttype = LaunchAgent\n\
        \tstate = not running\n\
        \n\
        \tprogram = /usr/local/bin/lptr\n\
        \truns = 3\n\
        \tlast exit code = (never exited)\n\
        \n\
        \tjetsam coalition = {\n\
        \t\tstate = active\n\
        \t}\n\
        }\n";

    /// The `launchctl print` output of the LoopTier agent after a SIGKILL.
    /// launchd started the agent again, so it runs with a new pid. The text
    /// is a copy of a sample of macOS 26.6.1. Only the home folder, the
    /// data folder, the program path, and the socket name are replaced.
    /// The output has no `last exit code` line.
    const PRINT_KILLED: &str = "gui/501/dev.looptier.lptr = {\n\
        \tactive count = 1\n\
        \tpath = /Users/tester/Library/LaunchAgents/dev.looptier.lptr.plist\n\
        \ttype = LaunchAgent\n\
        \tstate = running\n\
        \n\
        \tprogram = /usr/local/bin/lptr\n\
        \targuments = {\n\
        \t\t/usr/local/bin/lptr\n\
        \t\tservice\n\
        \t\trun\n\
        \t}\n\
        \n\
        \tinherited environment = {\n\
        \t\tSSH_AUTH_SOCK => /var/run/com.apple.launchd.AbCdEfGhIj/Listeners\n\
        \t}\n\
        \n\
        \tdefault environment = {\n\
        \t\tPATH => /usr/bin:/bin:/usr/sbin:/sbin\n\
        \t}\n\
        \n\
        \tenvironment = {\n\
        \t\tOSLogRateLimit => 64\n\
        \t\tLPTR_DATA_DIR => /Users/tester/lptr-data\n\
        \t\tXPC_SERVICE_NAME => dev.looptier.lptr\n\
        \t}\n\
        \n\
        \tdomain = gui/501 [100015]\n\
        \tasid = 100015\n\
        \tminimum runtime = 10\n\
        \texit timeout = 5\n\
        \truns = 3\n\
        \tpid = 20034\n\
        \timmediate reason = semaphore\n\
        \tforks = 0\n\
        \texecs = 1\n\
        \tinitialized = 1\n\
        \ttrampolined = 1\n\
        \tstarted suspended = 0\n\
        \tproxy started suspended = 0\n\
        \tchecked allocations = 0 (queried = 1)\n\
        \tchecked allocations reason = no host\n\
        \tchecked allocations flags = 0x0\n\
        \tlast terminating signal = Killed: 9\n\
        \n\
        \tsemaphores = {\n\
        \t\tsuccessful exit => 0\n\
        \t}\n\
        \n\
        \tresource coalition = {\n\
        \t\tID = 178752\n\
        \t\ttype = resource\n\
        \t\tstate = active\n\
        \t\tactive count = 1\n\
        \t\tname = dev.looptier.lptr\n\
        \t}\n\
        \n\
        \tjetsam coalition = {\n\
        \t\tID = 178753\n\
        \t\ttype = jetsam\n\
        \t\tstate = active\n\
        \t\tactive count = 1\n\
        \t\tname = dev.looptier.lptr\n\
        \t}\n\
        \n\
        \tspawn type = interactive (4)\n\
        \tjetsam priority = 40\n\
        \tjetsam memory limit (active) = (unlimited)\n\
        \tjetsam memory limit (inactive) = (unlimited)\n\
        \tjetsamproperties category = daemon\n\
        \tjetsam thread limit = 32\n\
        \tcpumon = default\n\
        \tjob state = running\n\
        \n\
        \tproperties = runatload | abandon process group | inferred program\n\
        }\n";

    /// An output with a nested block that opens with `key => {`. The
    /// first-level fields stand after that block. The layout and the
    /// values are made up.
    const PRINT_ARROW_BLOCK: &str = "gui/501/dev.looptier.lptr = {\n\
        \tstate = running\n\
        \tevent triggers = {\n\
        \t\tdev.example.trigger => {\n\
        \t\t\tstate = waiting\n\
        \t\t}\n\
        \t\tstate = armed\n\
        \t}\n\
        \tpid = 4242\n\
        \tlast exit code = 0\n\
        }\n";

    /// Each argument list matches the macOS column of the manager table.
    ///
    /// Falsification: let `bootstrap` take the service target. The
    /// bootstrap assertion goes RED.
    #[test]
    fn the_calls_match_the_manager_table() {
        let calls = Calls::new(501);
        let plist = Path::new("/Users/tester/Library/LaunchAgents/dev.looptier.lptr.plist");
        assert_eq!(calls.print(), ["print", "gui/501/dev.looptier.lptr"]);
        assert_eq!(calls.bootout(), ["bootout", "gui/501/dev.looptier.lptr"]);
        assert_eq!(calls.enable(), ["enable", "gui/501/dev.looptier.lptr"]);
        assert_eq!(calls.disable(), ["disable", "gui/501/dev.looptier.lptr"]);
        assert_eq!(
            calls.bootstrap(plist),
            [
                "bootstrap",
                "gui/501",
                "/Users/tester/Library/LaunchAgents/dev.looptier.lptr.plist"
            ]
        );
        assert_eq!(
            calls.kickstart(),
            ["kickstart", "-k", "gui/501/dev.looptier.lptr"]
        );
        assert_eq!(
            calls.kickstart_stopped(),
            ["kickstart", "gui/501/dev.looptier.lptr"]
        );
    }

    /// The parse reads four fields of the first level of the real sample.
    /// These are the state, the pid, the last exit, and the program. The
    /// `state` of a nested coalition does not replace the state of the
    /// agent.
    ///
    /// Falsification: drop the depth check in `parse_print`. The nested
    /// `state = active` then wins, and the first assertion goes RED.
    #[test]
    fn print_parse_reads_the_first_level() {
        let running = parse_print(PRINT_RUNNING);
        assert_eq!(running.state.as_deref(), Some("running"));
        assert_eq!(running.pid, Some(25950));
        assert_eq!(running.last_exit, None, "never exited is no exit");
        assert_eq!(running.program, Some(PathBuf::from("/usr/local/bin/lptr")));

        assert!(running.is_running());

        let stopped = parse_print(PRINT_STOPPED);
        assert_eq!(stopped.state.as_deref(), Some("not running"));
        assert!(!stopped.is_running());
        assert_eq!(stopped.pid, None);
        assert_eq!(stopped.last_exit, None, "never exited is no exit");
        assert_eq!(parse_print(""), PrintFields::default());
    }

    /// A nested block that opens without ` = ` raises the depth. The
    /// `state` lines inside it stay out, and the first-level fields after
    /// it stay in.
    ///
    /// Falsification: let the depth rise only on a line with ` = ` that
    /// ends with `{`. The pid assertion goes RED.
    #[test]
    fn print_parse_counts_a_block_without_an_equals_sign() {
        let fields = parse_print(PRINT_ARROW_BLOCK);
        assert_eq!(fields.pid, Some(4242), "the pid after the block");
        assert_eq!(fields.state.as_deref(), Some("running"));
        assert_eq!(fields.last_exit, Some(LastExit::Code(0)));
    }

    /// The exit code takes the number of each value form.
    #[test]
    fn exit_code_reads_each_value_form() {
        assert_eq!(parse_exit_code("0"), Some(0));
        assert_eq!(parse_exit_code("78: EX_CONFIG"), Some(78));
        assert_eq!(parse_exit_code("(never exited)"), None);
        assert_eq!(parse_exit_code(""), None);
    }

    /// The real sample after a SIGKILL holds `last terminating signal =
    /// Killed: 9` and no exit code. The parse gives the signal exit 9,
    /// with the state and the pid of the new process.
    ///
    /// Falsification: drop the `last terminating signal` arm of
    /// `parse_print`. The last exit assertion goes RED.
    #[test]
    fn print_parse_reads_the_terminating_signal() {
        let killed = parse_print(PRINT_KILLED);
        assert_eq!(killed.last_exit, Some(LastExit::Signal(9)));
        assert_eq!(killed.state.as_deref(), Some("running"));
        assert_eq!(killed.pid, Some(20034));

        // A signal wins over an exit code in either order.
        let both = "gui/501/dev.looptier.lptr = {\n\
            \tlast exit code = 1\n\
            \tlast terminating signal = Terminated: 15\n\
            }\n";
        assert_eq!(parse_print(both).last_exit, Some(LastExit::Signal(15)));
        let both = "gui/501/dev.looptier.lptr = {\n\
            \tlast terminating signal = Terminated: 15\n\
            \tlast exit code = 1\n\
            }\n";
        assert_eq!(parse_print(both).last_exit, Some(LastExit::Signal(15)));
    }

    /// The signal takes the number after the name of the signal.
    #[test]
    fn signal_reads_the_number_after_the_name() {
        assert_eq!(parse_signal("Killed: 9"), Some(9));
        assert_eq!(parse_signal("Abort trap: 6"), Some(6));
        assert_eq!(parse_signal("9"), Some(9));
        assert_eq!(parse_signal("Killed"), None);
        assert_eq!(parse_signal(""), None);
    }
}
