//! The opt-in fixture log: one JSON line per start and stop of a test
//! process, and one per value that a case measured.
//!
//! Other work on the same host watches the processes and the listeners
//! that come and go. When the variable [`LOG_VAR`] names a file, the
//! fixtures of these tests append one JSON object per line to that file. A
//! fixture writes a `start` line when it starts or finds a process. It
//! writes a `stop` line when it ends one. Product code never writes this
//! log. Without the variable the log is off. A failed write prints one
//! warning line on stderr and never fails a test.
//!
//! Every `start` and `stop` line carries these keys:
//!
//! - `event`: `start` or `stop`.
//! - `round`: the value of [`ROUND_VAR`], or null.
//! - `host`: the host name.
//! - `time`: the UTC time of the write, in RFC 3339.
//! - `test`: the name of the test, or null.
//! - `pid`: the process ID.
//! - `start_time`: the kernel start time of the process in UTC RFC 3339.
//!   Linux reads it from `/proc`. Other systems give null.
//! - `exe`: the absolute path of the program. A start through the sandbox
//!   tool of macOS names the program that the tool runs.
//! - `args`: the arguments after the program.
//! - `listen`: the `address:port` values that the fixture knows.
//! - `config`: the configuration file of the process, or null.
//!
//! A `stop` line adds two keys. `end` is the observed end: `{"code": n}`,
//! `{"signal": n}`, `"not_a_child"` when the fixture cannot wait for the
//! process, `"in_process"` for a loopback listener of the test process
//! itself, or null when no end came inside the bound of the fixture.
//! `still_alive` tells whether the same process ID with the same start
//! time still runs right after the stop. A `stop` line alone records an
//! attempt; `still_alive: false` is the proof that the process is gone.
//!
//! A `note` line records a value that a case measured, such as the rate
//! of a transfer. It names no fixture process. It carries `event`,
//! `round`, `host`, `time`, `test`, and the `pid` of the test process,
//! then `name` and `value`. A case that reads its own notes writes them
//! through [`note_settings`]. With the log off, those notes go to a file
//! of the case.
//!
//! The tests of other crates take this file through a `path` attribute,
//! so it uses only the standard library, `libc`, and `serde_json`.

#![allow(dead_code)]

use std::ffi::OsString;
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};

use serde_json::{Value, json};

/// The variable that names the log file. An unset or empty value turns
/// the log off.
pub const LOG_VAR: &str = "LOOPTIER_FIXTURE_LOG";

/// The variable that names the test round in each line.
pub const ROUND_VAR: &str = "LOOPTIER_FIXTURE_ROUND";

/// The variable of the test runner that names the running test.
const TEST_NAME_VAR: &str = "NEXTEST_TEST_NAME";

/// The file name of the sandbox tool of macOS.
///
/// A fixture starts a Service without local discovery through this tool.
/// The tool replaces itself with the program that it wraps.
const SANDBOX_TOOL_NAME: &str = "sandbox-exec";

/// The options of the sandbox tool that take one value each.
const SANDBOX_VALUE_OPTIONS: [&str; 4] = ["-f", "-n", "-p", "-D"];

/// The settings of the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The file that takes the lines.
    pub path: PathBuf,
    /// The name of the test round, when one is set.
    pub round: Option<String>,
}

impl Settings {
    /// Read the settings from the environment. `None` means that the log
    /// is off.
    pub fn from_env() -> Option<Self> {
        Self::from_values(std::env::var_os(LOG_VAR), std::env::var(ROUND_VAR).ok())
    }

    /// Build the settings from the values of the two variables.
    ///
    /// An unset or empty path turns the log off. An empty round counts as
    /// no round.
    pub fn from_values(path: Option<OsString>, round: Option<String>) -> Option<Self> {
        let path = path.filter(|path| !path.is_empty())?;
        Some(Self {
            path: PathBuf::from(path),
            round: round.filter(|round| !round.is_empty()),
        })
    }

    /// Append one line to the log file.
    ///
    /// The answer is false when the write failed. The call then prints one
    /// warning line on stderr. It never panics.
    pub fn append(&self, line: &Value) -> bool {
        let mut text = line.to_string();
        text.push('\n');
        let written = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .and_then(|mut file| file.write_all(text.as_bytes()));
        match written {
            Ok(()) => true,
            Err(error) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "warning: the fixture log {} took no line: {error}",
                    self.path.display()
                );
                false
            }
        }
    }
}

/// Build one `note` line: a value that a case measured.
pub fn note_line(settings: &Settings, name: &str, value: Value) -> Value {
    let mut line = serde_json::Map::new();
    line.insert("event".into(), "note".into());
    line.insert("round".into(), settings.round.clone().into());
    line.insert("host".into(), host_name().into());
    line.insert("time".into(), now_rfc3339().into());
    line.insert("test".into(), test_name().into());
    line.insert("pid".into(), std::process::id().into());
    line.insert("name".into(), name.into());
    line.insert("value".into(), value);
    Value::Object(line)
}

/// The settings of a case that must keep its notes.
///
/// The log of [`LOG_VAR`] comes first. When that log is off, the notes go
/// to `fallback`, a file of the case. The case can then read its notes in
/// every run.
pub fn note_settings(fallback: &Path) -> Settings {
    Settings::from_env().unwrap_or_else(|| Settings {
        path: fallback.to_path_buf(),
        round: None,
    })
}

/// Write one `note` line to the log of `settings`.
pub fn log_note(settings: &Settings, name: &str, value: Value) {
    settings.append(&note_line(settings, name, value));
}

/// How a fixture saw a process end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The process exited with this code.
    Code(i32),
    /// A signal ended the process.
    Signal(i32),
    /// The process is no child of the test, so the fixture cannot wait for
    /// it.
    NotAChild,
    /// The fixture waited, and no end came inside its bound.
    Unobserved,
    /// The record names a listener of the test process itself. The
    /// listener closed, and the process runs on.
    InProcess,
}

impl End {
    /// The end that one exit status shows.
    pub fn of(status: ExitStatus) -> Self {
        match (status.code(), status.signal()) {
            (Some(code), _) => Self::Code(code),
            (None, Some(signal)) => Self::Signal(signal),
            (None, None) => Self::Unobserved,
        }
    }

    /// The end that the result of a wait shows.
    pub fn of_wait(status: std::io::Result<ExitStatus>) -> Self {
        status.map_or(Self::Unobserved, Self::of)
    }

    /// The JSON value of the `end` key.
    fn value(self) -> Value {
        match self {
            Self::Code(code) => json!({ "code": code }),
            Self::Signal(signal) => json!({ "signal": signal }),
            Self::NotAChild => json!("not_a_child"),
            Self::InProcess => json!("in_process"),
            Self::Unobserved => Value::Null,
        }
    }
}

/// One process that a fixture started or found.
///
/// The value keeps the facts of the start. The stop line thus names the
/// same process, and its start time tells a reused process ID apart.
#[derive(Debug, Clone)]
pub struct Tracked {
    /// The process ID.
    pid: i32,
    /// The kernel start of the process, in clock ticks after the boot.
    start_ticks: Option<u64>,
    /// The absolute path of the program.
    exe: String,
    /// The arguments after the program.
    args: Vec<String>,
    /// The `address:port` values that the fixture knows.
    listen: Vec<String>,
    /// The configuration file of the process.
    config: Option<String>,
}

impl Tracked {
    /// Take the facts of a child that a fixture started.
    ///
    /// A child that the sandbox tool wraps runs the wrapped program. The
    /// facts thus name that program and its own arguments.
    pub fn child(command: &Command, child: &Child) -> Self {
        let pid = i32::try_from(child.id()).unwrap_or(-1);
        let args: Vec<String> = command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        let (program, args) = running_program(Path::new(command.get_program()), &args);
        let exe = absolute_program(&program);
        Self {
            pid,
            start_ticks: process_state(pid).map(|state| state.start_ticks),
            exe,
            args,
            listen: Vec::new(),
            config: None,
        }
    }

    /// Take the facts of a process that a fixture found and did not start.
    pub fn found(pid: i32) -> Self {
        let (exe, args) = command_line(pid);
        Self {
            pid,
            start_ticks: process_state(pid).map(|state| state.start_ticks),
            exe,
            args,
            listen: Vec::new(),
            config: None,
        }
    }

    /// Add one `address:port` value that the process listens on.
    pub fn listen(mut self, address: impl Into<String>) -> Self {
        self.listen.push(address.into());
        self
    }

    /// Set the configuration file of the process.
    pub fn config(mut self, path: &Path) -> Self {
        self.config = Some(path.display().to_string());
        self
    }

    /// The process ID.
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// Write the `start` line, when the log is on.
    pub fn log_start(&self) {
        if let Some(settings) = Settings::from_env() {
            settings.append(&self.start_line(&settings));
        }
    }

    /// Write the `stop` line, when the log is on.
    ///
    /// The call checks right away whether the process still runs.
    pub fn log_stop(&self, end: End) {
        if let Some(settings) = Settings::from_env() {
            settings.append(&self.stop_line(&settings, end));
        }
    }

    /// Build the `start` line.
    pub fn start_line(&self, settings: &Settings) -> Value {
        Value::Object(self.common(settings, "start"))
    }

    /// Build the `stop` line, with the check whether the process still
    /// runs.
    pub fn stop_line(&self, settings: &Settings, end: End) -> Value {
        let mut line = self.common(settings, "stop");
        line.insert("end".into(), end.value());
        line.insert("still_alive".into(), self.still_alive().into());
        Value::Object(line)
    }

    /// The keys of every line.
    fn common(&self, settings: &Settings, event: &str) -> serde_json::Map<String, Value> {
        let mut line = serde_json::Map::new();
        line.insert("event".into(), event.into());
        line.insert("round".into(), settings.round.clone().into());
        line.insert("host".into(), host_name().into());
        line.insert("time".into(), now_rfc3339().into());
        line.insert("test".into(), test_name().into());
        line.insert("pid".into(), self.pid.into());
        line.insert(
            "start_time".into(),
            self.start_ticks.and_then(start_rfc3339).into(),
        );
        line.insert("exe".into(), self.exe.clone().into());
        line.insert("args".into(), self.args.clone().into());
        line.insert("listen".into(), self.listen.clone().into());
        line.insert("config".into(), self.config.clone().into());
        line
    }

    /// Report whether the same process still runs.
    ///
    /// A process that ended and waits for its parent counts as gone. On
    /// Linux the start time must also match, so a reused process ID
    /// counts as gone.
    pub fn still_alive(&self) -> bool {
        match (process_state(self.pid), self.start_ticks) {
            (Some(state), Some(ticks)) => state.running && state.start_ticks == ticks,
            (Some(state), None) => state.running,
            (None, _) => fallback_alive(self.pid),
        }
    }
}

/// The state of one process that `/proc` shows.
#[derive(Debug, Clone, Copy)]
struct ProcessState {
    /// Whether the process runs: it did not end.
    running: bool,
    /// The kernel start of the process, in clock ticks after the boot.
    start_ticks: u64,
}

/// Read the state of one process on Linux.
///
/// The name of the program stands in parentheses in field 2, and it may
/// hold spaces. The fields after the last `)` start with field 3, the
/// state. Field 22 is the start time.
#[cfg(target_os = "linux")]
fn process_state(pid: i32) -> Option<ProcessState> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let state = fields.first()?;
    let start_ticks = fields.get(22 - 3)?.parse().ok()?;
    Some(ProcessState {
        running: !matches!(*state, "Z" | "X"),
        start_ticks,
    })
}

/// Other systems have no `/proc` to read.
#[cfg(not(target_os = "linux"))]
fn process_state(_pid: i32) -> Option<ProcessState> {
    None
}

/// Report whether a process runs, without `/proc`.
///
/// On Linux a missing `/proc` entry means that the process is gone.
/// Elsewhere `ps` shows the state, and a process that ended and waits for
/// its parent counts as gone.
fn fallback_alive(pid: i32) -> bool {
    if cfg!(target_os = "linux") {
        return false;
    }
    let output = Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output();
    let Ok(output) = output else {
        return false;
    };
    let state = String::from_utf8_lossy(&output.stdout);
    let state = state.trim();
    !state.is_empty() && !state.starts_with('Z')
}

/// The program and the arguments that a started command runs.
///
/// The sandbox tool of macOS replaces itself with the program that it
/// wraps. A command `sandbox-exec [option value]... <program> [arg]...`
/// thus runs `<program>` with its own arguments. The answer names that
/// program and those arguments. Each option of the tool takes one value.
/// Every other command, and a tool command without a program, stays as
/// it is.
pub fn running_program(program: &Path, args: &[String]) -> (PathBuf, Vec<String>) {
    let unchanged = || (program.to_path_buf(), args.to_vec());
    if program
        .file_name()
        .is_none_or(|name| name != SANDBOX_TOOL_NAME)
    {
        return unchanged();
    }
    let mut rest = args;
    while let [option, _value, tail @ ..] = rest {
        if !SANDBOX_VALUE_OPTIONS.contains(&option.as_str()) {
            break;
        }
        rest = tail;
    }
    match rest {
        [wrapped, own @ ..] if !wrapped.starts_with('-') => (PathBuf::from(wrapped), own.to_vec()),
        _ => unchanged(),
    }
}

/// The absolute path of the program of a command.
///
/// A bare name comes from the first directory of `PATH` that holds it.
/// The start of the command found it there too. A path resolves its
/// links. A program that cannot resolve keeps the text of the command.
fn absolute_program(program: &Path) -> String {
    let bare = program.components().count() == 1 && !program.is_absolute();
    let found = if bare {
        std::env::var_os("PATH").and_then(|paths| {
            std::env::split_paths(&paths)
                .map(|dir| dir.join(program))
                .find(|candidate| candidate.is_file())
        })
    } else {
        Some(program.to_path_buf())
    };
    found
        .and_then(|path| std::fs::canonicalize(path).ok())
        .unwrap_or_else(|| program.to_path_buf())
        .display()
        .to_string()
}

/// Read the program and the arguments of a process that a fixture found.
#[cfg(target_os = "linux")]
fn command_line(pid: i32) -> (String, Vec<String>) {
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"))
        .map(|path| path.display().to_string())
        .unwrap_or_default();
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
    let args = cmdline
        .split(|byte| *byte == 0)
        .skip(1)
        .filter(|arg| !arg.is_empty())
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect();
    (exe, args)
}

/// Read the program and the arguments of a process through `ps`.
///
/// The words split at spaces, so a word with a space splits too.
#[cfg(not(target_os = "linux"))]
fn command_line(pid: i32) -> (String, Vec<String>) {
    let output = Command::new("ps")
        .args(["-ww", "-o", "args=", "-p", &pid.to_string()])
        .output();
    let text = output
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    let mut words = text.split_whitespace().map(str::to_string);
    let exe = words.next().unwrap_or_default();
    (exe, words.collect())
}

/// The host name, or an empty text when the system gives none.
fn host_name() -> String {
    let mut buffer = [0u8; 256];
    // SAFETY: `buffer` is a live local array, and the length passed is its
    // own length. `gethostname` writes at most that many bytes into it.
    let answer = unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) };
    if answer != 0 {
        return String::new();
    }
    let end = buffer
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(buffer.len());
    String::from_utf8_lossy(&buffer[..end]).into_owned()
}

/// The name of the running test.
///
/// The test runner names the test of its process in a variable. The
/// standard test harness names the thread of each test instead.
fn test_name() -> Option<String> {
    if let Some(name) = std::env::var(TEST_NAME_VAR)
        .ok()
        .filter(|name| !name.is_empty())
    {
        return Some(name);
    }
    std::thread::current()
        .name()
        .filter(|name| *name != "main")
        .map(str::to_string)
}

/// The time now, in UTC RFC 3339 with milliseconds.
fn now_rfc3339() -> String {
    let elapsed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    rfc3339(elapsed.as_secs(), elapsed.subsec_millis())
}

/// The kernel start time of a process in UTC RFC 3339, on Linux.
///
/// The start time counts clock ticks after the boot. `/proc/stat` gives
/// the boot time in seconds after the epoch.
#[cfg(target_os = "linux")]
fn start_rfc3339(ticks: u64) -> Option<String> {
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    let boot: u64 = stat
        .lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    // SAFETY: `sysconf` reads one system setting and touches no memory of
    // this process.
    let hertz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    let hertz = u64::try_from(hertz).ok().filter(|hertz| *hertz > 0)?;
    let millis = u32::try_from((ticks % hertz) * 1000 / hertz).ok()?;
    Some(rfc3339(boot + ticks / hertz, millis))
}

/// Other systems give no kernel start time here.
#[cfg(not(target_os = "linux"))]
fn start_rfc3339(_ticks: u64) -> Option<String> {
    None
}

/// Format seconds after the epoch as UTC RFC 3339 with milliseconds.
pub fn rfc3339(seconds: u64, millis: u32) -> String {
    let days = i64::try_from(seconds / 86_400).unwrap_or(0);
    let of_day = seconds % 86_400;
    let (year, month, day) = civil_date(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        of_day / 3600,
        of_day / 60 % 60,
        of_day % 60
    )
}

/// The civil date of a day count after 1970-01-01.
///
/// The method is the `civil_from_days` algorithm of Howard Hinnant.
fn civil_date(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}
