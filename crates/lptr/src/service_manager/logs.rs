//! `service logs`: the argument map of the platform log tool.
//!
//! On Linux the command wraps `journalctl --user -u lptr.service`. On
//! macOS it wraps `log show` and `log stream` with the subsystem
//! predicate. The builders here are pure functions over [`LogsArgs`], so
//! their tests run on both platforms. [`platform_tool`] selects the tool,
//! and [`LogTool::run`] runs it.

use super::{IoOperation, ManagerError, UNIT_NAME};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

/// The Linux tool.
pub const JOURNALCTL: &str = "journalctl";

/// The macOS tool.
pub const LOG_TOOL: &str = "log";

/// The subsystem of the unified log on macOS.
pub const OSLOG_SUBSYSTEM: &str = "dev.looptier.lptr";

/// The line count without `-n`: the last 100 lines.
pub const DEFAULT_LINES: u32 = 100;

/// The unit of a `--since` duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SinceUnit {
    /// Minutes.
    Minutes,
    /// Hours.
    Hours,
    /// Days.
    Days,
}

impl SinceUnit {
    /// The letter of the unit in the flag and in the tool arguments.
    pub fn letter(self) -> char {
        match self {
            SinceUnit::Minutes => 'm',
            SinceUnit::Hours => 'h',
            SinceUnit::Days => 'd',
        }
    }
}

/// The value of `--since`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Since {
    /// A span before now: `<N>m`, `<N>h`, or `<N>d`.
    Duration {
        /// The count.
        n: u32,
        /// The unit.
        unit: SinceUnit,
    },
    /// A timestamp `YYYY-MM-DD`, `YYYY-MM-DD HH:MM`, or
    /// `YYYY-MM-DD HH:MM:SS`.
    Timestamp(String),
}

impl Since {
    /// The span as the tools spell it: `10m`, `2h`, `1d`.
    fn span(n: u32, unit: SinceUnit) -> String {
        format!("{n}{}", unit.letter())
    }
}

/// Parse a `--since` value. The text of the error names the accepted
/// forms; clap prints it as a usage error.
pub fn parse_since(value: &str) -> Result<Since, String> {
    let value = value.trim();
    if let Some(since) = parse_duration(value) {
        return Ok(since);
    }
    if is_timestamp(value) {
        return Ok(Since::Timestamp(value.to_string()));
    }
    Err(format!(
        "{value:?} is not a duration (<N>m, <N>h, <N>d) or a timestamp \
         (YYYY-MM-DD, YYYY-MM-DD HH:MM, YYYY-MM-DD HH:MM:SS)"
    ))
}

/// `<N>m`, `<N>h`, or `<N>d` with `N` of at least one digit.
fn parse_duration(value: &str) -> Option<Since> {
    let (digits, letter) = value.split_at(value.len().checked_sub(1)?);
    let unit = match letter {
        "m" => SinceUnit::Minutes,
        "h" => SinceUnit::Hours,
        "d" => SinceUnit::Days,
        _ => return None,
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n = digits.parse().ok()?;
    Some(Since::Duration { n, unit })
}

/// `YYYY-MM-DD`, `YYYY-MM-DD HH:MM`, or `YYYY-MM-DD HH:MM:SS`, each field
/// digits of the fixed width.
fn is_timestamp(value: &str) -> bool {
    let (date, time) = match value.split_once(' ') {
        Some((date, time)) => (date, Some(time)),
        None => (value, None),
    };
    if !matches_pattern(date, &[4, 2, 2], '-') {
        return false;
    }
    match time {
        None => true,
        Some(time) => matches_pattern(time, &[2, 2], ':') || matches_pattern(time, &[2, 2, 2], ':'),
    }
}

/// `text` is digit groups of these widths with `separator` between them.
fn matches_pattern(text: &str, widths: &[usize], separator: char) -> bool {
    let parts: Vec<&str> = text.split(separator).collect();
    parts.len() == widths.len()
        && parts
            .iter()
            .zip(widths)
            .all(|(part, width)| part.len() == *width && part.bytes().all(|b| b.is_ascii_digit()))
}

/// The flags of one `service logs` call.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LogsArgs {
    /// `-n <N>`; `None` without the flag.
    pub lines: Option<u32>,
    /// `-f`.
    pub follow: bool,
    /// `--since <when>`.
    pub since: Option<Since>,
    /// `--json`.
    pub json: bool,
}

impl LogsArgs {
    /// The arguments of `journalctl` after the base
    /// `--user -u lptr.service --no-pager`.
    ///
    /// Without `-n` and `-f` the call takes `-n 100`. With `-f` alone the
    /// tool prints its own last lines first. A `-n` beside `-f` passes as
    /// given, so `-n 0 -f` prints only new lines. A duration passes as
    /// `--since -<N><unit>`; a timestamp passes as one argument. `--json`
    /// is `-o json`.
    pub fn journalctl_args(&self) -> Vec<String> {
        let mut args = vec![
            "--user".to_string(),
            "-u".to_string(),
            UNIT_NAME.to_string(),
            "--no-pager".to_string(),
        ];
        match (self.lines, self.follow) {
            (Some(n), _) => args.extend(["-n".to_string(), n.to_string()]),
            (None, false) => args.extend(["-n".to_string(), DEFAULT_LINES.to_string()]),
            (None, true) => {}
        }
        if self.follow {
            args.push("-f".to_string());
        }
        match &self.since {
            Some(Since::Duration { n, unit }) => {
                args.extend([
                    "--since".to_string(),
                    format!("-{}", Since::span(*n, *unit)),
                ]);
            }
            Some(Since::Timestamp(text)) => args.extend(["--since".to_string(), text.clone()]),
            None => {}
        }
        if self.json {
            args.extend(["-o".to_string(), "json".to_string()]);
        }
        args
    }

    /// The arguments of `log show` on macOS.
    ///
    /// The window is `--last 1h`, or the duration of `--since`, or
    /// `--start <timestamp>`. A timestamp `YYYY-MM-DD HH:MM` gains `:00`,
    /// because `log show` refuses it without seconds. The other forms
    /// pass as given. The style is `compact`, or `ndjson` with `--json`.
    /// The tool has no line count; the caller keeps the last N lines
    /// ([`LogsArgs::show_lines`]).
    pub fn log_show_args(&self) -> Vec<String> {
        let mut args = vec![
            "show".to_string(),
            "--predicate".to_string(),
            oslog_predicate(),
            "--info".to_string(),
            "--debug".to_string(),
        ];
        match &self.since {
            Some(Since::Duration { n, unit }) => {
                args.extend(["--last".to_string(), Since::span(*n, *unit)]);
            }
            Some(Since::Timestamp(text)) => args.extend(["--start".to_string(), log_start(text)]),
            None => args.extend(["--last".to_string(), "1h".to_string()]),
        }
        args.extend(["--style".to_string(), self.style().to_string()]);
        args
    }

    /// The arguments of `log stream` on macOS.
    pub fn log_stream_args(&self) -> Vec<String> {
        vec![
            "stream".to_string(),
            "--predicate".to_string(),
            oslog_predicate(),
            "--level".to_string(),
            "debug".to_string(),
            "--style".to_string(),
            self.style().to_string(),
        ]
    }

    /// The `log show` part of a macOS run.
    ///
    /// Without `-f` the CLI keeps the last N lines: `-n`, or 100 without
    /// it. With `-f`, `-n 0` and a call without `-n` and `--since` skip
    /// `show`. `-n <N>` keeps the last N lines. `--since` without `-n`
    /// prints every line of the window.
    pub fn show_lines(&self) -> ShowLines {
        match (self.follow, self.lines, &self.since) {
            (false, lines, _) => ShowLines::Last(lines.unwrap_or(DEFAULT_LINES)),
            (true, Some(0), _) => ShowLines::Skip,
            (true, Some(n), _) => ShowLines::Last(n),
            (true, None, Some(_)) => ShowLines::All,
            (true, None, None) => ShowLines::Skip,
        }
    }

    /// The `log` style word.
    fn style(&self) -> &'static str {
        if self.json { "ndjson" } else { "compact" }
    }
}

/// The lines of `log show` that one macOS run prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShowLines {
    /// The run makes no `log show` call.
    Skip,
    /// The CLI prints the last N lines of the output.
    Last(u32),
    /// The CLI prints every line of the output.
    All,
}

/// The predicate of the unified log for the Service.
fn oslog_predicate() -> String {
    format!("subsystem == \"{OSLOG_SUBSYSTEM}\"")
}

/// The `--start` value of `log show` for a `--since` timestamp.
///
/// `log show` refuses `YYYY-MM-DD HH:MM` with exit 64, so that form gains
/// `:00`. The date form and the form with seconds pass as given.
fn log_start(timestamp: &str) -> String {
    match timestamp.split_once(' ') {
        Some((_, time)) if matches_pattern(time, &[2, 2], ':') => format!("{timestamp}:00"),
        _ => timestamp.to_string(),
    }
}

/// The end of one `service logs` run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogsOutcome {
    /// The tool ran and exited with this code. A tool that a signal
    /// ended gives 128 plus the signal number, as a shell does.
    Exited(i32),
    /// The tool is not on `PATH`.
    ToolMissing,
}

/// The log tool of a platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogTool {
    /// `journalctl` of systemd on Linux.
    Journalctl,
    /// `log` of the unified log on macOS.
    Log,
}

impl LogTool {
    /// The name of the tool on `PATH`.
    pub fn name(self) -> &'static str {
        match self {
            LogTool::Journalctl => JOURNALCTL,
            LogTool::Log => LOG_TOOL,
        }
    }

    /// Run the tool with the argument map of `args`.
    ///
    /// The exit code of the tool is the result. A tool that is not on
    /// `PATH` is [`LogsOutcome::ToolMissing`]. Any other spawn failure is
    /// an IO error with the tool name.
    pub fn run(self, args: &LogsArgs) -> Result<LogsOutcome, ManagerError> {
        match self {
            LogTool::Journalctl => run_journalctl(args),
            LogTool::Log => run_log(args),
        }
    }
}

/// The log tool of this platform, or `None` on a platform without a
/// manager.
///
/// A build with the `test-util` feature reads
/// [`super::MANAGER_OVERRIDE_VAR`]. The value `launchd` selects `log` on
/// any platform, so the tests of the macOS map run on Linux.
pub fn platform_tool() -> Option<LogTool> {
    #[cfg(feature = "test-util")]
    if std::env::var_os(super::MANAGER_OVERRIDE_VAR).is_some_and(|value| value == "launchd") {
        return Some(LogTool::Log);
    }
    system_tool()
}

/// The log tool of the running Linux system.
#[cfg(target_os = "linux")]
fn system_tool() -> Option<LogTool> {
    Some(LogTool::Journalctl)
}

/// The log tool of the running macOS system.
#[cfg(target_os = "macos")]
fn system_tool() -> Option<LogTool> {
    Some(LogTool::Log)
}

/// This platform has no log tool.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn system_tool() -> Option<LogTool> {
    None
}

/// Run `journalctl` with the arguments of `args` and inherited stdio.
///
/// The exit code of the tool is the result. A tool that is not on
/// `PATH` is [`LogsOutcome::ToolMissing`]. Any other spawn failure is an
/// IO error with the tool name.
pub fn run_journalctl(args: &LogsArgs) -> Result<LogsOutcome, ManagerError> {
    run_tool(JOURNALCTL, &args.journalctl_args())
}

/// Run `log show`, `log stream`, or both, with the arguments of `args`.
///
/// [`LogsArgs::show_lines`] gives the `show` part. The CLI reads the
/// output of `show` and prints the lines that it keeps. Without `-f` the
/// exit code of `show` is the result. With `-f` a `show` that fails ends
/// the run with its code; else `stream` follows.
///
/// With `--json` the CLI reads the output of each call. It prints only
/// the lines that hold one log event ([`is_log_event`]). `log stream`
/// prints a text line before its events, and that line is not JSON.
/// `log show` ends with a summary object, and that object is not an
/// event. So `-n <N>` counts events only. Without `--json`, `stream`
/// runs with inherited stdio.
pub fn run_log(args: &LogsArgs) -> Result<LogsOutcome, ManagerError> {
    let keep = match args.show_lines() {
        ShowLines::Skip => None,
        ShowLines::Last(n) => Some(Some(n)),
        ShowLines::All => Some(None),
    };
    if let Some(keep) = keep {
        let outcome = run_piped(LOG_TOOL, &args.log_show_args(), args.json, keep)?;
        if !args.follow || outcome != LogsOutcome::Exited(0) {
            return Ok(outcome);
        }
    }
    if args.json {
        run_piped(LOG_TOOL, &args.log_stream_args(), true, None)
    } else {
        run_tool(LOG_TOOL, &args.log_stream_args())
    }
}

/// Run `tool` as a child with inherited stdio and wait for its end.
pub fn run_tool(tool: &str, args: &[String]) -> Result<LogsOutcome, ManagerError> {
    let status = Command::new(tool)
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status();
    match status {
        Ok(status) => Ok(LogsOutcome::Exited(exit_code(status))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(LogsOutcome::ToolMissing),
        Err(error) => Err(run_error(tool, error)),
    }
}

/// Run `tool` with stdout on a pipe, print its lines, and wait for its
/// end.
///
/// With `json` the CLI prints only the lines that hold one log event.
/// With `keep` the CLI prints the last `keep` lines after the end of the
/// output. Without `keep` it prints each line when the line arrives.
///
/// A failed read or write stops the copy. The CLI drops its pipe at the
/// end of the copy. It then sends the tool the signal of a closed pipe.
/// The tool ends at once. A reader such as `head -3` thus ends a stream
/// after one more event: the one whose write failed. The exit code of the
/// tool is the result in each case.
fn run_piped(
    tool: &str,
    args: &[String],
    json: bool,
    keep: Option<u32>,
) -> Result<LogsOutcome, ManagerError> {
    let spawned = Command::new(tool)
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LogsOutcome::ToolMissing);
        }
        Err(error) => return Err(run_error(tool, error)),
    };
    if let Some(pipe) = child.stdout.take() {
        // The copy owns the pipe and drops it at its end.
        let copied = copy_lines(
            BufReader::new(pipe),
            &mut std::io::stdout().lock(),
            json,
            keep,
        );
        // A reader that closed stdout fails the next write. The tool gets
        // the signal of a closed pipe now, not at its own next write.
        if copied.is_err() {
            end_tool(&mut child);
        }
    }
    let status = child.wait().map_err(|error| run_error(tool, error))?;
    Ok(LogsOutcome::Exited(exit_code(status)))
}

/// Send `child` the signal of a closed pipe, `SIGPIPE`.
///
/// A tool that writes to a closed pipe gets this signal from the kernel.
/// The call gives it at once, so the tool ends with the same code and
/// prints no further event. A tool that ignores the signal gets a failed
/// write next. The CLI then waits for the end of the tool. A signal to a
/// child that already exited has no effect.
///
/// The call sends the signal only while the pid of an exited child stays
/// taken ([`exited_child_keeps_pid`]). Otherwise it sends nothing. The
/// CLI dropped its end of the pipe. The next write of the tool thus gets
/// the signal from the kernel.
#[cfg(unix)]
fn end_tool(child: &mut std::process::Child) {
    if !exited_child_keeps_pid() {
        return;
    }
    let Ok(pid) = libc::pid_t::try_from(child.id()) else {
        return;
    };
    // SAFETY: the pid is the one of this child. The caller has not reaped
    // it, and the disposition of `SIGCHLD` lets no automatic reap free
    // it. No thread of the CLI changes that disposition. The kernel thus
    // keeps the pid for the child, and no other process gets the signal.
    unsafe {
        libc::kill(pid, libc::SIGPIPE);
    }
}

/// Report whether the pid of an exited child stays taken until a wait.
///
/// The answer reads the disposition of `SIGCHLD` in this process
/// ([`disposition_keeps_pid`]). A failed read gives false, so the
/// caller sends no signal.
#[cfg(unix)]
fn exited_child_keeps_pid() -> bool {
    // SAFETY: an all-zero `sigaction` is a valid value of the C struct.
    let mut current: libc::sigaction = unsafe { std::mem::zeroed() };
    // SAFETY: the new action is null. The call thus only writes the
    // current disposition into `current`, which lives for the call.
    let read = unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut current) };
    read == 0 && disposition_keeps_pid(&current)
}

/// Report whether a `SIGCHLD` disposition keeps the pid of an exited
/// child.
///
/// Under `SIG_IGN` or the `SA_NOCLDWAIT` flag the kernel reaps a child
/// at its end. Its pid is then free, and a new process can get it. Every
/// other disposition keeps the child as a zombie until a wait.
#[cfg(unix)]
fn disposition_keeps_pid(action: &libc::sigaction) -> bool {
    action.sa_sigaction != libc::SIG_IGN && action.sa_flags & libc::SA_NOCLDWAIT == 0
}

/// End `child`, the one form of the end on this platform.
#[cfg(not(unix))]
fn end_tool(child: &mut std::process::Child) {
    let _ = child.kill();
}

/// Copy the lines of `reader` to `out`, as [`run_piped`] says.
///
/// Each printed line ends with one newline, also a last line without
/// one. The bytes of a line pass as they are.
fn copy_lines<R: BufRead, W: Write>(
    mut reader: R,
    out: &mut W,
    json: bool,
    keep: Option<u32>,
) -> std::io::Result<()> {
    let limit = keep.map(|n| usize::try_from(n).unwrap_or(usize::MAX));
    let mut kept: VecDeque<Vec<u8>> = VecDeque::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        if reader.read_until(b'\n', &mut line)? == 0 {
            break;
        }
        if line.last() == Some(&b'\n') {
            line.pop();
        }
        if json && !is_log_event(&line) {
            continue;
        }
        match limit {
            None => write_line(out, &line)?,
            Some(0) => {}
            Some(limit) => {
                if kept.len() == limit {
                    kept.pop_front();
                }
                kept.push_back(std::mem::take(&mut line));
            }
        }
    }
    for line in &kept {
        write_line(out, line)?;
    }
    out.flush()
}

/// Write one line and its newline, and flush, so a stream shows each
/// event when it arrives.
fn write_line<W: Write>(out: &mut W, line: &[u8]) -> std::io::Result<()> {
    out.write_all(line)?;
    out.write_all(b"\n")?;
    out.flush()
}

/// True when `line` holds one JSON object that is a log event.
///
/// `log show --style ndjson` ends with a summary object such as
/// `{"count":120,"finished":1}`. An object with only the keys `count`
/// and `finished` is that summary and not an event.
fn is_log_event(line: &[u8]) -> bool {
    match serde_json::from_slice::<serde_json::Map<String, serde_json::Value>>(line) {
        Ok(object) => !is_show_summary(&object),
        Err(_) => false,
    }
}

/// True when `object` has the keys `count` and `finished` and no other.
fn is_show_summary(object: &serde_json::Map<String, serde_json::Value>) -> bool {
    object.len() == 2 && object.contains_key("count") && object.contains_key("finished")
}

/// The IO error of a failed run of `tool`.
fn run_error(tool: &str, source: std::io::Error) -> ManagerError {
    ManagerError::Io {
        operation: IoOperation::RunTool(tool.to_string()),
        source,
    }
}

/// The exit code of a finished tool. A tool that a signal ended gives
/// 128 plus the signal number, as a shell does. A status with neither
/// gives 1.
fn exit_code(status: std::process::ExitStatus) -> i32 {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    status.code().unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tool that a signal ends gives 128 plus the signal number. A
    /// tool that exits gives its code.
    ///
    /// Falsification: map a status without a code to -1 in `exit_code`.
    /// The signal assertion goes RED.
    #[cfg(unix)]
    #[test]
    fn a_tool_ended_by_a_signal_gives_128_plus_the_signal() {
        let outcome = run_tool("sh", &words(&["-c", "kill -TERM $$"])).expect("sh runs");
        assert_eq!(outcome, LogsOutcome::Exited(128 + libc::SIGTERM));
        let outcome = run_tool("sh", &words(&["-c", "exit 3"])).expect("sh runs");
        assert_eq!(outcome, LogsOutcome::Exited(3));
    }

    /// A disposition of `SIGCHLD` that reaps a child at its end frees
    /// the pid. `end_tool` then sends no signal. Every other disposition
    /// keeps the pid.
    ///
    /// Falsification: let `disposition_keeps_pid` ignore `SA_NOCLDWAIT`.
    /// The flag row goes RED. Let it ignore `SIG_IGN`, and the ignore row
    /// goes RED.
    #[cfg(unix)]
    #[test]
    fn a_reaping_disposition_of_sigchld_frees_the_pid() {
        // SAFETY: an all-zero `sigaction` is a valid value of the C struct.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = libc::SIG_DFL;
        assert!(disposition_keeps_pid(&action), "the default keeps the pid");
        action.sa_flags = libc::SA_RESTART;
        assert!(disposition_keeps_pid(&action), "another flag keeps the pid");
        action.sa_sigaction = libc::SIG_IGN;
        action.sa_flags = 0;
        assert!(!disposition_keeps_pid(&action), "SIG_IGN frees the pid");
        action.sa_sigaction = libc::SIG_DFL;
        action.sa_flags = libc::SA_NOCLDWAIT;
        assert!(
            !disposition_keeps_pid(&action),
            "SA_NOCLDWAIT frees the pid"
        );
    }

    /// Under the default disposition of `SIGCHLD`, `end_tool` ends a
    /// running child with `SIGPIPE`.
    ///
    /// Falsification: invert the disposition check in `end_tool`. The
    /// child then sleeps to its end with code 0, and the code assertion
    /// goes RED.
    #[cfg(unix)]
    #[test]
    fn end_tool_sends_sigpipe_under_the_default_disposition() {
        assert!(
            exited_child_keeps_pid(),
            "the test process keeps the default disposition"
        );
        let mut child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep starts");
        end_tool(&mut child);
        let status = child.wait().expect("the wait for the child");
        assert_eq!(exit_code(status), 128 + libc::SIGPIPE);
    }

    fn args(lines: Option<u32>, follow: bool, since: Option<&str>, json: bool) -> LogsArgs {
        LogsArgs {
            lines,
            follow,
            since: since.map(|value| parse_since(value).expect("a valid --since")),
            json,
        }
    }

    fn words(list: &[&str]) -> Vec<String> {
        list.iter().map(|word| word.to_string()).collect()
    }

    const BASE: [&str; 4] = ["--user", "-u", "lptr.service", "--no-pager"];
    const PREDICATE: &str = "subsystem == \"dev.looptier.lptr\"";

    /// Each row of the argument table gives the arguments of the
    /// specification for `journalctl`, `log show`, and `log stream`.
    /// The `--since` parser takes the three durations and the three
    /// timestamp forms, and refuses `soon`. `log show` gets `:00` after a
    /// minute timestamp only; `journalctl` gets each timestamp as given.
    ///
    /// Falsification: pass a duration as `--since 10m` without the
    /// minus. The duration row goes RED. Pass the minute timestamp to
    /// `log show` as given. The minute row of `log show` goes RED.
    #[test]
    fn argument_map_matches_the_spec() {
        let rows: [(LogsArgs, &[&str]); 8] = [
            (args(None, false, None, false), &["-n", "100"]),
            (args(Some(50), false, None, false), &["-n", "50"]),
            (args(None, true, None, false), &["-f"]),
            (args(Some(0), true, None, false), &["-n", "0", "-f"]),
            (args(Some(20), true, None, false), &["-n", "20", "-f"]),
            (
                args(None, false, Some("10m"), false),
                &["-n", "100", "--since", "-10m"],
            ),
            (
                args(None, false, Some("2026-10-10 12:00"), false),
                &["-n", "100", "--since", "2026-10-10 12:00"],
            ),
            (args(None, false, None, true), &["-n", "100", "-o", "json"]),
        ];
        for (logs, tail) in rows {
            let mut expected = words(&BASE);
            expected.extend(words(tail));
            assert_eq!(logs.journalctl_args(), expected, "{logs:?}");
        }
        assert_eq!(
            args(Some(0), true, Some("2h"), true).journalctl_args(),
            [
                &BASE[..],
                &["-n", "0", "-f", "--since", "-2h", "-o", "json"][..]
            ]
            .concat()
            .iter()
            .map(|word| word.to_string())
            .collect::<Vec<_>>()
        );

        let show_base = ["show", "--predicate", PREDICATE, "--info", "--debug"];
        let show_rows: [(LogsArgs, &[&str]); 7] = [
            (
                args(None, false, None, false),
                &["--last", "1h", "--style", "compact"],
            ),
            (
                args(Some(50), false, None, false),
                &["--last", "1h", "--style", "compact"],
            ),
            (
                args(None, false, Some("1d"), false),
                &["--last", "1d", "--style", "compact"],
            ),
            (
                args(None, false, Some("2026-10-10 12:00:00"), false),
                &["--start", "2026-10-10 12:00:00", "--style", "compact"],
            ),
            (
                args(None, false, Some("2026-10-10 12:05"), false),
                &["--start", "2026-10-10 12:05:00", "--style", "compact"],
            ),
            (
                args(None, false, Some("2026-10-10"), false),
                &["--start", "2026-10-10", "--style", "compact"],
            ),
            (
                args(None, false, None, true),
                &["--last", "1h", "--style", "ndjson"],
            ),
        ];
        for (logs, tail) in show_rows {
            let mut expected = words(&show_base);
            expected.extend(words(tail));
            assert_eq!(logs.log_show_args(), expected, "{logs:?}");
        }
        let show_rows: [(LogsArgs, ShowLines); 9] = [
            (args(None, false, None, false), ShowLines::Last(100)),
            (args(Some(50), false, None, false), ShowLines::Last(50)),
            (args(Some(0), false, None, false), ShowLines::Last(0)),
            (args(None, false, Some("10m"), false), ShowLines::Last(100)),
            (args(None, true, None, false), ShowLines::Skip),
            (args(Some(0), true, None, false), ShowLines::Skip),
            (args(Some(0), true, Some("2h"), false), ShowLines::Skip),
            (args(Some(20), true, None, false), ShowLines::Last(20)),
            (args(None, true, Some("2h"), true), ShowLines::All),
        ];
        for (logs, expected) in show_rows {
            assert_eq!(logs.show_lines(), expected, "{logs:?}");
        }

        assert_eq!(
            args(None, true, None, false).log_stream_args(),
            words(&[
                "stream",
                "--predicate",
                PREDICATE,
                "--level",
                "debug",
                "--style",
                "compact"
            ])
        );
        assert_eq!(
            args(None, true, None, true).log_stream_args(),
            words(&[
                "stream",
                "--predicate",
                PREDICATE,
                "--level",
                "debug",
                "--style",
                "ndjson"
            ])
        );

        assert_eq!(
            parse_since("10m"),
            Ok(Since::Duration {
                n: 10,
                unit: SinceUnit::Minutes
            })
        );
        assert_eq!(
            parse_since("2h"),
            Ok(Since::Duration {
                n: 2,
                unit: SinceUnit::Hours
            })
        );
        assert_eq!(
            parse_since("1d"),
            Ok(Since::Duration {
                n: 1,
                unit: SinceUnit::Days
            })
        );
        for stamp in ["2026-10-10", "2026-10-10 12:00", "2026-10-10 12:00:00"] {
            assert_eq!(parse_since(stamp), Ok(Since::Timestamp(stamp.to_string())));
        }
        for bad in [
            "soon",
            "m",
            "10",
            "10 m",
            "2026-10-1",
            "2026-10-10 12",
            "-10m",
            "10s",
        ] {
            assert!(parse_since(bad).is_err(), "{bad:?} must be refused");
        }
        assert!(parse_since("soon").unwrap_err().contains("soon"));
    }
}
