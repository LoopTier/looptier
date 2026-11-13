//! The probe of the executable of an Agent.
//!
//! The probe finds the path of the executable and runs it with the
//! version flag of its type and no other argument. The path is the
//! configured path, or the first match of the executable name on the
//! `PATH` of the Service. After the `PATH` the search reads three
//! folders of the Service user: `/opt/homebrew/bin`, `/usr/local/bin`,
//! and `~/.local/bin`.
//!
//! The process gets the environment of the Service, the null device on
//! stdin, and the working directory `/`. It runs in a process group of
//! its own. At the bound of 5 s the probe ends that group. The result is
//! `available` on exit 0 inside the bound. Every other end is
//! `unavailable` with one cause word. The probe never caches a result.
//!
//! The custom type has no version flag. Its probe checks that the
//! configured path exists with the executable bit, and runs nothing.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use lptr_ipc::Availability;
use tokio::io::AsyncReadExt;

use crate::model::AgentType;

/// The bound of one probe.
pub const PROBE_BOUND: Duration = Duration::from_secs(5);

/// The longest version text, in characters.
pub const MAX_VERSION_CHARS: usize = 64;

/// The most stdout bytes that a probe keeps. The probe reads and drops
/// the rest, so the process never waits on a full pipe.
const STDOUT_KEEP_BYTES: usize = 4_096;

/// The longest wait for the end of a killed probe.
const REAP_BOUND: Duration = Duration::from_secs(1);

/// The state word of a probe that found a working executable.
pub const STATE_AVAILABLE: &str = "available";
/// The state word of every other probe end.
pub const STATE_UNAVAILABLE: &str = "unavailable";
/// The state word of an entry of a type that this build does not know.
/// No probe runs for it.
pub const STATE_UNSUPPORTED: &str = "unsupported";

/// The cause word of a path that does not exist.
pub const CAUSE_NOT_FOUND: &str = "not_found";
/// The cause word of a file without the executable bit, or one that the
/// system does not run.
pub const CAUSE_NOT_EXECUTABLE: &str = "not_executable";
/// The cause word of a probe that reached its bound.
pub const CAUSE_TIMEOUT: &str = "timeout";

/// The folders of the search after the `PATH`, in order.
///
/// A folder that starts with `~/` is below the home of the Service user.
pub const EXTRA_FOLDERS: [&str; 3] = ["/opt/homebrew/bin", "/usr/local/bin", "~/.local/bin"];

/// The environment of a search: the `PATH` and the home of the Service
/// user.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchEnv {
    /// The value of `PATH`.
    pub path_var: Option<OsString>,
    /// The home of the Service user.
    pub home: Option<PathBuf>,
}

impl SearchEnv {
    /// The environment of this process: its `PATH`, and its `HOME`, else
    /// the passwd entry of its UID.
    pub fn of_process() -> Self {
        Self {
            path_var: std::env::var_os("PATH"),
            home: dirs::home_dir(),
        }
    }

    /// The folders of the search, in order: each `PATH` folder, then the
    /// three folders of [`EXTRA_FOLDERS`].
    ///
    /// An empty part of the `PATH` names no folder here. The probe runs
    /// in `/`, so a relative folder would read another place than the
    /// Service sees.
    pub fn folders(&self) -> Vec<PathBuf> {
        let mut folders: Vec<PathBuf> = self
            .path_var
            .as_deref()
            .map(|value| {
                std::env::split_paths(value)
                    .filter(|folder| folder.is_absolute())
                    .collect()
            })
            .unwrap_or_default();
        for extra in EXTRA_FOLDERS {
            match extra.strip_prefix("~/") {
                Some(rest) => {
                    if let Some(home) = &self.home {
                        folders.push(home.join(rest));
                    }
                }
                None => folders.push(PathBuf::from(extra)),
            }
        }
        folders
    }
}

/// What the search found.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Search {
    /// A regular file with the executable bit.
    Executable(PathBuf),
    /// A file without the executable bit, and no better match.
    NotExecutable(PathBuf),
    /// Nothing. The value is the configured path, when one was set.
    NotFound(Option<PathBuf>),
}

/// Whether a path is a regular file with an executable bit.
///
/// The read follows a link, as the start of the process does.
fn is_executable(path: &Path) -> Option<bool> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = std::fs::metadata(path).ok()?;
    Some(metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

/// Find the executable of one entry.
fn find(agent_type: &AgentType, exec: Option<&str>, env: &SearchEnv) -> Search {
    if let Some(exec) = exec {
        let path = PathBuf::from(exec);
        return match is_executable(&path) {
            Some(true) => Search::Executable(path),
            Some(false) => Search::NotExecutable(path),
            None => Search::NotFound(Some(path)),
        };
    }
    let Some(name) = agent_type.executable() else {
        return Search::NotFound(None);
    };
    let mut first_plain = None;
    for folder in env.folders() {
        let candidate = folder.join(name);
        match is_executable(&candidate) {
            Some(true) => return Search::Executable(candidate),
            Some(false) => {
                first_plain.get_or_insert(candidate);
            }
            None => {}
        }
    }
    match first_plain {
        Some(path) => Search::NotExecutable(path),
        None => Search::NotFound(None),
    }
}

/// The path of the executable of one entry, with no run.
///
/// The search is the one of [`probe`]: the configured path, else the
/// first match on the search folders. The answer is nothing when no
/// regular file with the executable bit matches.
pub fn locate(agent_type: &AgentType, exec: Option<&str>, env: &SearchEnv) -> Option<PathBuf> {
    match find(agent_type, exec, env) {
        Search::Executable(path) => Some(path),
        Search::NotExecutable(_) | Search::NotFound(_) => None,
    }
}

/// An `unavailable` result with the path and one cause.
fn unavailable(path: Option<&Path>, cause: impl Into<String>) -> Availability {
    Availability {
        state: STATE_UNAVAILABLE.to_string(),
        path: path.map(|path| path.display().to_string()),
        version: None,
        cause: Some(cause.into()),
    }
}

/// The result of an entry of a type that this build does not know.
pub fn unsupported() -> Availability {
    Availability {
        state: STATE_UNSUPPORTED.to_string(),
        path: None,
        version: None,
        cause: None,
    }
}

/// Probe the executable of one entry.
pub async fn probe(agent_type: &AgentType, exec: Option<&str>, env: &SearchEnv) -> Availability {
    if !agent_type.is_known() {
        return unsupported();
    }
    let path = match find(agent_type, exec, env) {
        Search::Executable(path) => path,
        Search::NotExecutable(path) => return unavailable(Some(&path), CAUSE_NOT_EXECUTABLE),
        Search::NotFound(path) => return unavailable(path.as_deref(), CAUSE_NOT_FOUND),
    };
    let Some(flag) = agent_type.version_flag() else {
        // The custom type runs nothing: the path and its bit decide.
        return Availability {
            state: STATE_AVAILABLE.to_string(),
            path: Some(path.display().to_string()),
            version: None,
            cause: None,
        };
    };
    run_version(&path, flag).await
}

/// Probe the executables of many entries at the same time.
///
/// The answer keeps the order of `entries`. The list thus ends within
/// one probe bound.
pub async fn probe_all(
    entries: Vec<(AgentType, Option<String>)>,
    env: &SearchEnv,
) -> Vec<Availability> {
    let tasks: Vec<_> = entries
        .into_iter()
        .map(|(agent_type, exec)| {
            let env = env.clone();
            tokio::spawn(async move { probe(&agent_type, exec.as_deref(), &env).await })
        })
        .collect();
    let mut results = Vec::with_capacity(tasks.len());
    for task in tasks {
        // A probe task that ended without its result did not answer.
        results.push(
            task.await
                .unwrap_or_else(|_| unavailable(None, CAUSE_TIMEOUT)),
        );
    }
    results
}

/// Run one executable with its version flag under the bound.
async fn run_version(path: &Path, flag: &str) -> Availability {
    let mut command = tokio::process::Command::new(path);
    command
        .arg(flag)
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .kill_on_drop(true);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return unavailable(Some(path), CAUSE_NOT_FOUND);
        }
        Err(_) => return unavailable(Some(path), CAUSE_NOT_EXECUTABLE),
    };
    let group = child.id().and_then(|pid| i32::try_from(pid).ok());
    let stdout = child.stdout.take();
    let ended = tokio::time::timeout(PROBE_BOUND, async {
        let output = read_kept(stdout).await;
        let status = child.wait().await;
        (output, status)
    })
    .await;
    let (output, status) = match ended {
        Ok(ended) => ended,
        Err(_) => {
            if let Some(group) = group {
                kill_group(group);
            }
            let _ = tokio::time::timeout(REAP_BOUND, child.wait()).await;
            return unavailable(Some(path), CAUSE_TIMEOUT);
        }
    };
    let Ok(status) = status else {
        return unavailable(Some(path), CAUSE_NOT_EXECUTABLE);
    };
    // The wait reaped the probe, so its ID can name a new process now.
    // No group kill follows here.
    if status.success() {
        return Availability {
            state: STATE_AVAILABLE.to_string(),
            path: Some(path.display().to_string()),
            version: version_line(&output),
            cause: None,
        };
    }
    use std::os::unix::process::ExitStatusExt;
    let cause = match (status.code(), status.signal()) {
        (Some(code), _) => format!("exit {code}"),
        (None, Some(signal)) => format!("signal {signal}"),
        (None, None) => CAUSE_NOT_EXECUTABLE.to_string(),
    };
    unavailable(Some(path), cause)
}

/// Read the stdout of a probe to its end, and keep its first bytes.
async fn read_kept(stdout: Option<tokio::process::ChildStdout>) -> Vec<u8> {
    let mut kept = Vec::new();
    let Some(mut stdout) = stdout else {
        return kept;
    };
    let mut chunk = [0u8; 1_024];
    loop {
        match stdout.read(&mut chunk).await {
            Ok(0) | Err(_) => return kept,
            Ok(read) => {
                let room = STDOUT_KEEP_BYTES.saturating_sub(kept.len());
                kept.extend_from_slice(&chunk[..read.min(room)]);
            }
        }
    }
}

/// The version text: the first line of stdout, trimmed, at most
/// [`MAX_VERSION_CHARS`] characters. An empty line gives none.
fn version_line(output: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(output);
    let line = text.lines().next().unwrap_or_default().trim();
    let version: String = line
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_VERSION_CHARS)
        .collect();
    Some(version).filter(|version| !version.is_empty())
}

/// Send SIGKILL to one process group of a probe.
pub(crate) fn kill_group(group: i32) {
    signal_group(group, libc::SIGKILL);
}

/// Send one signal to the process group of a child of this process.
///
/// `group` is the process ID of a child that started with
/// `process_group(0)`. The caller has not reaped that child yet.
pub(crate) fn signal_group(group: i32, signal: libc::c_int) {
    // The value 1 would name every process of the user.
    if group <= 1 {
        return;
    }
    // SAFETY: `kill` takes two integers and touches no memory of this
    // process. The negative value names the group that the spawn made
    // with `process_group(0)`. Its ID is the process ID of the child.
    // The caller has not reaped the child yet, so no other process holds
    // that ID. A group that ended gives `ESRCH`, and nothing changes.
    unsafe {
        libc::kill(-group, signal);
    }
}

/// The process group of one child that still runs.
///
/// The drop sends one signal to the group. A call that is dropped before
/// its end thus stops every process of it. A stop of the Service drops
/// a call. The call clears the guard when the child is reaped. The ID of
/// a reaped child can name another process.
///
/// The guard comes after its child in the call, so it drops first. The
/// child is then not reaped yet, and its ID still names its group.
#[derive(Debug)]
pub(crate) struct RunningGroup {
    /// The ID of the group, while the child is not reaped.
    group: Option<i32>,
    /// The signal of the drop.
    signal: libc::c_int,
}

impl RunningGroup {
    /// The guard of a child that started with `process_group(0)`. A drop
    /// sends `signal` to its group.
    pub(crate) fn of(child: &tokio::process::Child, signal: libc::c_int) -> Self {
        Self {
            group: child.id().and_then(|pid| i32::try_from(pid).ok()),
            signal,
        }
    }

    /// The ID of the group. A reaped child gives none.
    pub(crate) fn id(&self) -> Option<i32> {
        self.group
    }

    /// Send the signal to the group now, and nothing at the drop.
    pub(crate) fn end(&mut self) {
        if let Some(group) = self.group.take() {
            signal_group(group, self.signal);
        }
    }

    /// The child is reaped: the drop sends nothing.
    pub(crate) fn reaped(&mut self) {
        self.group = None;
    }
}

impl Drop for RunningGroup {
    fn drop(&mut self) {
        self.end();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    /// The variable that makes a fake exit at once. A case starts a fake
    /// with it before a timed step: macOS checks a new script at its first
    /// start, and those checks wait in one queue.
    const WARM_VAR: &str = "LPTR_TEST_WARM";

    /// A folder with fake agents and the record file of their calls.
    struct Fakes {
        dir: tempfile::TempDir,
    }

    impl Fakes {
        fn new() -> Self {
            Self {
                dir: tempfile::TempDir::new().expect("a folder"),
            }
        }

        /// The path of a file in the folder.
        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        /// The record file of the calls.
        fn record(&self) -> PathBuf {
            self.path("record.txt")
        }

        /// Write one fake executable at `path` with mode `mode`.
        ///
        /// The fake records its arguments, its working folder, and the
        /// first line of its stdin. It sleeps `sleep` seconds in a child
        /// process and records the ID of that child. It then prints
        /// `fake <name> 1.0` and exits with `code`. With the variable
        /// [`WARM_VAR`] set, the fake exits 0 at once and records nothing.
        fn write_at(&self, path: &Path, name: &str, code: i32, sleep: u32, mode: u32) {
            let script = format!(
                "#!/bin/sh\n\
                 [ -n \"${{{WARM_VAR}-}}\" ] && exit 0\n\
                 printf '%s\\n' \"call:$*\" >> '{record}'\n\
                 pwd > '{cwd}'\n\
                 if read -r line; then printf '%s\\n' \"$line\" > '{stdin}'; else echo eof > '{stdin}'; fi\n\
                 /bin/sleep {sleep} &\n\
                 echo $! > '{child}'\n\
                 wait\n\
                 echo 'fake {name} 1.0'\n\
                 echo 'second line'\n\
                 exit {code}\n",
                record = self.record().display(),
                cwd = self.path("cwd.txt").display(),
                stdin = self.path("stdin.txt").display(),
                child = self.path("child.txt").display(),
            );
            std::fs::write(path, script).expect("the fake writes");
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .expect("the mode applies");
        }

        /// Write one fake executable named `name` in the folder.
        fn write(&self, name: &str, code: i32, sleep: u32, mode: u32) -> PathBuf {
            let path = self.path(name);
            self.write_at(&path, name, code, sleep, mode);
            path
        }

        /// Start one fake once with [`WARM_VAR`]. It exits 0 at once.
        fn warm(&self, path: &Path) {
            let status = std::process::Command::new(path)
                .env(WARM_VAR, "1")
                .stdin(std::process::Stdio::null())
                .status()
                .expect("the fake starts");
            assert!(status.success(), "the first start of the fake: {status}");
        }

        /// A search over this folder alone, with no home.
        fn env(&self) -> SearchEnv {
            SearchEnv {
                path_var: Some(self.dir.path().as_os_str().to_owned()),
                home: None,
            }
        }

        /// The lines of the record file.
        fn calls(&self) -> Vec<String> {
            std::fs::read_to_string(self.record())
                .unwrap_or_default()
                .lines()
                .map(str::to_string)
                .collect()
        }
    }

    /// A fake that exits 0 inside the bound reads `available` with its
    /// version line and its path.
    ///
    /// Falsification: take the last line of stdout as the version. The
    /// version then reads `second line`, and the test goes RED.
    #[tokio::test]
    async fn an_exit_zero_inside_the_bound_is_available() {
        let fakes = Fakes::new();
        let path = fakes.write("codex", 0, 0, 0o755);
        let result = probe(&AgentType::Codex, None, &fakes.env()).await;
        assert_eq!(result.state, STATE_AVAILABLE, "{result:?}");
        assert_eq!(result.version.as_deref(), Some("fake codex 1.0"));
        assert_eq!(result.path, Some(path.display().to_string()));
        assert_eq!(result.cause, None);
    }

    /// A non-zero exit reads `unavailable` with `exit <code>`.
    #[tokio::test]
    async fn a_non_zero_exit_reads_the_code() {
        let fakes = Fakes::new();
        let path = fakes.write("claude", 3, 0, 0o755);
        let result = probe(&AgentType::Claude, None, &fakes.env()).await;
        assert_eq!(result.state, STATE_UNAVAILABLE, "{result:?}");
        assert_eq!(result.cause.as_deref(), Some("exit 3"));
        assert_eq!(result.path, Some(path.display().to_string()));
        assert_eq!(result.version, None);
    }

    /// A fake that sleeps past the bound reads `timeout` within the
    /// bound plus 500 ms. The child of the fake ends with its group.
    ///
    /// Falsification: raise the bound to 10 s. The probe then waits for
    /// the 7 s sleep, the fake exits 0, and the test goes RED. Kill the
    /// probe alone in place of its group. The `sleep` child then stays,
    /// and the last assertion goes RED.
    #[tokio::test]
    async fn a_sleep_past_the_bound_reads_timeout() {
        let fakes = Fakes::new();
        fakes.write("pi", 0, 7, 0o755);
        let start = Instant::now();
        let result = probe(&AgentType::Pi, None, &fakes.env()).await;
        let took = start.elapsed();
        assert_eq!(result.state, STATE_UNAVAILABLE, "{result:?}");
        assert_eq!(result.cause.as_deref(), Some(CAUSE_TIMEOUT));
        assert!(
            took < PROBE_BOUND + Duration::from_millis(500),
            "the probe took {took:?}"
        );
        assert!(took >= PROBE_BOUND, "the probe waited the bound: {took:?}");
        let child: i32 = std::fs::read_to_string(fakes.path("child.txt"))
            .expect("the fake records its child")
            .trim()
            .parse()
            .expect("the child ID is a number");
        let deadline = Instant::now() + Duration::from_secs(2);
        let alive = |pid: i32| {
            // SAFETY: `kill` with the signal 0 sends nothing. It takes two
            // integers and touches no memory of this process.
            unsafe { libc::kill(pid, 0) == 0 }
        };
        while alive(child) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !alive(child),
            "the sleep child {child} ended with the group"
        );
    }

    /// The probe runs in the folder `/` with the null device on stdin.
    ///
    /// The test process holds a pipe with one line on its own stdin. The
    /// fake records its working folder and its first stdin line. The
    /// folder reads `/`, and the stdin reads its end at once.
    ///
    /// Falsification: drop the `current_dir("/")` of the probe. The fake
    /// then records the folder of the test. Let the probe inherit stdin.
    /// The fake then reads the line of the pipe. Each goes RED.
    #[tokio::test]
    async fn the_probe_runs_in_the_root_folder_with_a_null_stdin() {
        use std::io::Write;
        use std::os::fd::AsRawFd;
        let (reader, mut writer) = std::io::pipe().expect("a pipe");
        writer.write_all(b"inherited\n").expect("the line goes");
        // SAFETY: `dup2` takes two open descriptors of this process. The
        // runner gives each test its own process. No code of this test
        // reads stdin, so the change of fd 0 reaches nothing else.
        let duplicated = unsafe { libc::dup2(reader.as_raw_fd(), 0) };
        assert_eq!(duplicated, 0, "the pipe stands on stdin");
        let fakes = Fakes::new();
        fakes.write("codex", 0, 0, 0o755);
        let result = probe(&AgentType::Codex, None, &fakes.env()).await;
        assert_eq!(result.state, STATE_AVAILABLE, "{result:?}");
        let cwd = std::fs::read_to_string(fakes.path("cwd.txt")).expect("the folder");
        assert_eq!(cwd.trim(), "/");
        let stdin = std::fs::read_to_string(fakes.path("stdin.txt")).expect("the stdin");
        assert_eq!(
            stdin.trim(),
            "eof",
            "the probe gives the null device on stdin"
        );
        drop(writer);
    }

    /// A fake that ends by a signal reads `unavailable` with
    /// `signal <number>`.
    ///
    /// Falsification: let the cause of a signal read `exit`. The cause
    /// then differs, and the test goes RED.
    #[tokio::test]
    async fn a_signal_end_reads_the_signal_number() {
        let fakes = Fakes::new();
        let path = fakes.path("claude");
        std::fs::write(&path, "#!/bin/sh\nkill -9 $$\n").expect("the fake writes");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("the mode applies");
        let result = probe(&AgentType::Claude, None, &fakes.env()).await;
        assert_eq!(result.state, STATE_UNAVAILABLE, "{result:?}");
        assert_eq!(result.cause.as_deref(), Some("signal 9"));
        assert_eq!(result.path, Some(path.display().to_string()));
    }

    /// A file without the executable bit reads `not_executable`.
    #[tokio::test]
    async fn a_file_without_the_executable_bit_reads_not_executable() {
        let fakes = Fakes::new();
        let path = fakes.write("opencode", 0, 0, 0o644);
        let result = probe(&AgentType::Opencode, None, &fakes.env()).await;
        assert_eq!(result.state, STATE_UNAVAILABLE, "{result:?}");
        assert_eq!(result.cause.as_deref(), Some(CAUSE_NOT_EXECUTABLE));
        assert_eq!(result.path, Some(path.display().to_string()));
        assert!(
            fakes.calls().is_empty(),
            "nothing runs: {:?}",
            fakes.calls()
        );
    }

    /// A name that no folder holds reads `not_found` with no path.
    #[tokio::test]
    async fn a_name_off_the_path_reads_not_found() {
        let fakes = Fakes::new();
        fakes.write("codex", 0, 0, 0o755);
        let result = probe(&AgentType::Claude, None, &fakes.env()).await;
        assert_eq!(result.state, STATE_UNAVAILABLE, "{result:?}");
        assert_eq!(result.cause.as_deref(), Some(CAUSE_NOT_FOUND));
        assert_eq!(result.path, None);
    }

    /// The probe passes the version flag and no other argument.
    ///
    /// Falsification: add `--help` to the probe command. The record then
    /// holds `call:--version --help`, and the test goes RED.
    #[tokio::test]
    async fn the_probe_passes_the_version_flag_only() {
        let fakes = Fakes::new();
        fakes.write("codex", 0, 0, 0o755);
        let result = probe(&AgentType::Codex, None, &fakes.env()).await;
        assert_eq!(result.state, STATE_AVAILABLE, "{result:?}");
        assert_eq!(fakes.calls(), ["call:--version"]);
    }

    /// After the `PATH` the search reads `~/.local/bin` of the home.
    ///
    /// Falsification: drop the `~/.local/bin` folder. The probe then
    /// reads `not_found`, and the test goes RED.
    #[tokio::test]
    async fn the_three_extra_folders_follow_the_path() {
        let fakes = Fakes::new();
        let home = tempfile::TempDir::new().expect("a home");
        let bin = home.path().join(".local/bin");
        std::fs::create_dir_all(&bin).expect("the folder");
        let path = bin.join("codex");
        fakes.write_at(&path, "codex", 0, 0, 0o755);
        let empty = tempfile::TempDir::new().expect("an empty folder");
        let env = SearchEnv {
            path_var: Some(empty.path().as_os_str().to_owned()),
            home: Some(home.path().to_path_buf()),
        };
        let folders = env.folders();
        assert_eq!(folders[0], empty.path());
        assert_eq!(folders[1], Path::new("/opt/homebrew/bin"));
        assert_eq!(folders[2], Path::new("/usr/local/bin"));
        assert_eq!(folders[3], bin);
        let result = probe(&AgentType::Codex, None, &env).await;
        assert_eq!(result.state, STATE_AVAILABLE, "{result:?}");
        assert_eq!(result.path, Some(path.display().to_string()));
    }

    /// A configured path wins over the search.
    #[tokio::test]
    async fn a_configured_exec_wins_over_the_search() {
        let fakes = Fakes::new();
        fakes.write("codex", 0, 0, 0o755);
        let second = fakes.write("other-codex", 0, 0, 0o755);
        let exec = second.display().to_string();
        let result = probe(&AgentType::Codex, Some(&exec), &fakes.env()).await;
        assert_eq!(result.state, STATE_AVAILABLE, "{result:?}");
        assert_eq!(result.path.as_deref(), Some(exec.as_str()));
        assert_eq!(result.version.as_deref(), Some("fake other-codex 1.0"));
        let missing = fakes.path("missing").display().to_string();
        let result = probe(&AgentType::Codex, Some(&missing), &fakes.env()).await;
        assert_eq!(result.cause.as_deref(), Some(CAUSE_NOT_FOUND));
        assert_eq!(result.path.as_deref(), Some(missing.as_str()));
    }

    /// A custom probe checks the path and its bit and runs nothing.
    ///
    /// Falsification: give the custom type the version flag. The fake
    /// then runs, the record holds a call, and the test goes RED.
    #[tokio::test]
    async fn a_custom_probe_checks_the_path_and_runs_nothing() {
        let fakes = Fakes::new();
        let path = fakes.write("mine", 0, 0, 0o755);
        let exec = path.display().to_string();
        let result = probe(&AgentType::Custom, Some(&exec), &fakes.env()).await;
        assert_eq!(result.state, STATE_AVAILABLE, "{result:?}");
        assert_eq!(result.version, None);
        assert_eq!(result.path.as_deref(), Some(exec.as_str()));
        assert!(
            fakes.calls().is_empty(),
            "nothing runs: {:?}",
            fakes.calls()
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
            .expect("the mode applies");
        let result = probe(&AgentType::Custom, Some(&exec), &fakes.env()).await;
        assert_eq!(result.state, STATE_UNAVAILABLE, "{result:?}");
        assert_eq!(result.cause.as_deref(), Some(CAUSE_NOT_EXECUTABLE));
    }

    /// The probes of one list run at the same time.
    ///
    /// Three fakes sleep 2 s each. The list ends inside one bound, not
    /// after three sleeps. Each fake starts once before the timed list.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_probes_of_a_list_run_at_the_same_time() {
        let fakes = Fakes::new();
        for name in ["codex", "claude", "pi"] {
            let path = fakes.write(name, 0, 2, 0o755);
            fakes.warm(&path);
        }
        assert!(fakes.calls().is_empty(), "a first start records no call");
        let start = Instant::now();
        let results = probe_all(
            vec![
                (AgentType::Codex, None),
                (AgentType::Claude, None),
                (AgentType::Pi, None),
                (AgentType::Unknown("future".into()), None),
            ],
            &fakes.env(),
        )
        .await;
        let took = start.elapsed();
        assert!(took < Duration::from_secs(5), "the list took {took:?}");
        let versions: Vec<_> = results
            .iter()
            .map(|result| result.version.clone())
            .collect();
        assert_eq!(
            versions,
            [
                Some("fake codex 1.0".to_string()),
                Some("fake claude 1.0".to_string()),
                Some("fake pi 1.0".to_string()),
                None
            ]
        );
        assert_eq!(results[3].state, STATE_UNSUPPORTED);
    }
}
