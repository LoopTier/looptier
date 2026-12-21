//! The fake agent executables of the Agent session cases.
//!
//! [`FakeAgent`] writes one bash script per Agent into a folder of its
//! own. The script stands for the executable of one Agent type. It
//! answers `--version` at once, as a probe of the Service asks. At a
//! start it records its process ID, its arguments, and its variables in
//! `record.txt` of its state folder. It writes one store entry in the
//! layout of its type. It then sets its pty raw, prints `ready`, and reads
//! one byte at a time. Each byte goes to `keys.txt` as two hex digits.
//! `key-times.txt` holds the same digits with the time of the read in
//! seconds. bash 5 takes that time from `EPOCHREALTIME`; a shell without
//! it takes the time from perl. A CR prints the line that it
//! read. The interrupt key of its type prints `interrupted`. The OpenCode
//! script takes a lone Esc as the first half: it prints `esc again to
//! interrupt`, and a second lone Esc within 5 s prints `interrupted`. Two
//! Esc bytes in one write print nothing. The stop key of its type ends it
//! with code 0. The
//! bracketed paste markers switch the paste mode, and a CR inside a paste
//! stays in the line.
//!
//! SIGHUP ends a script by the default action, unless the case names
//! another rule (see [`Hup`]). The OpenCode script answers
//! `session list --format json` from `opencode-sessions.jsonl` of its
//! state folder: one entry per line. It records the working folder and
//! the arguments of each list call in `opencode-list-calls.txt`. A file
//! `opencode-list.exit` holds another exit code of the list. A file
//! `opencode-list.sleep` holds a wait in seconds before the answer.
//!
//! The store entry of a start carries the start time in milliseconds.
//! The Codex rollout sits in a date folder below `sessions` of its home.
//! The Pi file sits directly in its session folder, or in a `--<path>--`
//! folder of the default store of its agent folder. A file `no-store` in
//! the state folder keeps a start from its store entry.
//!
//! The scripts run under `/bin/bash`. A `read -n` of bash on a terminal
//! turns CR into LF and turns the signal keys on. The script thus reads
//! its keys from a pipe of a reader process, one byte at a time. It uses
//! `read -n 1 -d ''` in place of `read -N 1`, so bash 3.2 of macOS reads
//! them too. The script waits up to 0.2 s for the byte after an Esc.
//! bash 3.2 refuses a fraction in `read -t`, so a perl poll of the pipe
//! does that wait, and a read with no bound then takes the byte. The
//! `$!` of a process substitution in bash 3.2 is unverified.
//!
//! The reader of bash 5 is `cat`, and bash takes each key time from
//! `EPOCHREALTIME`. bash 3.2 has no `EPOCHREALTIME`. Its reader is then
//! a perl process: it writes the time of each byte with `Time::HiRes`,
//! and it then passes the byte on. One perl process serves every key, so
//! a large prompt starts no process per byte. The store time of bash 3.2
//! is the next whole second. The Mac phase of the iteration checks the
//! fixture there.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::default_point::run_in;
use super::holders::{HolderGuard, send_signal, wait_until};
use super::pty::PtyClient;
use super::services::{Fixture, Output};

/// The type of one fake agent script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum FakeType {
    /// The Codex CLI.
    Codex,
    /// Claude Code.
    Claude,
    /// The Pi coding agent.
    Pi,
    /// OpenCode.
    Opencode,
    /// A custom executable: the Codex script with Ctrl+C as the interrupt
    /// key.
    Custom,
}

#[allow(dead_code)]
impl FakeType {
    /// The five types, in the order of the type list.
    pub const ALL: [FakeType; 5] = [
        FakeType::Codex,
        FakeType::Claude,
        FakeType::Pi,
        FakeType::Opencode,
        FakeType::Custom,
    ];

    /// The type word of `agent add --type`.
    pub fn word(self) -> &'static str {
        match self {
            FakeType::Codex => "codex",
            FakeType::Claude => "claude",
            FakeType::Pi => "pi",
            FakeType::Opencode => "opencode",
            FakeType::Custom => "custom",
        }
    }

    /// The hex digits of the interrupt key.
    pub fn interrupt_hex(self) -> &'static str {
        match self {
            FakeType::Custom => "03",
            _ => "1b",
        }
    }

    /// The interrupt key.
    pub fn interrupt_key(self) -> &'static [u8] {
        match self {
            FakeType::Custom => b"\x03",
            _ => b"\x1b",
        }
    }

    /// The number of interrupt key writes that stop a turn: two for
    /// OpenCode, one for every other type.
    pub fn interrupt_writes(self) -> usize {
        match self {
            FakeType::Opencode => 2,
            _ => 1,
        }
    }

    /// The stop key of the type.
    pub fn stop_key(self) -> &'static [u8] {
        match self {
            FakeType::Codex | FakeType::Custom => b"/quit\r",
            FakeType::Claude => b"\x04\x04",
            FakeType::Pi | FakeType::Opencode => b"\x04",
        }
    }
}

/// What a script does on SIGHUP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum Hup {
    /// The default action: the signal ends the script.
    Default,
    /// The script exits with this code.
    Exit(i32),
    /// The script ignores the signal and runs on.
    Ignore,
}

/// A folder of fake agent scripts and their state folders.
#[allow(dead_code)]
pub struct FakeAgent {
    /// The scripts.
    bin: tempfile::TempDir,
    /// The state folder of each script.
    state: tempfile::TempDir,
}

#[allow(dead_code)]
impl FakeAgent {
    /// An empty fixture.
    pub fn new() -> Self {
        Self {
            bin: tempfile::TempDir::new().expect("the script folder"),
            state: tempfile::TempDir::new().expect("the state folder"),
        }
    }

    /// The state folder of the script `name`.
    pub fn state_of(&self, name: &str) -> PathBuf {
        self.state.path().join(name)
    }

    /// Write the script `name` of one type with one SIGHUP rule, mode
    /// 0755, and answer its path.
    ///
    /// The script then starts once with `--version`, which writes no
    /// file. macOS checks a new script at its first start, and those
    /// checks wait in one queue. A timed step of a case thus pays no check.
    pub fn write(&self, name: &str, kind: FakeType, hup: Hup) -> PathBuf {
        let path = self.bin.path().join(name);
        let state = self.state_of(name);
        std::fs::create_dir_all(&state).expect("the state folder");
        let (hup, after) = match hup {
            Hup::Default => (String::new(), "exit 0"),
            Hup::Exit(code) => (format!("trap 'exit {code}' HUP"), "exit 0"),
            // The ignored hang-up ends the input: the script then waits.
            Hup::Ignore => ("trap '' HUP".to_string(), "while :; do sleep 1; done"),
        };
        let script = SCRIPT
            .replace("@STATE@", &state.display().to_string())
            .replace("@TYPE@", kind.word())
            .replace("@INTERRUPT@", kind.interrupt_hex())
            .replace("@HUP@", &hup)
            .replace("@AFTER@", after);
        std::fs::write(&path, script).expect("the script writes");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("the mode applies");
        let warm = Command::new(&path)
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .status()
            .expect("the script starts");
        assert!(warm.success(), "the first start of {name}: {warm}");
        path
    }

    /// Write a plain script `name`, mode 0755, and answer its path.
    ///
    /// The script is no fake agent of a type: a case names its whole
    /// behavior in `body`. It writes its process ID to `pid` of its state
    /// folder. It sets its pty raw, prints `ready`, and adds one line to
    /// `ready`. Then `body` runs. A custom Agent takes such a script.
    pub fn write_plain(&self, name: &str, body: &str) -> PathBuf {
        let path = self.bin.path().join(name);
        let state = self.state_of(name);
        std::fs::create_dir_all(&state).expect("the state folder");
        let script = format!(
            "#!/bin/bash\nexport LC_ALL=C\nstate='{}'\necho $$ > \"$state/pid\"\n\
             stty raw -echo\nprintf 'ready\\r\\n'\necho ready >> \"$state/ready\"\n{body}\n",
            state.display()
        );
        std::fs::write(&path, script).expect("the script writes");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("the mode applies");
        path
    }

    /// Wait until a plain script printed `ready` `count` times.
    pub fn wait_plain_ready(&self, name: &str, count: usize, bound: std::time::Duration) -> bool {
        super::holders::wait_until(bound, || {
            std::fs::read_to_string(self.state_of(name).join("ready"))
                .is_ok_and(|text| text.lines().count() >= count)
        })
    }

    /// The text of `record.txt` of a script.
    pub fn record_text(&self, name: &str) -> String {
        std::fs::read_to_string(self.state_of(name).join("record.txt")).unwrap_or_default()
    }

    /// The starts of a script, in order: the `key=value` lines of each.
    pub fn starts(&self, name: &str) -> Vec<Vec<(String, String)>> {
        let mut starts: Vec<Vec<(String, String)>> = Vec::new();
        for line in self.record_text(name).lines() {
            if line.starts_with("start ") {
                starts.push(Vec::new());
                continue;
            }
            if let (Some(start), Some((key, value))) = (starts.last_mut(), line.split_once('=')) {
                start.push((key.to_string(), value.to_string()));
            }
        }
        starts
    }

    /// One value of the last start of a script.
    pub fn last(&self, name: &str, key: &str) -> Option<String> {
        self.starts(name).last().and_then(|start| {
            start
                .iter()
                .find(|(found, _)| found == key)
                .map(|(_, value)| value.clone())
        })
    }

    /// The arguments of the last start of a script, in order.
    pub fn last_args(&self, name: &str) -> Vec<String> {
        self.starts(name)
            .last()
            .map(|start| {
                start
                    .iter()
                    .filter(|(key, _)| {
                        key.strip_prefix("arg")
                            .is_some_and(|index| index.bytes().all(|byte| byte.is_ascii_digit()))
                    })
                    .map(|(_, value)| value.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The hex digits of every key that a script read, in order.
    pub fn keys(&self, name: &str) -> Vec<String> {
        std::fs::read_to_string(self.state_of(name).join("keys.txt"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// Every key that a script read, with the time of its read in
    /// seconds. bash 5 or the perl reader of the script writes each time.
    /// A line without a time gives none.
    pub fn key_times(&self, name: &str) -> Vec<(String, Option<f64>)> {
        std::fs::read_to_string(self.state_of(name).join("key-times.txt"))
            .unwrap_or_default()
            .lines()
            .map(|line| {
                let (hex, time) = line.split_once(' ').unwrap_or((line, ""));
                (hex.to_string(), time.trim().parse().ok())
            })
            .collect()
    }

    /// The lines that a script printed to its pty, from `printed.txt` of
    /// its state folder. A typed line reads `line <text>`, with `\n` for
    /// each line feed of a paste.
    pub fn printed(&self, name: &str) -> Vec<String> {
        std::fs::read_to_string(self.state_of(name).join("printed.txt"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// The process ID of the last start of a script.
    pub fn pid(&self, name: &str) -> Option<i32> {
        std::fs::read_to_string(self.state_of(name).join("pid"))
            .ok()?
            .trim()
            .parse()
            .ok()
    }

    /// The path of the process ID file of a script.
    pub fn pid_file(&self, name: &str) -> PathBuf {
        self.state_of(name).join("pid")
    }

    /// Wait until a script started `count` times and printed `ready`.
    pub fn wait_ready(&self, name: &str, count: usize, bound: std::time::Duration) -> bool {
        super::holders::wait_until(bound, || {
            self.starts(name).len() >= count
                && std::fs::read_to_string(self.state_of(name).join("ready"))
                    .is_ok_and(|text| text.lines().count() >= count)
        })
    }
}

/// The store files that a script wrote under one root, as paths.
#[allow(dead_code)]
pub fn store_files(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut folders = vec![root.to_path_buf()];
    while let Some(folder) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                folders.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// The bound of one wait of the bench.
const BENCH_BOUND: Duration = Duration::from_secs(20);

/// The variable of the CLI config folder.
const CONFIG_DIR_VAR: &str = "LPTR_CONFIG_DIR";

/// The folder of the root that holds the attach hold files of the bench.
const ATTACH_HOLDS: &str = "attach-holds";

/// The name of the marker file of a late reap notice in the bench root.
const REAP_LATE: &str = "reap-late";

/// The session holder of the Target, started by the test.
///
/// The drop ends the holder and its panes: SIGTERM, then SIGKILL after
/// 5 s.
#[allow(dead_code)]
pub struct HomeHolder {
    /// The holder process.
    child: std::process::Child,
    /// The fixture log entry of the holder.
    tracked: super::fixture_log::Tracked,
}

#[allow(dead_code)]
impl HomeHolder {
    /// Start the holder of a data directory with `home` as its `HOME`.
    ///
    /// `range` sets the holder protocol range of a test build.
    pub fn start(data_dir: &Path, home: &Path, range: Option<&str>) -> Self {
        Self::start_with_holds(data_dir, home, range, None, None)
    }

    /// Start the holder as [`HomeHolder::start`] does.
    ///
    /// `holds` names the folder of the attach holds of a test build. A
    /// file of a session name in it holds the next attach of that session.
    /// `reap_late` names the marker file of a late reap notice. While the
    /// file exists, a pane learns the end of its shell 20 ms late.
    pub fn start_with_holds(
        data_dir: &Path,
        home: &Path,
        range: Option<&str>,
        holds: Option<&Path>,
        reap_late: Option<&Path>,
    ) -> Self {
        let mut command = Command::new(assert_cmd::cargo::cargo_bin("lptr"));
        command.env_remove("RUST_LOG");
        super::with_test_history(&mut command)
            .env("HOME", home)
            .arg("--data-dir")
            .arg(data_dir)
            .arg("holder")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(range) = range {
            command.env(lptr_cap_terminal::holder::PROTOCOL_RANGE_VAR, range);
        }
        if let Some(holds) = holds {
            command.env(lptr_cap_terminal::holder::ATTACH_HOLD_VAR, holds);
        }
        if let Some(marker) = reap_late {
            command.env(lptr_cap_terminal::holder::REAP_LATE_VAR, marker);
        }
        let child = command.spawn().expect("the holder must start");
        let tracked = super::fixture_log::Tracked::child(&command, &child);
        tracked.log_start();
        let socket = lptr_cap_terminal::holder::socket::socket_path(data_dir);
        assert!(
            wait_until(BENCH_BOUND, || socket.exists()),
            "the holder must bind its socket"
        );
        Self { child, tracked }
    }
}

impl Drop for HomeHolder {
    fn drop(&mut self) {
        if let Ok(pid) = i32::try_from(self.child.id()) {
            send_signal(pid, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                self.tracked
                    .log_stop(super::fixture_log::End::of_wait(Ok(status)));
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        self.tracked
            .log_stop(super::fixture_log::End::of_wait(self.child.wait()));
    }
}

/// One Target with its holder and its fake agents, and one Controller.
#[allow(dead_code)]
pub struct AgentBench {
    /// The fake agent scripts.
    pub fakes: FakeAgent,
    /// The holder of the Target. It ends before the fixture.
    pub holder: Option<HomeHolder>,
    /// The Target and the Controller.
    pub fixture: Fixture,
    /// The home, the work folders, and the agent homes.
    pub root: tempfile::TempDir,
    /// The parent of the empty CLI config folder.
    pub configs: tempfile::TempDir,
    /// The end of every holder of the Target data directory.
    _guard: HolderGuard,
}

#[allow(dead_code)]
impl AgentBench {
    /// Start the two Services, the home, and the holder.
    pub async fn start() -> Self {
        Self::start_with_range(None).await
    }

    /// Start the bench with a holder of one protocol range.
    pub async fn start_with_range(range: Option<&str>) -> Self {
        Self::start_with(1, range).await
    }

    /// Start the bench with a number of Controllers. Each one holds a
    /// grant of the Target.
    pub async fn start_with_controllers(controllers: usize) -> Self {
        Self::start_with(controllers, None).await
    }

    /// Start the Services, the home, and the holder.
    async fn start_with(controllers: usize, range: Option<&str>) -> Self {
        let fixture = Fixture::start(controllers).await;
        let guard = HolderGuard {
            data_dir: fixture.target.dir().to_path_buf(),
        };
        let root = tempfile::TempDir::new().expect("the fixture root");
        let home = root.path().join("home");
        std::fs::create_dir(&home).expect("the home");
        let holds = root.path().join(ATTACH_HOLDS);
        let reap_late = root.path().join(REAP_LATE);
        let holder = HomeHolder::start_with_holds(
            fixture.target.dir(),
            &home,
            range,
            Some(&holds),
            Some(&reap_late),
        );
        Self {
            fakes: FakeAgent::new(),
            holder: Some(holder),
            fixture,
            root,
            configs: tempfile::TempDir::new().expect("the config folder"),
            _guard: guard,
        }
    }

    /// A folder of the root, made on first use.
    pub fn folder(&self, name: &str) -> PathBuf {
        let path = self.root.path().join(name);
        std::fs::create_dir_all(&path).expect("the folder");
        path
    }

    /// Arm the hold of the next attach of the session `name`, and answer
    /// the path of its hold file.
    ///
    /// At the start of the session, the holder writes its ID selector into
    /// the file. When the attach of that selector arrives, the holder
    /// writes `held` into the file. The attach then waits until the test
    /// removes the file.
    pub fn arm_attach_hold(&self, name: &str) -> PathBuf {
        let path = self.folder(ATTACH_HOLDS).join(name);
        std::fs::write(&path, b"").expect("the hold file");
        path
    }

    /// Arm the late reap notice of the holder.
    ///
    /// From now on, each pane of the holder learns the end of its shell
    /// 20 ms after the reap. The pane takes and writes keys in that time.
    pub fn arm_reap_late(&self) {
        std::fs::write(self.root.path().join(REAP_LATE), b"").expect("the marker file");
    }

    /// The empty CLI config folder.
    pub fn config(&self) -> PathBuf {
        self.configs.path().join("empty")
    }

    /// The prefix of the Target.
    pub fn prefix(&self) -> String {
        self.fixture.target_prefix()
    }

    /// Run one command on the Target, with no Point.
    pub async fn on_target(&self, args: &[&str]) -> Output {
        run_in(self.fixture.target.dir(), &self.config(), &[], args).await
    }

    /// Run one command on the Controller.
    pub async fn on_controller(&self, args: &[&str]) -> Output {
        self.on_controller_at(0, args).await
    }

    /// Run one command on the Controller of an index.
    pub async fn on_controller_at(&self, index: usize, args: &[&str]) -> Output {
        run_in(
            self.fixture.controllers[index].dir(),
            &self.config(),
            &[],
            args,
        )
        .await
    }

    /// Register one Agent of the fixture on the Target, and answer the
    /// path of its script.
    ///
    /// The typed fields of each type point at folders of the root. Every
    /// Agent carries the Advanced variable `LPTR_FAKE_MARK=m`.
    pub async fn add(&self, id: &str, kind: FakeType, hup: Hup) -> PathBuf {
        let script = self.fakes.write(id, kind, hup);
        let script_text = script.display().to_string();
        let mut args: Vec<String> = [
            "agent",
            "add",
            id,
            "--type",
            kind.word(),
            "--name",
            id,
            "--exec",
            &script_text,
            "--env",
            "LPTR_FAKE_MARK=m",
        ]
        .iter()
        .map(|word| word.to_string())
        .collect();
        let folder = |name: &str| self.folder(&format!("{id}-{name}")).display().to_string();
        let fields: Vec<String> = match kind {
            FakeType::Codex => vec![
                "--codex-home".into(),
                folder("codex-home"),
                "--profile".into(),
                "work".into(),
            ],
            FakeType::Claude => vec![
                "--config-dir".into(),
                folder("claude"),
                "--permission-mode".into(),
                "plan".into(),
            ],
            FakeType::Pi => vec![
                "--agent-dir".into(),
                folder("pi"),
                "--session-dir".into(),
                folder("pi-sessions"),
                "--provider".into(),
                "anthropic".into(),
                "--pi-model".into(),
                "claude-sonnet".into(),
                "--thinking".into(),
                "low".into(),
            ],
            FakeType::Opencode => vec!["--config-file".into(), folder("opencode.json")],
            FakeType::Custom => Vec::new(),
        };
        args.extend(fields);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let added = self.on_target(&args).await;
        assert_eq!(added.code, 0, "the add of {id}: {}", added.stderr);
        script
    }

    /// Start one session from the Controller with `-d`, and wait until
    /// its fake agent is ready.
    pub async fn new_detached(&self, agent: &str, name: &str, cwd: &Path) -> Output {
        let prefix = self.prefix();
        let cwd = cwd.display().to_string();
        let started = self
            .on_controller(&[
                "agent", "session", "new", &prefix, "--agent", agent, "--cwd", &cwd, "--name",
                name, "-d",
            ])
            .await;
        assert_eq!(started.code, 0, "the start of {name}: {}", started.stderr);
        started
    }

    /// The JSON of `agent session list` from the Controller.
    pub async fn list_json(&self) -> serde_json::Value {
        let prefix = self.prefix();
        let listed = self
            .on_controller(&["agent", "session", "list", &prefix, "--json"])
            .await;
        assert_eq!(listed.code, 0, "the list: {}", listed.stderr);
        serde_json::from_slice(&listed.stdout).expect("the list is JSON")
    }

    /// The row of one session name in the JSON list.
    pub async fn row(&self, name: &str) -> Option<serde_json::Value> {
        self.list_json().await["sessions"]
            .as_array()
            .and_then(|rows| rows.iter().find(|row| row["name"] == name).cloned())
    }

    /// The record file of the Target as JSON.
    pub fn records(&self) -> serde_json::Value {
        let path = self.fixture.target.dir().join("agent-sessions.json");
        serde_json::from_slice(&std::fs::read(path).unwrap_or_else(|_| b"{}".to_vec()))
            .expect("the record file is JSON")
    }

    /// Start one pty client on the Controller.
    pub fn pty(&self, args: &[&str]) -> PtyClient {
        let config = self.config().display().to_string();
        PtyClient::spawn(
            self.fixture.controllers[0].dir(),
            args,
            &[(CONFIG_DIR_VAR, &config)],
            80,
            24,
        )
    }
}

/// One `agent session attach --control` process with a reader thread.
#[allow(dead_code)]
pub struct ControlClient {
    /// The process.
    child: std::process::Child,
    /// The standard input; its close detaches.
    stdin: Option<std::process::ChildStdin>,
    /// The lines of the standard output.
    lines: std::sync::mpsc::Receiver<String>,
}

#[allow(dead_code)]
impl ControlClient {
    /// Start a control client of the Controller of a bench.
    pub fn spawn(bench: &AgentBench, session: &str) -> Self {
        Self::spawn_to(bench, session, None)
    }

    /// Start a control client whose error output goes to a file.
    pub fn spawn_logged(bench: &AgentBench, session: &str, stderr: &Path) -> Self {
        Self::spawn_to(bench, session, Some(stderr))
    }

    /// Start a control client; its error output goes to `stderr` or
    /// nowhere.
    fn spawn_to(bench: &AgentBench, session: &str, stderr: Option<&Path>) -> Self {
        let stderr = match stderr {
            Some(path) => Stdio::from(std::fs::File::create(path).expect("the error file")),
            None => Stdio::null(),
        };
        let mut command = Command::new(assert_cmd::cargo::cargo_bin("lptr"));
        command.env_remove("RUST_LOG");
        command
            .args(["agent", "session", "attach", "--control"])
            .arg(bench.prefix())
            .arg(session)
            .env("LPTR_DATA_DIR", bench.fixture.controllers[0].dir())
            .env(CONFIG_DIR_VAR, bench.config())
            .env_remove("LPTR_POINT")
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr);
        let mut child = command.spawn().expect("the lptr binary must start");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("the output pipe");
        let (lines_tx, lines) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::BufRead;
            for line in std::io::BufReader::new(stdout).lines() {
                let Ok(line) = line else { return };
                if lines_tx.send(line).is_err() {
                    return;
                }
            }
        });
        Self {
            child,
            stdin,
            lines,
        }
    }

    /// The `type` of the next JSON line, within a bound.
    pub fn next_type(&self) -> Option<String> {
        self.next_json()?["type"].as_str().map(str::to_string)
    }

    /// The next JSON line, within a bound.
    pub fn next_json(&self) -> Option<serde_json::Value> {
        let line = self.lines.recv_timeout(BENCH_BOUND).ok()?;
        Some(serde_json::from_str(&line).expect("each line is JSON"))
    }

    /// Read lines until an `output` event holds `text`, within a bound.
    pub fn wait_output(&self, text: &str) -> bool {
        let deadline = Instant::now() + BENCH_BOUND;
        let mut seen = String::new();
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            let Ok(line) = self.lines.recv_timeout(left) else {
                return false;
            };
            let json: serde_json::Value = serde_json::from_str(&line).expect("each line is JSON");
            if json["type"] == "output" {
                seen.push_str(json["data"].as_str().unwrap_or_default());
                if seen.contains(text) {
                    return true;
                }
            }
        }
        false
    }

    /// Wait for the end of the client with no detach, within a bound.
    ///
    /// The answer is the exit code. A client that still runs at the
    /// bound is killed, and the answer is nothing.
    pub fn wait_exit(mut self, bound: Duration) -> Option<i32> {
        let deadline = Instant::now() + bound;
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                return status.code();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        None
    }

    /// Close the input, which detaches, and wait for the exit code.
    pub fn detach(mut self) -> Option<i32> {
        drop(self.stdin.take());
        let deadline = Instant::now() + BENCH_BOUND;
        while Instant::now() < deadline {
            if let Ok(Some(status)) = self.child.try_wait() {
                return status.code();
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        None
    }
}

impl Drop for AgentBench {
    fn drop(&mut self) {
        // The holder ends first: its panes close, and each fake agent
        // gets its hang-up.
        drop(self.holder.take());
    }
}

/// The script of every fake agent. `@STATE@`, `@TYPE@`, `@INTERRUPT@`,
/// `@HUP@`, and `@AFTER@` take the values of one script.
const SCRIPT: &str = r#"#!/bin/bash
# A fake agent of the LoopTier tests. It never reaches a network.
state='@STATE@'
type='@TYPE@'
interrupt='@INTERRUPT@'
export LC_ALL=C
if [ "$1" = "--version" ]; then
  echo "fake $type 1.0"
  exit 0
fi
if [ "$type" = opencode ] && [ "$1" = session ] && [ "$2" = list ]; then
  printf '%s|%s\n' "$PWD" "$*" >> "$state/opencode-list-calls.txt"
  if [ -f "$state/opencode-list.sleep" ]; then
    read -r wait < "$state/opencode-list.sleep"
    sleep "$wait"
  fi
  if [ -f "$state/opencode-list.exit" ]; then
    read -r code < "$state/opencode-list.exit"
    exit "$code"
  fi
  printf '['
  if [ -f "$state/opencode-sessions.jsonl" ]; then paste -s -d , "$state/opencode-sessions.jsonl"; fi
  printf ']\n'
  exit 0
fi
@HUP@
echo $$ > "$state/pid"
prev=""
session_id=""
resume=""
session_dir=""
for word in "$@"; do
  case "$prev" in
    --session-id) session_id="$word" ;;
    --resume|--session) resume="$word" ;;
    --session-dir) session_dir="$word" ;;
  esac
  prev="$word"
done
# The resume subcommand of Codex takes its options first and the ID last.
if [ "$1" = resume ]; then for word in "$@"; do resume="$word"; done; fi
{
  echo "start $$"
  echo "argv0=$0"
  index=0
  for word in "$@"; do
    echo "arg$index=$word"
    index=$((index + 1))
  done
  echo "CODEX_HOME=${CODEX_HOME-}"
  echo "CLAUDE_CONFIG_DIR=${CLAUDE_CONFIG_DIR-}"
  echo "PI_CODING_AGENT_DIR=${PI_CODING_AGENT_DIR-}"
  echo "OPENCODE_CONFIG=${OPENCODE_CONFIG-}"
  echo "LPTR_FAKE_MARK=${LPTR_FAKE_MARK-}"
  echo "TERM=${TERM-}"
  echo "PWD=$PWD"
  echo "resume=$resume"
} >> "$state/record.txt"
new_id() {
  printf '%04x%04x-%04x-4%03x-%04x-%04x%04x%04x' $RANDOM $RANDOM $RANDOM \
    $((RANDOM & 4095)) $(((RANDOM & 16383) | 32768)) $RANDOM $RANDOM $RANDOM
}
# The start time, in seconds and milliseconds. A shell without
# EPOCHREALTIME takes the next whole second. The time of a store entry is
# thus never before the start of the process. The script reads
# EPOCHREALTIME once: two reads can fall on both sides of a second.
if [ -n "${EPOCHREALTIME-}" ]; then
  realtime=$EPOCHREALTIME
  secs=${realtime%.*}
  micros=${realtime#*.}
  millis=${micros:0:3}
else
  secs=$(($(date +%s) + 1))
  millis=000
fi
# The UTC text of the start time in one format: GNU date, else BSD date.
utc() { date -u -d "@$secs" "$1" 2>/dev/null || date -u -r "$secs" "$1"; }
now="$(utc +%Y-%m-%dT%H:%M:%S).${millis}Z"
if [ -z "$resume" ] && [ ! -f "$state/no-store" ]; then
  case "$type" in
    codex)
      if [ -n "${CODEX_HOME-}" ]; then
        id=$(new_id)
        # The date folders and the file name hold local time, with no zone.
        folder="$CODEX_HOME/sessions/$(date +%Y/%m/%d)"
        mkdir -p "$folder"
        printf '{"timestamp":"%s","type":"session_meta","payload":{"id":"%s","cwd":"%s","timestamp":"%s"}}\n' \
          "$now" "$id" "$PWD" "$now" > "$folder/rollout-$(date +%Y-%m-%dT%H-%M-%S)-$id.jsonl"
      fi ;;
    claude)
      if [ -n "${CLAUDE_CONFIG_DIR-}" ] && [ -n "$session_id" ]; then
        project=$(printf '%s' "$PWD" | sed 's/[^A-Za-z0-9]/-/g')
        mkdir -p "$CLAUDE_CONFIG_DIR/projects/$project"
        {
          printf '{"type":"summary"}\n'
          printf '{"type":"user","sessionId":"%s"}\n' "$session_id"
          printf '{"type":"user","cwd":"%s","sessionId":"%s","timestamp":"%s"}\n' "$PWD" "$session_id" "$now"
        } > "$CLAUDE_CONFIG_DIR/projects/$project/$session_id.jsonl"
      fi ;;
    pi)
      # A session folder holds its files directly. The default store has
      # one folder per working folder.
      folder=""
      if [ -n "$session_dir" ]; then
        folder="$session_dir"
      elif [ -n "${PI_CODING_AGENT_DIR-}" ]; then
        trimmed="${PWD#/}"
        folder="$PI_CODING_AGENT_DIR/sessions/--${trimmed//\//-}--"
      fi
      if [ -n "$folder" ]; then
        id=$(new_id)
        mkdir -p "$folder"
        printf '{"type":"session","id":"%s","version":3,"timestamp":"%s","cwd":"%s"}\n' \
          "$id" "$now" "$PWD" > "$folder/$(utc +%Y-%m-%dT%H-%M-%S)-${millis}Z_$id.jsonl"
      fi ;;
    opencode)
      id=$(new_id)
      printf '{"id":"ses_%s","title":"fake","updated":%s%s,"created":%s%s,"projectId":"global","directory":"%s"}\n' \
        "$id" "$secs" "$millis" "$secs" "$millis" "$PWD" >> "$state/opencode-sessions.jsonl" ;;
  esac
fi
stty raw -echo
# A read of bash with -n turns the terminal back to CR as LF and to the
# signal keys. A pipe from a reader keeps every byte raw. bash 5 takes the
# time of each read from EPOCHREALTIME. bash 3.2 has no EPOCHREALTIME. A
# perl reader then writes the time of each byte with Time::HiRes. It then
# passes the byte on.
if [ -n "${EPOCHREALTIME-}" ]; then
  clock=bash
  exec 3< <(exec cat)
else
  clock=perl
  exec 3< <(exec perl -MTime::HiRes=time -e '
    open(my $times, ">>", $ARGV[0]) or exit 1;
    while (sysread(STDIN, my $byte, 1)) {
      syswrite($times, sprintf("%02x %.6f\n", ord($byte), time));
      syswrite(STDOUT, $byte) or last;
    }' "$state/key-times.txt")
fi
reader=$!
trap 'kill "$reader" 2>/dev/null' EXIT
# The key files stay open, so a read of many keys opens no file per key.
exec 4>> "$state/keys.txt" 5>> "$state/key-times.txt" 6>> "$state/printed.txt"
# The file line comes first. A test that saw the pty line thus finds it.
say() {
  printf '%s\n' "$1" >&6
  printf '%s\r\n' "$1"
}
say ready
echo ready >> "$state/ready"
line=""
paste=0
ctrl_d=0
esc_at=""
# bash 3.2 gives a byte over 0x7f as a negative number. The mask keeps
# the low eight bits, so both shells write the same two digits.
record_key() {
  printf -v code '%d' "'$1"
  code=$((code & 255))
  printf '%02x\n' "$code" >&4
  if [ "$clock" = bash ]; then printf '%02x %s\n' "$code" "$EPOCHREALTIME" >&5; fi
}
while IFS= read -r -n 1 -d '' -u 3 key; do
  record_key "$key"
  if [ "$key" != $'\x04' ]; then ctrl_d=0; fi
  case "$key" in
    $'\x1b')
      # bash 3.2 takes no fraction in read -t. A perl poll of the pipe
      # waits 0.2 s for the next byte, and the read then takes it.
      if perl -e 'vec($r = "", 3, 1) = 1; exit(select($r, undef, undef, 0.2) > 0 ? 0 : 1)' &&
        IFS= read -r -n 1 -d '' -u 3 next; then
        record_key "$next"
        if [ "$next" = "[" ]; then
          sequence=""
          while IFS= read -r -n 1 -d '' -u 3 part; do
            record_key "$part"
            sequence="$sequence$part"
            if [ "$part" = "~" ]; then break; fi
          done
          case "$sequence" in
            200~) paste=1 ;;
            201~) paste=0 ;;
          esac
        fi
      elif [ "$type" = opencode ]; then
        if [ -n "$esc_at" ] && [ $((SECONDS - esc_at)) -le 5 ]; then
          say interrupted
          esc_at=""
        else
          say 'esc again to interrupt'
          esc_at=$SECONDS
        fi
      elif [ "$interrupt" = 1b ]; then
        say interrupted
      fi ;;
    $'\x03')
      if [ "$interrupt" = 03 ]; then say interrupted; fi ;;
    $'\x04')
      ctrl_d=$((ctrl_d + 1))
      case "$type" in
        claude) if [ "$ctrl_d" -ge 2 ]; then exit 0; fi ;;
        pi) if [ -z "$line" ]; then exit 0; fi ;;
        opencode) exit 0 ;;
      esac ;;
    $'\r')
      if [ "$paste" = 1 ]; then
        line="$line$key"
      else
        if { [ "$type" = codex ] || [ "$type" = custom ]; } && [ "$line" = "/quit" ]; then
          exit 0
        fi
        printf 'line %s\n' "${line//$'\n'/\\n}" >&6
        printf '%s\r\n' "${line//$'\n'/$'\r\n'}"
        line=""
      fi ;;
    *)
      line="$line$key" ;;
  esac
done
@AFTER@
"#;
