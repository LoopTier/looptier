//! CLI tests of `lptr holder restart`: the restart in place, a failed
//! check, the forced path, and a downgrade.
//!
//! The Target of a fixture runs inside the test process. Its install path
//! is a script that runs the `lptr` binary of this build with a chosen
//! build text. The script ends with `exec`, so the holder keeps its process
//! ID and its descriptors. `holder restart` without a Point runs on the
//! own Point of its data directory.

#![cfg(target_os = "linux")]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use common::holders::{alive, holder_pids, wait_until};
use common::services::{Fixture, Guard, Output, wait_for_output};
use lptr_cap_terminal::client::{InputError, connect};
use lptr_cap_terminal::session_msg::{ERR_INPUT_STALLED, SessionMsg};
use tempfile::TempDir;

/// The bound of one wait of a case.
const BOUND: Duration = Duration::from_secs(20);

/// The `lptr` binary of this build.
fn lptr() -> PathBuf {
    assert_cmd::cargo::cargo_bin("lptr")
}

/// Write an executable script into `dir`.
fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("the script must write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
        .expect("the script must run");
    path
}

/// A script that runs this build as the holder of build `build`.
fn build_script(dir: &Path, build: &str) -> PathBuf {
    build_script_with(dir, build, "")
}

/// A script that runs this build as the holder of build `build`, with
/// more variables in `env` (`NAME=value` words).
///
/// The holder writes its log lines to `holder.log` of `dir`.
fn build_script_with(dir: &Path, build: &str, env: &str) -> PathBuf {
    script(
        dir,
        build,
        &format!(
            "{env} LPTR_TEST_HOLDER_BUILD={build} exec {} \"$@\" 2>>{}",
            lptr().display(),
            dir.join("holder.log").display()
        ),
    )
}

/// Write an executable bash script into `dir`.
fn bash_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/bash\n{body}\n")).expect("the script must write");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
        .expect("the script must run");
    path
}

/// The text of `holder.log` in a folder.
fn holder_log(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("holder.log")).unwrap_or_default()
}

/// The numbers of the words `<word> <n>` in a text, in order.
fn numbers_after(text: &str, word: &str) -> Vec<u32> {
    let needle = format!("{word} ");
    let mut numbers = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&needle) {
        rest = &rest[start + needle.len()..];
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if let Ok(number) = digits.parse() {
            numbers.push(number);
        }
    }
    numbers
}

/// A fixture whose Target serves sessions, with a folder for scripts and
/// a config folder for the commands.
struct Bench {
    fixture: Fixture,
    scripts: TempDir,
    config: TempDir,
}

impl Bench {
    /// Start the fixture with the install path of build `build-a`, and
    /// start one session per name. Each shell prints 330 numbered lines,
    /// so its scrollback holds 300 or more.
    async fn start(names: &[&str]) -> Self {
        let bench = Self::empty().await;
        for name in names {
            bench
                .new_session(
                    name,
                    "i=1; while [ $i -le 330 ]; do echo \"line $i of the scrollback\"; i=$((i+1)); done\nexec /bin/sh",
                )
                .await;
        }
        bench
    }

    /// Start the fixture with the install path of build `build-a` and no
    /// session.
    async fn empty() -> Self {
        let fixture = Fixture::start(1).await;
        let scripts = TempDir::new().expect("the script folder must exist");
        let exe = build_script(scripts.path(), "build-a");
        fixture.target.daemon().terminal().set_holder_exe(exe);
        Self {
            fixture,
            scripts,
            config: TempDir::new().expect("the config folder must exist"),
        }
    }

    /// Start one session whose shell is a script with `body`, and answer
    /// its ID.
    ///
    /// An exec child runs `<shell> -c <command>` with the shell of its
    /// session. The script hands that form to `/bin/sh`.
    async fn new_session(&self, name: &str, body: &str) -> String {
        let shell = script(
            self.scripts.path(),
            &format!("shell-{name}"),
            &format!("[ \"$1\" = -c ] && exec /bin/sh \"$@\"\n{body}"),
        );
        self.new_session_with(name, &shell).await
    }

    /// Start one session with a shell, and answer its ID.
    async fn new_session_with(&self, name: &str, shell: &Path) -> String {
        let prefix = self.fixture.target_prefix();
        let started = self
            .controller(&[
                "terminal",
                "new",
                &prefix,
                "-d",
                "--name",
                name,
                "--shell",
                &shell.display().to_string(),
            ])
            .await;
        assert_eq!(started.code, 0, "{name}: {}", started.stderr);
        let mut connection = connect(self.dir()).await.expect("the holder must answer");
        let list = connection.list().await.expect("the list must come");
        list.into_iter()
            .find(|session| session.name == name)
            .map(|session| session.id)
            .expect("the session must be listed")
    }

    /// Point the install path at build `build`.
    fn install(&self, build: &str) {
        let exe = build_script(self.scripts.path(), build);
        self.fixture.target.daemon().terminal().set_holder_exe(exe);
    }

    /// A path in the script folder.
    fn file(&self, name: &str) -> PathBuf {
        self.scripts.path().join(name)
    }

    /// Attach one client to a session on the holder socket. The answer is
    /// the connection and the pane ID, after the `attached` message.
    async fn attach(
        &self,
        id: &str,
        control: bool,
    ) -> (lptr_cap_terminal::client::HolderConnection, u32) {
        let mut connection = connect(self.dir()).await.expect("the holder must answer");
        connection
            .send(&SessionMsg::SessionAttach {
                session: format!("${id}"),
                cols: (!control).then_some(80),
                rows: (!control).then_some(24),
                control,
                controller: None,
                rejoin: None,
            })
            .await
            .expect("the attach must go");
        loop {
            if let SessionMsg::Attached { pane, .. } = next(&mut connection).await {
                return (connection, pane);
            }
        }
    }

    /// Wait until the pane of a session takes no more keys.
    ///
    /// One more key goes to the pane each time. The holder answers
    /// `input_stalled` when the key finds no room in 5 s. The program of
    /// the pane then reads no input, and the keys before it fill the pane.
    /// One bound covers the whole wait, also a holder with no answer.
    async fn wait_for_stall(&self, id: &str) {
        let stalled = async {
            let mut connection = connect(self.dir()).await.expect("the holder must answer");
            loop {
                match connection.input(&format!("${id}"), b"k".to_vec()).await {
                    Err(InputError::Holder(code)) if code == ERR_INPUT_STALLED => return,
                    Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
                    Err(error) => panic!("the input must answer: {error}"),
                }
            }
        };
        tokio::time::timeout(BOUND, stalled)
            .await
            .expect("the pane must stall");
    }

    /// The IDs of the exec children of one session, from the holder.
    async fn child_ids(&self, id: &str) -> Vec<String> {
        let mut connection = connect(self.dir()).await.expect("the holder must answer");
        connection
            .send(&SessionMsg::SessionShow {
                session: format!("${id}"),
                controller: None,
            })
            .await
            .expect("the show must go");
        let mut ids = Vec::new();
        loop {
            match next(&mut connection).await {
                SessionMsg::SessionInfo { children, more, .. } => {
                    ids.extend(children.into_iter().map(|child| child.id));
                    if !more {
                        break;
                    }
                }
                SessionMsg::SessionInfoMore { children, more, .. } => {
                    ids.extend(children.into_iter().map(|child| child.id));
                    if !more {
                        break;
                    }
                }
                other => panic!("the show must answer: {other:?}"),
            }
        }
        ids
    }

    /// The data directory of the Target.
    fn dir(&self) -> &Path {
        self.fixture.target.dir()
    }

    /// Run one command of the Controller.
    async fn controller(&self, arguments: &[&str]) -> Output {
        self.run(self.fixture.controllers[0].dir(), arguments).await
    }

    /// Run one command on the Target, its own Point.
    async fn target(&self, arguments: &[&str]) -> Output {
        self.run(self.dir(), arguments).await
    }

    /// Run `lptr` against a data directory with the config folder.
    async fn run(&self, data_dir: &Path, arguments: &[&str]) -> Output {
        let mut command = Fixture::command(data_dir, "C");
        command
            .env("LPTR_CONFIG_DIR", self.config.path())
            .env_remove("LPTR_POINT")
            .args(arguments);
        wait_for_output(Guard::new(
            command.spawn().expect("the lptr binary must start"),
        ))
        .await
    }

    /// The one holder process of the Target.
    fn holder_pid(&self) -> i32 {
        let pids = holder_pids(self.dir());
        let log =
            std::fs::read_to_string(self.scripts.path().join("holder.log")).unwrap_or_default();
        let ps = std::process::Command::new("ps")
            .args(["-A", "-ww", "-o", "pid=,stat=,args="])
            .output()
            .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
            .unwrap_or_default();
        let ps: Vec<&str> = ps.lines().filter(|line| line.contains("holder")).collect();
        assert_eq!(
            pids.len(),
            1,
            "one holder: {pids:?}; log: {log}; ps: {ps:#?}"
        );
        pids[0]
    }

    /// The ID, the name, the pane ID, and the shell process of each session.
    async fn sessions(&self) -> Vec<(String, String, u32, u32)> {
        let mut connection = connect(self.dir()).await.expect("the holder must answer");
        let list = connection.list().await.expect("the list must come");
        let mut rows = Vec::new();
        for session in list {
            let pane = self.screen(&session.id).await.0;
            rows.push((session.id, session.name, pane, session.shell_pid));
        }
        rows
    }

    /// The pane ID, the snapshot data, and the first 300 scrollback lines of
    /// one session, read by a control client.
    async fn screen(&self, id: &str) -> (u32, Vec<u8>, Vec<u8>) {
        self.screen_of(id, 300).await
    }

    /// The pane ID, the snapshot data, and the first `count` scrollback
    /// lines of one session, read by a control client.
    async fn screen_of(&self, id: &str, count: u32) -> (u32, Vec<u8>, Vec<u8>) {
        let mut connection = connect(self.dir()).await.expect("the holder must answer");
        connection
            .send(&SessionMsg::SessionAttach {
                session: format!("${id}"),
                cols: None,
                rows: None,
                control: true,
                controller: None,
                rejoin: None,
            })
            .await
            .expect("the attach must go");
        let (mut pane, mut snapshot) = (0, Vec::new());
        loop {
            match next(&mut connection).await {
                SessionMsg::Snapshot {
                    pane: id,
                    data,
                    more,
                    ..
                } => {
                    pane = id;
                    snapshot.extend_from_slice(&data);
                    if !more {
                        break;
                    }
                }
                SessionMsg::SnapshotMore { data, more, .. } => {
                    snapshot.extend_from_slice(&data);
                    if !more {
                        break;
                    }
                }
                _ => {}
            }
        }
        connection
            .send(&SessionMsg::Scrollback {
                id: 1,
                pane,
                start: 0,
                count,
            })
            .await
            .expect("the fetch must go");
        let mut lines = Vec::new();
        loop {
            match next(&mut connection).await {
                SessionMsg::ScrollbackLines { data, more, .. }
                | SessionMsg::ScrollbackMore { data, more, .. } => {
                    lines.extend_from_slice(&data);
                    if !more {
                        break;
                    }
                }
                _ => {}
            }
        }
        (pane, snapshot, lines)
    }
}

/// The rows of a snapshot, as text: the snapshot drawn in a grid.
fn snapshot_rows(data: &[u8], cols: u16, rows: u16) -> Vec<String> {
    let mut grid = lptr_grid::PaneGrid::new(cols, rows, 0);
    let _ = grid.feed(data);
    let state = grid.state();
    (0..state.rows).map(|row| state.text(row)).collect()
}

/// Follow one attached client of the holder socket across a restart, as
/// the relay of the Service does.
///
/// The task reads each message. At the restart event it closes its write
/// half, and it reads on until the holder closes the connection. The
/// quiesce of the restart waits for that end. The answer holds the
/// messages before the event and the client ID of the event.
fn follow(
    connection: lptr_cap_terminal::client::HolderConnection,
) -> tokio::task::JoinHandle<(Vec<SessionMsg>, Option<u32>)> {
    tokio::spawn(async move {
        let (mut reader, writer) = connection.into_stream().into_split();
        let mut writer = Some(writer);
        let mut seen = Vec::new();
        let mut client = None;
        loop {
            match tokio::time::timeout(
                BOUND,
                lptr_cap_terminal::holder::socket::read_msg(&mut reader),
            )
            .await
            {
                Ok(Ok(SessionMsg::HolderRestarting { client: id })) => {
                    client = id;
                    // The drop closes the write half.
                    drop(writer.take());
                }
                Ok(Ok(message)) => seen.push(message),
                Ok(Err(_)) => return (seen, client),
                Err(_) => panic!("the old connection must end"),
            }
        }
    })
}

/// Wait for a followed client, and answer whether it read the restart
/// event before the end of its connection.
async fn restart_event_then_end(
    followed: tokio::task::JoinHandle<(Vec<SessionMsg>, Option<u32>)>,
) -> bool {
    followed
        .await
        .expect("the follow must not panic")
        .1
        .is_some()
}

/// The open descriptors of a process: the number, the target, and
/// whether close-on-exec is set.
fn fd_table(pid: i32) -> Vec<(i32, String, bool)> {
    let mut rows = Vec::new();
    let Ok(entries) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
        return rows;
    };
    for entry in entries.flatten() {
        let Ok(number) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let target = std::fs::read_link(entry.path())
            .map(|path| path.display().to_string())
            .unwrap_or_default();
        let info =
            std::fs::read_to_string(format!("/proc/{pid}/fdinfo/{number}")).unwrap_or_default();
        let flags = info
            .lines()
            .find_map(|line| line.strip_prefix("flags:"))
            .and_then(|text| i64::from_str_radix(text.trim(), 8).ok())
            .unwrap_or(0);
        rows.push((number, target, flags & 0o2_000_000 != 0));
    }
    rows.sort();
    rows
}

/// The descriptors of a process above 2 without close-on-exec.
fn open_on_exec(pid: i32) -> Vec<(i32, String, bool)> {
    fd_table(pid)
        .into_iter()
        .filter(|(number, _, cloexec)| *number > 2 && !*cloexec)
        .collect()
}

/// The threads of a process that block SIGTERM or SIGINT.
fn threads_that_block_a_stop(pid: i32) -> Vec<String> {
    let mut blocked = Vec::new();
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return blocked;
    };
    for task in tasks.flatten() {
        let status = std::fs::read_to_string(task.path().join("status")).unwrap_or_default();
        let mask = status
            .lines()
            .find_map(|line| line.strip_prefix("SigBlk:"))
            .and_then(|text| u64::from_str_radix(text.trim(), 16).ok())
            .unwrap_or(0);
        // Bit n - 1 stands for signal n: SIGTERM is 15, SIGINT is 2.
        if mask & (1 << 14) != 0 || mask & (1 << 1) != 0 {
            blocked.push(task.file_name().to_string_lossy().into_owned());
        }
    }
    blocked
}

/// The children of a process that ended and wait for their reap.
fn zombie_children(pid: i32) -> Vec<String> {
    let output = std::process::Command::new("ps")
        .args(["-A", "-o", "pid=,ppid=,stat="])
        .output()
        .expect("ps must run");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.get(1) == Some(&pid.to_string().as_str())
                && fields.get(2).is_some_and(|stat| stat.starts_with('Z'))
        })
        .map(str::to_string)
        .collect()
}

/// A script that passes the state check and then turns into a folder, so
/// the `execve` of the restart fails.
fn vanishing_script(dir: &Path) -> PathBuf {
    script(
        dir,
        "vanishing",
        &format!(
            "if [ \"$3 $4\" = \"holder formats\" ]; then {} \"$@\"; rm -f \"$0\"; mkdir \"$0\"; exit 0; fi\nexec {} \"$@\"",
            lptr().display(),
            lptr().display()
        ),
    )
}

/// Read a holder connection until `pane_exit`, and answer its code and
/// its signal.
async fn pane_exit(
    connection: &mut lptr_cap_terminal::client::HolderConnection,
) -> (Option<i32>, Option<i32>) {
    loop {
        if let SessionMsg::PaneExit { code, signal, .. } = next(connection).await {
            return (code, signal);
        }
    }
}

/// Read the next message of a holder connection, with a bound.
async fn next(connection: &mut lptr_cap_terminal::client::HolderConnection) -> SessionMsg {
    tokio::time::timeout(BOUND, connection.recv())
        .await
        .expect("a message must come")
        .expect("the connection must stay open")
}

/// `holder restart` moves the holder to the new build in place.
///
/// Two sessions printed 330 lines each. The install path then names build
/// `build-b`. The restart exits 0 with the line of both builds, the two
/// sessions, and a time. The holder and each shell keep their process
/// IDs, and the holder runs the binary of this build. The snapshot and
/// the first 300 scrollback lines of each pane are equal before and
/// after. The session IDs, the names, and the pane IDs stay.
///
/// Falsification: let the new image skip the load of the scrollback
/// (`PaneTask::restored`). The scrollback after the restart is then
/// empty, and that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_in_place_keeps_pids_screens_and_scrollback() {
    let bench = Bench::start(&["alpha", "beta"]).await;
    let holder = bench.holder_pid();
    let sessions = bench.sessions().await;
    assert_eq!(sessions.len(), 2);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut screens = Vec::new();
    for (id, ..) in &sessions {
        let screen = bench.screen(id).await;
        assert!(
            String::from_utf8_lossy(&screen.2).contains("line 300 of the scrollback")
                || String::from_utf8_lossy(&screen.2).contains("line 299 of the scrollback"),
            "the scrollback holds the lines"
        );
        screens.push(screen);
    }

    let exe = build_script(bench.scripts.path(), "build-b");
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    let line = String::from_utf8_lossy(&restarted.stdout);
    assert!(
        line.contains("from build-a to build-b") && line.contains("2 sessions"),
        "{line}"
    );
    assert!(line.trim_end().ends_with(" ms"), "{line}");

    assert_eq!(
        bench.holder_pid(),
        holder,
        "the holder keeps its process ID"
    );
    let exe = std::fs::read_link(format!("/proc/{holder}/exe")).expect("the holder binary");
    assert_eq!(exe, lptr(), "the holder runs the binary of this build");
    let after = bench.sessions().await;
    assert_eq!(after, sessions, "the IDs, names, panes, and shells stay");
    for ((id, ..), before) in sessions.iter().zip(&screens) {
        let screen = bench.screen(id).await;
        assert_eq!(screen.1, before.1, "the snapshot of {id} stays");
        assert_eq!(screen.2, before.2, "the scrollback of {id} stays");
    }
    for (.., shell) in &sessions {
        assert!(
            alive(i32::try_from(*shell).unwrap_or(0)),
            "shell {shell} runs on"
        );
    }
}

/// Send `holder_restart` with `only_other_build` to the Service of the
/// bench, and answer the result.
async fn upgrade_step(bench: &Bench) -> lptr_ipc::HolderRestartResult {
    let params = lptr_ipc::encode_body(&lptr_ipc::HolderRestartParams {
        only_other_build: true,
        ..Default::default()
    })
    .expect("the params encode");
    let body = lptr::client::call_with_params(bench.dir(), lptr_ipc::CMD_HOLDER_RESTART, &params)
        .await
        .expect("the restart must answer")
        .expect("the answer holds a body");
    lptr_ipc::decode_body(&body).expect("the answer decodes")
}

/// A bench whose holder runs the build text `holder` with one session
/// `alpha`. The install path then names the build text of this build,
/// which is the build of the Service.
async fn bench_with_holder_build(holder: &str) -> Bench {
    let bench = Bench::empty().await;
    bench.install(holder);
    bench.new_session("alpha", "exec /bin/sh").await;
    bench.install(lptr_build::BUILD);
    bench
}

/// One version and two commits are two builds, so the upgrade step moves
/// the holder.
///
/// The holder runs `<version>+aaaaaaaaa`. The Service runs the build text
/// of this build: the same version and another commit. The step moves the
/// holder in place: `before` and `after` differ, and the shell keeps its
/// process ID.
///
/// Falsification: let the Service compare the version part alone in
/// `holder_restart`. The equal versions then restart nothing, and the
/// restart assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_commits_of_one_version_move_the_holder() {
    let other = format!("{}+aaaaaaaaa", lptr_build::VERSION);
    assert_ne!(other, lptr_build::BUILD, "two commits");
    let bench = bench_with_holder_build(&other).await;
    let holder = bench.holder_pid();
    let sessions = bench.sessions().await;
    assert_eq!(sessions.len(), 1, "{sessions:?}");

    let result = upgrade_step(&bench).await;
    assert!(result.running && result.restarted, "{result:?}");
    assert_eq!(result.before.as_deref(), Some(other.as_str()));
    assert_eq!(result.after.as_deref(), Some(lptr_build::BUILD));
    assert_ne!(result.before, result.after, "two builds");
    let before = lptr_build::parse(&other).expect("the holder text parses");
    let after = lptr_build::parse(lptr_build::BUILD).expect("the own text parses");
    assert_eq!(before.version, after.version, "one version");
    assert_ne!(before.commit, after.commit, "two commits");

    assert_eq!(bench.holder_pid(), holder, "the holder moves in place");
    let moved = bench.sessions().await;
    assert_eq!(moved, sessions, "the shell keeps its process ID");
    let shell = i32::try_from(sessions[0].3).unwrap_or(0);
    assert!(alive(shell), "the shell runs on");
}

/// Equal build texts change nothing.
///
/// The holder runs the build text of the Service. The upgrade step
/// restarts nothing, and `before` equals `after`.
///
/// Falsification: drop the equal-build check of `holder_restart`. The
/// step then restarts the holder, and the assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn equal_build_texts_change_nothing() {
    let bench = bench_with_holder_build(lptr_build::BUILD).await;
    let holder = bench.holder_pid();
    let sessions = bench.sessions().await;

    let result = upgrade_step(&bench).await;
    assert!(result.running && !result.restarted, "{result:?}");
    assert_eq!(result.before.as_deref(), Some(lptr_build::BUILD));
    assert_eq!(result.before, result.after, "one build");
    assert_eq!(bench.holder_pid(), holder, "the same holder runs");
    assert_eq!(bench.sessions().await, sessions, "the session stays");
}

/// The Service writes the line of a restart and of a failed restart
/// into its own log.
///
/// The holder of the bench writes its lines to its own file. The log of
/// the test process thus holds the lines of the Service alone. A restart
/// to build `build-b` gives one `info` line with both builds, the count
/// 1, and the time. A restart whose state check then fails gives one
/// `warn` line with `state_version`. Neither line names the session. A
/// forced restart then starts a new holder of the build of the Service.
/// After it, an install restart finds equal builds. Neither of the two
/// adds a line.
///
/// Falsification: let the Service skip its line of a failed restart. The
/// count of the `warn` lines then goes RED. Let it write the `info` line
/// for every answer of a running holder. The forced restart then adds a
/// line, and the count after it goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_service_logs_each_restart_and_each_failed_restart() {
    let sink = common::log_sink::LogSink::install();
    let bench = Bench::start(&["alpha"]).await;
    let exe = build_script(bench.scripts.path(), "build-b");
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    let info = sink
        .lines_with("session holder restarted from build build-a to build build-b: 1 sessions in ");
    assert_eq!(info.len(), 1, "one info line of the Service: {info:?}");
    assert!(
        info[0].contains("INFO") && info[0].ends_with(" ms"),
        "{}",
        info[0]
    );

    let exe = script(
        bench.scripts.path(),
        "other-format",
        &format!(
            "if [ \"$3 $4\" = \"holder formats\" ]; then echo 'state 2-2 holder 1-4'; exit 0; fi\nexec {} \"$@\"",
            lptr().display()
        ),
    );
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let refused = bench.target(&["holder", "restart"]).await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    let warned = sink.lines_with("session holder restart failed");
    assert_eq!(warned.len(), 1, "one warn line of the Service: {warned:?}");
    assert!(
        warned[0].contains("WARN")
            && warned[0].ends_with("session holder restart failed: state_version"),
        "{}",
        warned[0]
    );
    for line in info.iter().chain(&warned) {
        assert!(!line.contains("alpha"), "no session name: {line}");
    }

    // A forced restart ends the session and starts a new holder. Its
    // answer holds no time and no code, so the Service writes no line.
    let lines = |sink: &common::log_sink::LogSink| {
        (
            sink.lines_with("session holder restarted").len(),
            sink.lines_with("session holder restart failed").len(),
        )
    };
    let forced = bench.target(&["holder", "restart", "--force"]).await;
    assert_eq!(forced.code, 0, "{}", forced.stderr);
    assert!(
        String::from_utf8_lossy(&forced.stdout).contains("the old session holder stopped"),
        "{}",
        String::from_utf8_lossy(&forced.stdout)
    );
    assert_eq!(lines(&sink), (1, 1), "a forced restart writes no line");

    // The new holder runs the build of this Service. The upgrade step of
    // an install then finds equal builds and writes no line.
    let params = lptr_ipc::encode_body(&lptr_ipc::HolderRestartParams {
        only_other_build: true,
        ..Default::default()
    })
    .expect("the params encode");
    let body = lptr::client::call_with_params(bench.dir(), lptr_ipc::CMD_HOLDER_RESTART, &params)
        .await
        .expect("the restart must answer")
        .expect("the answer holds a body");
    let result: lptr_ipc::HolderRestartResult =
        lptr_ipc::decode_body(&body).expect("the answer decodes");
    let own = lptr_cap_terminal::holder::socket::BUILD;
    assert!(
        result.running && !result.restarted && result.before.as_deref() == Some(own),
        "equal builds restart nothing: {result:?}"
    );
    assert_eq!(
        lines(&sink),
        (1, 1),
        "a restart of equal builds writes no line"
    );
}

/// A failed restart writes one line of the Service, and no line holds a
/// path.
///
/// The holder runs and holds its lock. Its socket file then takes the mode
/// 000, so the connect of the Service fails with a permission error. That
/// error holds the path of the data directory. The restart exits 1. The
/// log of the Service gains exactly one line about the holder: the `warn`
/// line with `holder_unavailable`. No new line holds the path of the data
/// directory.
///
/// Falsification: let the restart of the Service log the connect error
/// again. The count of the new holder lines then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_restart_writes_one_service_line_with_no_path() {
    let sink = common::log_sink::LogSink::install();
    let bench = Bench::start(&["alpha"]).await;
    let socket = lptr_cap_terminal::holder::socket::socket_path(bench.dir());
    let before = sink.lines_with("").len();
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o000))
        .expect("the socket mode must change");
    let refused = bench.target(&["holder", "restart"]).await;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .expect("the socket mode must come back");
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    let added: Vec<String> = sink.lines_with("").into_iter().skip(before).collect();
    let holder: Vec<&String> = added
        .iter()
        .filter(|line| line.contains("session holder"))
        .collect();
    assert_eq!(holder.len(), 1, "one holder line of the Service: {added:?}");
    assert!(
        holder[0].contains("WARN")
            && holder[0].ends_with("session holder restart failed: holder_unavailable"),
        "{}",
        holder[0]
    );
    let path = bench.dir().display().to_string();
    for line in &added {
        assert!(!line.contains(&path), "no line holds the path: {line}");
    }
}

/// A Service process with a home of its own, and a holder of the range
/// `1..=3` with one session.
///
/// The Service reads `XDG_CONFIG_HOME` under its home, so its unit folder
/// holds no socket unit. Its install path is the `lptr` binary of this
/// build, with no test range. A holder that it starts thus has the range
/// `1..=4`.
struct OldHolderBench {
    /// The old holder process.
    _holder: common::fake_agent::HomeHolder,
    /// The guard that ends every holder of the data directory.
    _guard: common::holders::HolderGuard,
    /// The Service process.
    _service: common::ServiceProcess,
    /// The process ID of the old holder.
    pid: i32,
    /// The config folder of the commands.
    config: TempDir,
    /// The home of the holder and of the Service.
    _home: TempDir,
    /// The data directory.
    data: TempDir,
}

impl OldHolderBench {
    /// Start the old holder, one session, and the Service.
    async fn start() -> Self {
        let data = TempDir::new().expect("the data folder must exist");
        let home = TempDir::new().expect("the home must exist");
        let config = TempDir::new().expect("the config folder must exist");
        let holder = common::fake_agent::HomeHolder::start(data.path(), home.path(), Some("1-3"));
        let guard = common::holders::HolderGuard {
            data_dir: data.path().to_path_buf(),
        };
        let holders = holder_pids(data.path());
        assert_eq!(holders.len(), 1, "one old holder: {holders:?}");
        let mut connection = connect(data.path()).await.expect("the holder answers");
        assert_eq!(connection.version(), 3, "the holder serves version 3");
        connection
            .send(&SessionMsg::SessionNew {
                name: Some("old".to_string()),
                cwd: None,
                shell: Some("/bin/sh".to_string()),
                cols: 80,
                rows: 24,
                attach: false,
                controller: None,
                kind: None,
                agent: None,
                program: None,
            })
            .await
            .expect("the start goes out");
        match tokio::time::timeout(BOUND, connection.recv()).await {
            Ok(Ok(SessionMsg::SessionStarted { .. })) => {}
            other => panic!("the session starts: {other:?}"),
        }
        drop(connection);
        let service = common::ServiceProcess::builder(data.path())
            .env("HOME", &home.path().display().to_string())
            .env(
                "XDG_CONFIG_HOME",
                &home.path().join("config").display().to_string(),
            )
            .without_local_discovery()
            .start();
        Self {
            _holder: holder,
            _guard: guard,
            _service: service,
            pid: holders[0],
            config,
            _home: home,
            data,
        }
    }

    /// Run one command of the own Point of the data directory.
    async fn run(&self, arguments: &[&str]) -> Output {
        let mut command = Fixture::command(self.data.path(), "C");
        command
            .env("LPTR_CONFIG_DIR", self.config.path())
            .env_remove("LPTR_POINT")
            .args(arguments);
        wait_for_output(Guard::new(
            command.spawn().expect("the lptr binary must start"),
        ))
        .await
    }
}

/// A holder of the range `1..=3` refuses a restart in place.
///
/// The holder has one session. `holder restart` exits 1. Its stderr holds
/// the `restart_unsupported` line and the line that names `--force`. The
/// holder runs on with the same process ID and its session.
///
/// Falsification: let the Service skip its refusal of an old holder
/// without `--force` (`run_holder_restart`). The restart then ends the
/// old holder as a forced one does, and the exit code goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_holder_gives_restart_unsupported() {
    let bench = OldHolderBench::start().await;
    let refused = bench.run(&["holder", "restart"]).await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    let english = lptr::i18n::Catalog::english();
    assert!(
        refused
            .stderr
            .contains(&english.get("error-restart-unsupported")),
        "{}",
        refused.stderr
    );
    assert!(
        refused.stderr.contains(&english.get("msg-holder-old-runs")),
        "the line names --force: {}",
        refused.stderr
    );
    assert_eq!(
        holder_pids(bench.data.path()),
        vec![bench.pid],
        "the old holder runs on"
    );
    assert!(alive(bench.pid), "the old holder process runs");
    let mut connection = connect(bench.data.path())
        .await
        .expect("the old holder answers");
    assert_eq!(connection.version(), 3);
    let list = connection.list().await.expect("the list comes");
    assert_eq!(list.len(), 1, "the session stays: {list:?}");
}

/// A forced restart ends a holder of the range `1..=3` and starts a new one.
///
/// The old holder has one session. `holder restart --force` exits 0 with
/// the forced line and the count 1. The old holder process ends by
/// SIGTERM. A new holder of the range `1..=4` then serves the folder.
///
/// Falsification: let the Service skip the SIGTERM of an old holder
/// (`run_holder_restart`). The old holder then keeps its lock, the
/// restart ends with `holder_lock`, and the exit code goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn force_ends_an_old_holder_and_starts_a_new_one() {
    let bench = OldHolderBench::start().await;
    let forced = bench.run(&["holder", "restart", "--force"]).await;
    assert_eq!(forced.code, 0, "{}", forced.stderr);
    let line = lptr::i18n::Catalog::english().getn1("msg-holder-restart-forced", "count", 1);
    assert_eq!(forced.lines(), [line], "the forced line with the count 1");
    assert!(
        wait_until(BOUND, || !alive(bench.pid)),
        "the old holder process ends"
    );
    let holders = holder_pids(bench.data.path());
    assert_eq!(holders.len(), 1, "one new holder: {holders:?}");
    assert_ne!(holders[0], bench.pid, "the holder is a new process");
    let connection = connect(bench.data.path())
        .await
        .expect("the new holder answers");
    assert_eq!(connection.version(), 4, "the new holder serves version 4");
}

/// A failed check leaves the old holder; the line names `--force`.
///
/// The install path prints `state 2-2 holder 1-4` for `holder formats`.
/// The restart exits 1 with `state_version` and the line that the old
/// holder runs. The holder and its session stay.
///
/// Falsification: let the state check pass any line. The restart then
/// runs, and the exit code goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_check_leaves_the_old_holder() {
    let bench = Bench::start(&["alpha"]).await;
    let holder = bench.holder_pid();
    let sessions = bench.sessions().await;
    let exe = script(
        bench.scripts.path(),
        "other-format",
        &format!(
            "if [ \"$3 $4\" = \"holder formats\" ]; then echo 'state 2-2 holder 1-4'; exit 0; fi\nexec {} \"$@\"",
            lptr().display()
        ),
    );
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let refused = bench.target(&["holder", "restart"]).await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert!(
        refused.stderr.contains("cannot read the saved state"),
        "{}",
        refused.stderr
    );
    assert!(
        refused.stderr.contains("lptr holder restart --force"),
        "{}",
        refused.stderr
    );
    assert_eq!(bench.holder_pid(), holder, "the old holder runs");
    assert_eq!(bench.sessions().await, sessions, "the session stays");
    let log = holder_log(bench.scripts.path());
    let warned: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("session holder restart failed at the step"))
        .collect();
    assert_eq!(warned.len(), 1, "one warn line: {log}");
    assert!(
        warned[0].contains("WARN")
            && warned[0].ends_with("at the step state_check: state_version (open connections: 1)"),
        "{}",
        warned[0]
    );
}

/// `--force` after a failed check stops the old holder and starts a new
/// one.
///
/// The install path fails the state check. `holder restart --force` exits
/// 0 with the forced line and the count 1. A new holder process runs, and
/// it holds no session.
///
/// Falsification: let the forced path keep the old holder. The process
/// ID then stays, and that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn force_after_a_failed_check_starts_a_new_holder() {
    let bench = Bench::start(&["alpha"]).await;
    let holder = bench.holder_pid();
    let exe = script(
        bench.scripts.path(),
        "other-format",
        &format!(
            "if [ \"$3 $4\" = \"holder formats\" ]; then echo 'state 2-2 holder 1-4'; exit 0; fi\nexec {} \"$@\"",
            lptr().display()
        ),
    );
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let forced = bench.target(&["holder", "restart", "--force"]).await;
    assert_eq!(forced.code, 0, "{}", forced.stderr);
    let line = String::from_utf8_lossy(&forced.stdout);
    assert!(
        line.contains("the old session holder stopped and 1 session ended"),
        "{line}"
    );
    assert!(
        wait_until(BOUND, || holder_pids(bench.dir())
            .first()
            .is_some_and(|pid| *pid != holder)),
        "a new holder runs"
    );
    assert!(
        bench.sessions().await.is_empty(),
        "the new holder holds no session"
    );
}

/// A downgrade fails the check as an older binary does.
///
/// The install path exits 2 with a usage line for `holder formats`, as an
/// `lptr` of an earlier build does. The restart exits 1 with
/// `state_version`, and the old holder and its session stay.
///
/// Falsification: let the state check pass a child that failed. The
/// restart then runs, and the exit code goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_downgrade_fails_the_check() {
    let bench = Bench::start(&["alpha"]).await;
    let holder = bench.holder_pid();
    let sessions = bench.sessions().await;
    let exe = script(
        bench.scripts.path(),
        "older",
        &format!(
            "if [ \"$3 $4\" = \"holder formats\" ]; then echo \"error: unrecognized subcommand 'formats'\" >&2; exit 2; fi\nexec {} \"$@\"",
            lptr().display()
        ),
    );
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let refused = bench.target(&["holder", "restart"]).await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert!(
        refused.stderr.contains("cannot read the saved state"),
        "{}",
        refused.stderr
    );
    assert_eq!(bench.holder_pid(), holder, "the old holder runs");
    assert_eq!(bench.sessions().await, sessions, "the session stays");
}

/// A unit folder of the manager and the fake manager tools, beside a
/// bench. The units name the `lptr` binary of this build and the data
/// directory of the bench. An install of the holder units leaves them so.
struct Units {
    config: TempDir,
    runtime: TempDir,
    tools: common::FakeTools,
}

impl Units {
    /// Write the three units for the bench, and make the fake tools. The
    /// fake `systemctl show` names a running Service of this binary.
    fn new(bench: &Bench) -> Self {
        use lptr::service_manager::files::{HolderServiceUnit, HolderSocketUnit, UnitFile};
        let config = TempDir::new().expect("the config folder must exist");
        let folder = config.path().join("systemd/user");
        std::fs::create_dir_all(&folder).expect("the unit folder must exist");
        let data_dir = bench.dir().to_path_buf();
        let unit = UnitFile {
            binary: lptr(),
            data_dir: Some(data_dir.clone()),
        };
        std::fs::write(folder.join("lptr.service"), unit.text()).expect("the unit writes");
        let socket = HolderSocketUnit {
            data_dir: data_dir.clone(),
        };
        let socket = socket.text().expect("the socket unit has a text");
        std::fs::write(folder.join("lptr-holder.socket"), socket).expect("the unit writes");
        let service = HolderServiceUnit {
            binary: lptr(),
            data_dir,
        };
        std::fs::write(folder.join("lptr-holder.service"), service.text())
            .expect("the unit writes");
        // The Service of the bench listens in this test process, so this
        // process is the main process of the unit.
        let show = format!(
            "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\nSubState=running\n\
             MainPID={}\nNRestarts=0\nExecMainCode=0\nExecMainStatus=0\n\
             ExecStart={{ path={} ; argv[]={} service run ; ignore_errors=no }}\n",
            std::process::id(),
            lptr().display(),
            lptr().display()
        );
        Self {
            config,
            runtime: TempDir::new().expect("the runtime folder must exist"),
            tools: common::FakeTools::builder().show(&show).write(),
        }
    }

    /// Run `service upgrade` on the data directory of the bench, with the
    /// fake tools first on `PATH`.
    async fn upgrade(&self, bench: &Bench) -> Output {
        self.upgrade_with(bench, &[]).await
    }

    /// Run `service upgrade` with `args` on the data directory of the
    /// bench, with the fake tools first on `PATH`.
    async fn upgrade_with(&self, bench: &Bench, args: &[&str]) -> Output {
        let mut command = Fixture::command(bench.dir(), "C");
        command
            .env("LPTR_CONFIG_DIR", bench.config.path())
            .env("XDG_CONFIG_HOME", self.config.path())
            .env("XDG_RUNTIME_DIR", self.runtime.path())
            .env("HOME", self.config.path())
            .env("PATH", self.tools.path_env(false))
            .env_remove("LPTR_POINT")
            .args(["service", "upgrade"])
            .args(args);
        wait_for_output(Guard::new(
            command.spawn().expect("the lptr binary must start"),
        ))
        .await
    }
}

/// The build text of a holder that is newer than this build.
const NEWER_BUILD: &str = "99.0.0+bbbbbbbbb";

/// `service upgrade` keeps the old holder when the state check fails.
///
/// The holder runs a newer build with one session. The install path
/// answers `holder formats` without the format of the saved state. The
/// step exits 1 with the error line and the warning that names
/// `lptr holder restart --force`. The holder keeps its process ID, and the
/// session keeps its shell.
///
/// Wrong product: a step that ignores a failed check and exits 0. The
/// exit code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_upgrade_keeps_the_holder_when_the_check_fails() {
    let bench = bench_with_holder_build(NEWER_BUILD).await;
    let units = Units::new(&bench);
    let holder = bench.holder_pid();
    let sessions = bench.sessions().await;
    let exe = script(
        bench.scripts.path(),
        "other-format",
        &format!(
            "if [ \"$3 $4\" = \"holder formats\" ]; then echo 'state 2-2 holder 1-4'; exit 0; fi\nexec {} \"$@\"",
            lptr().display()
        ),
    );
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);

    let refused = units.upgrade(&bench).await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert!(
        refused.stderr.contains("cannot read the saved state"),
        "{}",
        refused.stderr
    );
    assert!(
        refused.stderr.contains("lptr holder restart --force"),
        "{}",
        refused.stderr
    );
    assert_eq!(
        refused
            .stderr
            .lines()
            .filter(|line| line.starts_with("warning:"))
            .count(),
        1,
        "exactly one warning line: {}",
        refused.stderr
    );
    assert_eq!(bench.holder_pid(), holder, "the old holder runs");
    assert_eq!(bench.sessions().await, sessions, "the session stays");

    // The JSON form of a failed step prints no JSON on stdout.
    let refused = units.upgrade_with(&bench, &["--json"]).await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert!(refused.stdout.is_empty(), "no JSON: {:?}", refused.stdout);
    assert_eq!(bench.holder_pid(), holder, "the old holder runs");
}

/// `service upgrade` moves a newer holder to this older build when the
/// state check passes. No version order stops the move.
///
/// The holder runs a newer build with one session. The install path runs
/// this build and holds the format of the saved state. The step exits 0,
/// and the session keeps its shell. A second step then finds the holder
/// current: the holder runs this build.
///
/// Wrong product: a step that refuses a move to an older build. The exit
/// code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_upgrade_to_an_older_build_follows_the_check() {
    let bench = bench_with_holder_build(NEWER_BUILD).await;
    let units = Units::new(&bench);
    let sessions = bench.sessions().await;

    let moved = units.upgrade(&bench).await;
    assert_eq!(moved.code, 0, "{}", moved.stderr);
    let shells = |rows: &[(String, String, u32, u32)]| -> Vec<(String, u32)> {
        rows.iter().map(|row| (row.0.clone(), row.3)).collect()
    };
    assert_eq!(
        shells(&bench.sessions().await),
        shells(&sessions),
        "the session keeps its shell"
    );

    let again = units.upgrade(&bench).await;
    assert_eq!(again.code, 0, "{}", again.stderr);
    let line = String::from_utf8_lossy(&again.stdout);
    assert_eq!(
        line,
        format!(
            "the build {} is current; nothing changed\n",
            lptr_build::BUILD
        ),
        "the holder runs this build"
    );
}

/// `holder restart` with no holder prints the no-holder line and exits 0.
///
/// Falsification: let the restart start a holder. The command then names
/// a restart, and the line goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_without_a_holder_exits_zero() {
    let bench = Bench::start(&[]).await;
    let none = bench.target(&["holder", "restart"]).await;
    assert_eq!(none.code, 0, "{}", none.stderr);
    assert_eq!(
        String::from_utf8_lossy(&none.stdout).trim_end(),
        "no session holder runs on the point"
    );
    assert!(holder_pids(bench.dir()).is_empty(), "no holder started");
}

/// A dry run with a passing check names both builds and changes nothing.
///
/// The holder runs build `build-a`, and the install path names build
/// `build-b`. One interactive client is attached to `alpha` on a pty.
/// `holder restart --dry-run` exits 0 with the line of the two sessions
/// that would stay. The holder keeps its process ID and still names
/// `build-a`, and the sessions stay. The client got no byte in that time:
/// no snapshot and no restart event. It is still attached.
///
/// Falsification: let the dry run of the holder run the restart. The
/// holder then names `build-b`, and that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_with_a_passing_check_changes_nothing() {
    let bench = Bench::start(&["alpha", "beta"]).await;
    let holder = bench.holder_pid();
    let sessions = bench.sessions().await;
    let prefix = bench.fixture.target_prefix();
    let config = bench.config.path().display().to_string();
    let mut client = common::pty::PtyClient::spawn(
        bench.fixture.controllers[0].dir(),
        &["terminal", "attach", &prefix, "alpha"],
        &[("LPTR_CONFIG_DIR", &config)],
        80,
        24,
    );
    assert!(
        client.wait_text("line 330 of the scrollback", BOUND),
        "the client shows the screen: {}",
        client.screen_text()
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = client.raw_text().len();
    let mut watch = connect(bench.dir()).await.expect("the holder must answer");
    watch
        .send(&SessionMsg::Watch {})
        .await
        .expect("the watch must go");
    loop {
        match next(&mut watch).await {
            SessionMsg::Sessions { more: false, .. }
            | SessionMsg::SessionsMore { more: false, .. } => break,
            _ => {}
        }
    }
    let exe = build_script(bench.scripts.path(), "build-b");
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let checked = bench.target(&["holder", "restart", "--dry-run"]).await;
    assert_eq!(checked.code, 0, "{}", checked.stderr);
    let line = String::from_utf8_lossy(&checked.stdout);
    assert!(line.contains("2 sessions would stay"), "{line}");
    // The dry run names the build of the running Service as `after`.
    let service_build = lptr_cap_terminal::holder::socket::BUILD;
    assert!(
        line.contains(&format!("from build-a to {service_build}")),
        "{line}"
    );
    assert_eq!(
        bench.holder_pid(),
        holder,
        "the holder keeps its process ID"
    );
    // The watch feed got no restart event, and it stays open.
    let quiet = tokio::time::timeout(Duration::from_millis(500), watch.recv()).await;
    assert!(quiet.is_err(), "the watch feed got nothing: {quiet:?}");
    let connection = connect(bench.dir()).await.expect("the holder must answer");
    assert_eq!(
        connection.holder_build(),
        "build-a",
        "the holder serves the old build"
    );
    assert_eq!(bench.sessions().await, sessions, "the sessions stay");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        client.raw_text().len(),
        before,
        "the client got no snapshot and no restart event"
    );
    assert!(client.running(), "the client is still attached");
    client.hang_up();
    assert!(client.wait_exit(BOUND).is_some(), "the client ends");
    // A restart reads each watch connection to its end. This raw feed
    // closes no write half, so it goes first.
    drop(watch);
    // The dry run set no restart flag: a restart runs right after it.
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
}

/// A dry run with a failed check lists the sessions that `--force` ends.
///
/// The install path fails the state check. The dry run exits 0 with the
/// `state_version` line and a line per session with its name and its ID.
/// Both sessions run on.
///
/// Falsification: let the dry run skip the list. The session lines are
/// then gone, and that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_with_a_failed_check_lists_the_sessions() {
    let bench = Bench::start(&["alpha", "beta"]).await;
    let sessions = bench.sessions().await;
    let exe = script(
        bench.scripts.path(),
        "other-format",
        &format!(
            "if [ \"$3 $4\" = \"holder formats\" ]; then echo 'state 2-2 holder 1-4'; exit 0; fi\nexec {} \"$@\"",
            lptr().display()
        ),
    );
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let checked = bench.target(&["holder", "restart", "--dry-run"]).await;
    assert_eq!(checked.code, 0, "{}", checked.stderr);
    assert!(
        checked.stderr.contains("cannot read the saved state"),
        "{}",
        checked.stderr
    );
    let out = String::from_utf8_lossy(&checked.stdout);
    assert!(out.contains("would end 2 sessions"), "{out}");
    for (id, name, ..) in &sessions {
        assert!(out.contains(&format!("{name} (${id})")), "{name}: {out}");
    }
    assert_eq!(bench.sessions().await, sessions, "both sessions run on");
}

/// `--dry-run` with `--force` is a usage error.
///
/// Falsification: drop the conflict of the two flags. The command then
/// runs, and the exit code goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_with_force_is_a_usage_error() {
    let bench = Bench::start(&[]).await;
    let refused = bench
        .target(&["holder", "restart", "--dry-run", "--force"])
        .await;
    assert_eq!(refused.code, 2, "{}", refused.stderr);
}

/// A dry run with no holder prints the no-holder line and exits 0.
///
/// Falsification: let the dry run start a holder. A holder process then
/// runs, and that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_without_a_holder_exits_zero() {
    let bench = Bench::start(&[]).await;
    let none = bench.target(&["holder", "restart", "--dry-run"]).await;
    assert_eq!(none.code, 0, "{}", none.stderr);
    assert_eq!(
        String::from_utf8_lossy(&none.stdout).trim_end(),
        "no session holder runs on the point"
    );
    assert!(holder_pids(bench.dir()).is_empty(), "no holder started");
}

/// The keys that wait in a pane reach its program in order.
///
/// The program waits for a start file and sleeps 1 s. It then reads its
/// input one byte at a time into a file. A client sends 40 000 numbered
/// bytes in 20 `input` messages before the start. The restart runs while
/// the program sleeps, so its quiesce waits for the keys. The restart
/// exits 0, and the file holds every byte once, in the order of the
/// send. The attached client reads the restart event and the end of its
/// connection.
///
/// Falsification: let the quiesce of a pane answer before its keys
/// drained, and let the export drop the keys. The file then misses the
/// last keys, and the length assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn queued_keys_reach_the_program_in_order() {
    let bench = Bench::empty().await;
    let out = bench.file("keys.out");
    let go = bench.file("go");
    let reader = bash_script(
        bench.scripts.path(),
        "reader",
        &format!(
            "stty raw -echo\nwhile [ ! -e {go} ]; do sleep 0.05; done\nsleep 1\nexec 3>>{out}\nwhile IFS= read -r -s -N 1 key; do printf '%s' \"$key\" >&3; done",
            go = go.display(),
            out = out.display()
        ),
    );
    let id = bench.new_session_with("reader", &reader).await;
    let (mut client, pane) = bench.attach(&id, false).await;
    let mut sent = Vec::with_capacity(40_000);
    for number in 0..5_000u32 {
        sent.extend_from_slice(format!("{number:07},").as_bytes());
    }
    for chunk in sent.chunks(2_000) {
        client
            .send(&SessionMsg::Input {
                pane,
                data: chunk.to_vec(),
            })
            .await
            .expect("the keys must go");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    std::fs::write(&go, b"").expect("the start file");
    let client = follow(client);
    bench.install("build-b");
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    assert!(
        restart_event_then_end(client).await,
        "the client reads the restart event"
    );
    assert!(
        wait_until(BOUND, || std::fs::metadata(&out)
            .is_ok_and(|meta| meta.len() >= 40_000)),
        "the program reads every key: {} bytes",
        std::fs::metadata(&out).map(|meta| meta.len()).unwrap_or(0)
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    let read = std::fs::read(&out).expect("the keys file");
    assert_eq!(read.len(), sent.len(), "every byte once");
    assert!(read == sent, "every byte in the order of the send");
}

/// A program that reads no input stops the restart with `input_stalled`.
///
/// The program sets its pty raw and never reads. A client sends keys
/// until the pane holds its bound. `holder restart` then exits 1 after the
/// bound of 5 s, and the test allows 7 s. The line names the stalled
/// input and the `--force` form. The holder keeps its process ID and its
/// build, and the session runs on. An attached control client reads the
/// restart event and the end of its connection.
///
/// Falsification: let the quiesce bound be 60 s. The command then passes
/// the bound of the test, and that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_input_gives_input_stalled() {
    let bench = Bench::empty().await;
    let id = bench
        .new_session("stalled", "stty raw -echo\nexec sleep 60")
        .await;
    let holder = bench.holder_pid();
    let (watcher, _) = bench.attach(&id, true).await;
    let watcher = follow(watcher);
    let (mut client, pane) = bench.attach(&id, false).await;
    let flood = tokio::spawn(async move {
        let keys = vec![b'k'; 8 * 1024];
        for _ in 0..24 {
            if client
                .send(&SessionMsg::Input {
                    pane,
                    data: keys.clone(),
                })
                .await
                .is_err()
            {
                break;
            }
        }
        client
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    bench.install("build-b");
    let started = std::time::Instant::now();
    let refused = bench.target(&["holder", "restart"]).await;
    let waited = started.elapsed();
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert!(
        refused.stderr.contains("read no input for 5 seconds"),
        "{}",
        refused.stderr
    );
    assert!(
        refused.stderr.contains("lptr holder restart --force"),
        "{}",
        refused.stderr
    );
    assert!(
        waited >= Duration::from_secs(5),
        "the restart took {waited:?}"
    );
    assert!(
        waited < Duration::from_secs(7),
        "the restart took {waited:?}"
    );
    assert_eq!(bench.holder_pid(), holder, "the old holder runs");
    let connection = connect(bench.dir()).await.expect("the holder must answer");
    assert_eq!(connection.holder_build(), "build-a", "the old build serves");
    assert!(
        bench.sessions().await.iter().any(|(sid, ..)| *sid == id),
        "the session runs on"
    );
    assert!(
        restart_event_then_end(watcher).await,
        "the client reads the restart event"
    );
    flood.abort();
}

/// An asynchronous child runs on across the restart, with its whole
/// result.
///
/// The child prints the lines 1 to 200000, sleeps 2 s, and prints the
/// lines 200001 to 400000. The restart runs in the sleep and exits 0.
/// `terminal result s:1` then prints every line once and exits 0. The
/// child keeps its ID.
///
/// Falsification: let the export of a child drop its result blocks. The
/// result then misses the first 200000 lines, and the output assertion
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_async_child_keeps_its_whole_result() {
    let bench = Bench::start(&["s"]).await;
    let (id, ..) = bench.sessions().await.remove(0);
    let prefix = bench.fixture.target_prefix();
    let queued = bench
        .controller(&[
            "terminal",
            "exec",
            &prefix,
            "--session",
            "s",
            "--async",
            "--",
            "seq 1 200000; sleep 2; seq 200001 400000",
        ])
        .await;
    assert_eq!(queued.code, 0, "{}", queued.stderr);
    assert_eq!(queued.stdout_text(), "s:1\n");
    tokio::time::sleep(Duration::from_millis(700)).await;
    let before = bench.child_ids(&id).await;
    assert_eq!(before.len(), 1, "one child: {before:?}");
    bench.install("build-b");
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    assert_eq!(bench.child_ids(&id).await, before, "the child keeps its ID");
    let read = bench
        .controller(&["terminal", "result", &prefix, "s:1"])
        .await;
    assert_eq!(read.code, 0, "{}", read.stderr);
    let mut expected = String::with_capacity(2_800_000);
    for number in 1..=400_000u32 {
        expected.push_str(&number.to_string());
        expected.push('\n');
    }
    assert_eq!(
        read.stdout.len(),
        expected.len(),
        "every byte of the output"
    );
    assert!(
        read.stdout == expected.as_bytes(),
        "every line once, in order"
    );
}

/// A synchronous exec streams on across the restart.
///
/// The child prints the numbers 1 to 50, one each 0.1 s. The restart runs
/// after 1 s and exits 0. The exec prints every number once and exits 0.
/// The child keeps its ID across the restart.
///
/// Falsification: let the export leave out the connection of a
/// synchronous child. The new image then has no stream, the group rule
/// ends the child, and the exit code goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_synchronous_exec_streams_on() {
    let bench = Bench::start(&["s"]).await;
    let (id, ..) = bench.sessions().await.remove(0);
    let exec = bench.fixture.start_exec(
        0,
        &[
            "--session",
            "s",
            "--",
            "for i in $(seq 1 50); do echo $i; sleep 0.1; done",
        ],
    );
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let before = bench.child_ids(&id).await;
    assert_eq!(before.len(), 1, "one child: {before:?}");
    bench.install("build-b");
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    assert_eq!(bench.child_ids(&id).await, before, "the child keeps its ID");
    let streamed = wait_for_output(exec).await;
    assert_eq!(streamed.code, 0, "{}", streamed.stderr);
    let expected: String = (1..=50).map(|number| format!("{number}\n")).collect();
    assert_eq!(
        streamed.stdout_text(),
        expected,
        "every number once, in order"
    );
}

/// No output byte is lost during the restart.
///
/// The shell writes one numbered line every 10 ms for about 6 s. A control
/// client records its output until the restart, 1 s after the start. After
/// the writer, the scrollback and the screen of the holder hold each line
/// once and in order. The screen holds the last lines. The output of the
/// client is the start of the same list.
///
/// Falsification: let a quiesced pane drop the output that waits in its
/// pty, as a read into nowhere. Lines then go missing, and the list
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn output_during_the_restart_is_kept() {
    let bench = Bench::empty().await;
    let done = bench.file("done");
    let id = bench
        .new_session(
            "writer",
            &format!(
                "i=1; while [ $i -le 600 ]; do echo \"out $i\"; sleep 0.01; i=$((i+1)); done\ntouch {}\nexec sleep 60",
                done.display()
            ),
        )
        .await;
    let (client, _) = bench.attach(&id, true).await;
    let recorder = follow(client);
    tokio::time::sleep(Duration::from_millis(1000)).await;
    bench.install("build-b");
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    assert!(
        wait_until(Duration::from_secs(30), || done.exists()),
        "the writer ends"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (_, snapshot, scrollback) = bench.screen_of(&id, 1_000).await;
    let rows = snapshot_rows(&snapshot, 80, 24);
    let mut joined = numbers_after(&String::from_utf8_lossy(&scrollback), "out");
    joined.extend(numbers_after(&rows.join("\n"), "out"));
    let expected: Vec<u32> = (1..=600).collect();
    assert_eq!(joined, expected, "each line once and in order");
    assert!(
        rows.iter().any(|row| row.trim_end() == "out 600"),
        "the screen holds the last line: {rows:#?}"
    );
    let (messages, _) = recorder.await.expect("the recorder must not panic");
    let recorded: Vec<u8> = messages
        .into_iter()
        .filter_map(|message| match message {
            SessionMsg::Output { data, .. } => Some(data),
            _ => None,
        })
        .flatten()
        .collect();
    let recorded = numbers_after(&String::from_utf8_lossy(&recorded), "out");
    // The first lines can come in the snapshot of the attach.
    let first = recorded
        .first()
        .copied()
        .expect("the client saw output before the restart");
    let start = usize::try_from(first).unwrap_or(1) - 1;
    assert_eq!(
        recorded,
        expected[start..start + recorded.len()].to_vec(),
        "the client output is one run of the list, in order"
    );
}

/// A shell that ends after the restart gives its end to the reports.
///
/// Three sessions wait for a start file. The first then exits 7 after
/// 2 s, and the second ends itself with SIGTERM. The third ignores SIGHUP.
/// An asynchronous child of the third exits 3 after 2 s. After the
/// restart, a control client of each of the first two reads `pane_exit`
/// with code 7 and signal 15. `terminal stop` of the third reports that
/// its shell still runs as its process. `terminal result` of the child
/// exits 3.
///
/// A `process list --watch --json` reader runs across the restart. Its
/// rows hold no end value, so its `removed` lines mark the ends. One line
/// comes for each of the first two sessions and one for the child. The end line of
/// the child in the log of the Service names `code 3`, once. Each of the
/// first two sessions gets one session end line.
///
/// Falsification: let the reaper report no end of an adopted shell. No
/// `pane_exit` then comes, and the wait goes RED. Let the mirror end its
/// feed at the restart event and try no new feed. The watch then prints
/// no `removed` line, and that wait goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_end_after_the_restart_reaches_the_reports() {
    let sink = common::log_sink::LogSink::install_with("info,lptr_daemon=debug");
    let bench = Bench::empty().await;
    let go = bench.file("go").display().to_string();
    let pid_file = bench.file("deaf.pid");
    let _kill = common::holders::PidFileGuard(vec![pid_file.clone()]);
    let wait = format!("while [ ! -e {go} ]; do sleep 0.05; done");
    let first = bench
        .new_session("first", &format!("{wait}\nsleep 2\nexit 7"))
        .await;
    let second = bench
        .new_session(
            "second",
            &format!("{wait}\nsleep 2\nkill -TERM $$\nsleep 5"),
        )
        .await;
    let third = bench
        .new_session(
            "third",
            &format!(
                "trap '' HUP\necho $$ > {}\nexec sleep 60",
                pid_file.display()
            ),
        )
        .await;
    let prefix = bench.fixture.target_prefix();
    let queued = bench
        .controller(&[
            "terminal",
            "exec",
            &prefix,
            "--session",
            "third",
            "--async",
            "--",
            &format!("{wait}; sleep 2; exit 3"),
        ])
        .await;
    assert_eq!(queued.code, 0, "{}", queued.stderr);
    let child = bench.child_ids(&third).await.remove(0);
    let mut watch = common::watch::WatchChild::spawn(
        bench.dir(),
        &["process", "list", "--watch", "--json"],
        "C",
    );
    let (_, first_line) = watch.next(BOUND);
    assert!(first_line.contains("\"snapshot\""), "{first_line}");
    bench.install("build-b");
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    let (mut one, _) = bench.attach(&first, true).await;
    let (mut two, _) = bench.attach(&second, true).await;
    std::fs::write(&go, b"").expect("the start file");
    assert_eq!(
        pane_exit(&mut one).await,
        (Some(7), None),
        "the first exits 7"
    );
    assert_eq!(
        pane_exit(&mut two).await,
        (None, Some(15)),
        "the second gets signal 15"
    );
    let mut removed = std::collections::BTreeSet::new();
    let deadline = std::time::Instant::now() + BOUND;
    while removed.len() < 3 {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        let Some((_, line)) = watch.try_next(left) else {
            break;
        };
        let value: serde_json::Value = serde_json::from_str(&line).expect("a JSON line");
        if value["kind"] == "removed"
            && let Some(id) = value["row"]["id"].as_str()
        {
            removed.insert(id.to_string());
        }
    }
    let expected: std::collections::BTreeSet<String> =
        [first.clone(), second.clone(), child.clone()].into();
    assert_eq!(
        removed, expected,
        "the watch marks each end: {:?}",
        watch.seen
    );
    let ends = sink.lines_with("exec end");
    let child_ends: Vec<&String> = ends.iter().filter(|line| line.contains(&child)).collect();
    assert_eq!(child_ends.len(), 1, "one end line of the child: {ends:#?}");
    assert!(
        child_ends[0].contains("status=code 3"),
        "the end line names code 3: {}",
        child_ends[0]
    );
    for session in [&first, &second] {
        assert_eq!(
            sink.lines_with("terminal session end")
                .iter()
                .filter(|line| line.contains(session.as_str()))
                .count(),
            1,
            "one end line of session {session}"
        );
    }
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let deaf: i32 = std::fs::read_to_string(&pid_file)
        .expect("the pid file")
        .trim()
        .parse()
        .expect("a process ID");
    // The result ends with its session, so the read comes first.
    let read = bench
        .controller(&["terminal", "result", &prefix, "third:1"])
        .await;
    assert_eq!(read.code, 3, "{}", read.stderr);
    let stopped = bench
        .controller(&["terminal", "stop", &prefix, "third"])
        .await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
    assert!(
        stopped
            .stdout_text()
            .contains(&format!("still runs as process {deaf}")),
        "{}",
        stopped.stdout_text()
    );
}

/// Two restarts at the same time: one runs, the other waits for nothing.
///
/// The program of the session sleeps 3 s before it reads its keys. 20 KiB
/// of keys wait in the pane, so the quiesce lasts about 3 s. A second
/// `holder restart` starts 100 ms after the first. A `holder stop --force`
/// starts 200 ms after the first. Both exit 1 with `restart_running`
/// within 1 s. The first exits 0. The holder restarted once, and its session
/// runs on.
///
/// Falsification: let the Service skip its restart lock. The second
/// restart then waits for the holder, and the time assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_restart_gets_restart_running() {
    let bench = Bench::empty().await;
    let go = bench.file("go");
    let id = bench
        .new_session(
            "slow",
            &format!(
                "stty raw -echo\nwhile [ ! -e {} ]; do sleep 0.05; done\nsleep 3\nexec cat > /dev/null",
                go.display()
            ),
        )
        .await;
    let (mut client, pane) = bench.attach(&id, false).await;
    for _ in 0..10 {
        client
            .send(&SessionMsg::Input {
                pane,
                data: vec![b'k'; 2_048],
            })
            .await
            .expect("the keys must go");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    std::fs::write(&go, b"").expect("the start file");
    let _client = follow(client);
    bench.install("build-b");
    let first = bench.target(&["holder", "restart"]);
    let second = async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let started = std::time::Instant::now();
        let output = bench.target(&["holder", "restart"]).await;
        (output, started.elapsed())
    };
    let stop = async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let started = std::time::Instant::now();
        let output = bench.target(&["holder", "stop", "--force"]).await;
        (output, started.elapsed())
    };
    let (first, (second, second_time), (stop, stop_time)) = tokio::join!(first, second, stop);
    assert_eq!(first.code, 0, "{}", first.stderr);
    for (output, took, what) in [
        (&second, second_time, "the second restart"),
        (&stop, stop_time, "the stop"),
    ] {
        assert_eq!(output.code, 1, "{what}: {}", output.stderr);
        assert!(
            output
                .stderr
                .contains("another restart of the session holder runs"),
            "{what}: {}",
            output.stderr
        );
        assert!(took < Duration::from_secs(1), "{what} took {took:?}");
    }
    let restarts = holder_log(bench.scripts.path())
        .matches("session holder restarted from build build-a to build build-b")
        .count();
    assert_eq!(
        restarts,
        1,
        "one restart: {}",
        holder_log(bench.scripts.path())
    );
    assert!(
        bench.sessions().await.iter().any(|(sid, ..)| *sid == id),
        "the session runs on"
    );
}

/// An Agent session restarts with the holder and takes a send.
///
/// A fake agent of the Codex type runs in the session `task-1`. After
/// the restart, `agent session send` exits 0 within 5 s, and the keys
/// file of the agent holds `after` and CR. `show` reads `running` with the
/// same holder session ID and the same process ID.
///
/// Falsification: let the import drop the kind of a session. The Agent
/// row then leaves the list, and the send gets no session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_session_runs_on_and_takes_a_send() {
    use common::fake_agent::{AgentBench, FakeType, Hup};
    let bench = AgentBench::start().await;
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    let work = bench.folder("codex-work-work");
    bench.new_detached("codex-work", "task-1", &work).await;
    assert!(
        bench.fakes.wait_ready("codex-work", 1, BOUND),
        "the agent starts"
    );
    let prefix = bench.prefix();
    let show = |output: Output| -> serde_json::Value {
        assert_eq!(output.code, 0, "{}", output.stderr);
        serde_json::from_slice(&output.stdout).expect("the show is JSON")
    };
    let before = show(
        bench
            .on_controller(&["agent", "session", "show", &prefix, "task-1", "--json"])
            .await,
    );
    let scripts = TempDir::new().expect("the script folder must exist");
    let exe = build_script(scripts.path(), "build-b");
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let restarted = bench.on_target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    let started = std::time::Instant::now();
    let sent = bench
        .on_controller(&["agent", "session", "send", &prefix, "task-1", "after"])
        .await;
    assert_eq!(sent.code, 0, "{}", sent.stderr);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the send took {:?}",
        started.elapsed()
    );
    let text: Vec<String> = b"after".iter().map(|byte| format!("{byte:02x}")).collect();
    assert!(
        wait_until(BOUND, || {
            let keys = bench.fakes.keys("codex-work");
            keys.windows(text.len())
                .any(|window| window == text.as_slice())
                && keys.last().map(String::as_str) == Some("0d")
        }),
        "the keys: {:?}",
        bench.fakes.keys("codex-work")
    );
    let after = show(
        bench
            .on_controller(&["agent", "session", "show", &prefix, "task-1", "--json"])
            .await,
    );
    assert_eq!(after["state"], "running", "{after}");
    assert_eq!(
        after["session"], before["session"],
        "the same holder session"
    );
    assert_eq!(after["pid"], before["pid"], "the same process");
}

/// A restart of 20 full sessions ends within 5 s.
///
/// Each of 20 panes of 80 by 24 cells printed 6023 lines of 80
/// characters. At its cap the history drops its oldest tenth. So 6000
/// lines that leave the screen end at a full scrollback of 5000 lines.
/// The restart line names 20 sessions and a time of at most 5000 ms. Each scrollback still holds
/// 5000 lines. The case prints both times for the run record.
///
/// Falsification: let the new image skip the load of the scrollback. The
/// scrollback after the restart is then empty, and that assertion goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_full_sessions_restart_within_five_seconds() {
    let bench = Bench::empty().await;
    let mut ids = Vec::new();
    for index in 0..20 {
        let id = bench
            .new_session(
                &format!("full-{index}"),
                "awk 'BEGIN { for (i = 1; i <= 6023; i++) printf \"%080d\\n\", i }'\nexec /bin/sh",
            )
            .await;
        ids.push(id);
    }
    let lines = |scrollback: &[u8]| {
        scrollback
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.is_empty())
            .count()
    };
    for id in &ids {
        let mut count = 0;
        for _ in 0..600 {
            count = lines(&bench.screen_of(id, 6_000).await.2);
            if count == 5_000 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(count, 5_000, "the scrollback of {id} holds 5000 lines");
    }
    bench.install("build-b");
    let started = std::time::Instant::now();
    let restarted = bench.target(&["holder", "restart"]).await;
    let elapsed = started.elapsed();
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    let line = restarted.stdout_text();
    assert!(line.contains("20 sessions"), "{line}");
    let millis: u64 = line
        .trim_end()
        .strip_suffix(" ms")
        .and_then(|head| head.rsplit(' ').next())
        .and_then(|number| number.parse().ok())
        .unwrap_or_else(|| panic!("the line names a time: {line}"));
    println!("restart time of 20 full sessions: line {millis} ms, command {elapsed:?}");
    assert!(millis <= 5_000, "the restart took {millis} ms");
    for id in &ids {
        assert_eq!(
            lines(&bench.screen_of(id, 6_000).await.2),
            5_000,
            "the scrollback of {id} still holds 5000 lines"
        );
    }
}

/// Exactly the kept descriptors cross the exec.
///
/// The holder has two sessions, one running asynchronous child, and one
/// attached client. At the start of its load the new image lists its
/// open descriptors. The list holds the standard three and the kept set.
/// The kept set is the lock, the listener, the request connection, and
/// the state pipe. It is also the two pty masters and the two pipes of
/// the child. A kept descriptor lacks close-on-exec. Every other
/// descriptor has it, so the new image opened it itself. No descriptor of
/// the old runtime and no client connection crossed. After the load, every descriptor above 2 has close-on-exec
/// again, and the state pipe is closed.
///
/// Falsification: let the new image keep the state pipe open. The pipe
/// is then still there after the load, and that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_kept_descriptors_cross_the_exec() {
    let bench = Bench::start(&["alpha", "beta"]).await;
    let prefix = bench.fixture.target_prefix();
    let queued = bench
        .controller(&[
            "terminal",
            "exec",
            &prefix,
            "--session",
            "alpha",
            "--async",
            "--",
            "sleep 6",
        ])
        .await;
    assert_eq!(queued.code, 0, "{}", queued.stderr);
    let (id, ..) = bench.sessions().await.remove(0);
    let (client, _) = bench.attach(&id, true).await;
    let client = follow(client);
    let list = bench.file("fds.txt");
    let exe = build_script_with(
        bench.scripts.path(),
        "build-b",
        &format!("LPTR_TEST_HOLDER_FD_LIST={}", list.display()),
    );
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    assert!(
        restart_event_then_end(client).await,
        "the client reads the restart event"
    );
    let text = std::fs::read_to_string(&list).expect("the new image lists its descriptors");
    let numbers = |word: &str| -> Vec<i32> {
        text.lines()
            .find_map(|line| line.strip_prefix(word))
            .unwrap_or_default()
            .split_whitespace()
            .map(|number| number.parse().expect("a descriptor number"))
            .collect()
    };
    let open = numbers("open ");
    let kept = numbers("kept ");
    let resume = numbers("resume ");
    assert_eq!(kept.len(), 8, "the kept set: {text}");
    assert_eq!(resume.len(), 1, "the state pipe: {text}");
    assert!(kept.contains(&resume[0]), "the state pipe is kept: {text}");
    let links: Vec<(i32, String, bool)> = text
        .lines()
        .find_map(|line| line.strip_prefix("links "))
        .unwrap_or_default()
        .split_whitespace()
        .map(|item| {
            let (number, rest) = item.split_once('=').expect("a link");
            let (target, flag) = rest.rsplit_once(':').expect("a flag");
            (
                number.parse().expect("a number"),
                target.to_string(),
                flag == "c",
            )
        })
        .collect();
    for fd in [0, 1, 2].iter().chain(&kept) {
        assert!(open.contains(fd), "descriptor {fd} is open: {text}");
    }
    for (fd, target, cloexec) in &links {
        if kept.contains(fd) {
            assert!(
                !cloexec,
                "the kept descriptor {fd} crossed the exec: {text}"
            );
        } else if *fd > 2 {
            assert!(
                cloexec,
                "descriptor {fd} ({target}) crossed the exec and is not kept: {text}"
            );
        }
    }
    let holder = bench.holder_pid();
    assert!(
        open_on_exec(holder).is_empty(),
        "close-on-exec is set again after the load: {:?}",
        open_on_exec(holder)
    );
    let pipe = links
        .iter()
        .find(|(fd, ..)| *fd == resume[0])
        .map(|(_, target, _)| target.clone())
        .expect("the state pipe is listed");
    assert!(
        fd_table(holder)
            .iter()
            .all(|(_, target, _)| *target != pipe),
        "the new image closed the state pipe: {:?}",
        fd_table(holder)
    );
}

/// A SIGTERM in the gap ends the new image in order.
///
/// The new image sends itself SIGTERM at the start of its load. The
/// signal waits, blocked, until the handlers exist. The new image thus
/// loads, answers the restart, and then ends by the stop rule. The
/// restart exits 0, the holder ends, its socket file goes, the shells get
/// SIGHUP, and the lock is free.
///
/// Falsification: let the new image unblock the signals before its
/// handlers exist. The default action then ends it at once, and the exit
/// code of the restart goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_in_the_gap_ends_the_new_image_in_order() {
    let bench = Bench::start(&["alpha", "beta"]).await;
    let holder = bench.holder_pid();
    let shells: Vec<i32> = bench
        .sessions()
        .await
        .iter()
        .map(|(.., shell)| i32::try_from(*shell).unwrap_or(0))
        .collect();
    let exe = build_script_with(
        bench.scripts.path(),
        "build-b",
        "LPTR_TEST_HOLDER_RESUME_SIGTERM=1",
    );
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    assert!(
        wait_until(BOUND, || common::holders::absent(holder)),
        "the new image ends"
    );
    assert!(
        !bench.dir().join("holder.sock").exists(),
        "the socket file goes"
    );
    for shell in shells {
        assert!(
            wait_until(BOUND, || !alive(shell)),
            "shell {shell} gets SIGHUP"
        );
    }
    assert!(
        common::holders::lock_is_free(bench.dir()),
        "the lock is free"
    );
}

/// A failed `execve` returns to the old image.
///
/// The install path passes the binary check and the state check. It then
/// turns into a directory, so the `execve` fails. The restart exits 1
/// with `restart_failed`, and the holder log names the step. The holder
/// keeps its process ID and its build, and both sessions run on. Every
/// descriptor above 2 has close-on-exec again. No thread blocks SIGTERM or
/// SIGINT, and no child waits for its reap: the keeper is gone. The
/// attached client reads the restart event and the end of its connection.
/// A restart with a good binary then passes.
///
/// Falsification: let the undo skip the close-on-exec flags. A kept
/// descriptor then stays open on exec, and that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_execve_returns_to_the_old_image() {
    let bench = Bench::start(&["alpha", "beta"]).await;
    let holder = bench.holder_pid();
    let sessions = bench.sessions().await;
    let (client, _) = bench.attach(&sessions[0].0, true).await;
    let client = follow(client);
    let exe = vanishing_script(bench.scripts.path());
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let refused = bench.target(&["holder", "restart"]).await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert!(
        refused
            .stderr
            .contains("failed before the new binary started"),
        "{}",
        refused.stderr
    );
    assert!(
        holder_log(bench.scripts.path())
            .contains("session holder restart failed at the step exec: restart_failed"),
        "{}",
        holder_log(bench.scripts.path())
    );
    assert_eq!(bench.holder_pid(), holder, "the old holder runs");
    let connection = connect(bench.dir()).await.expect("the holder must answer");
    assert_eq!(connection.holder_build(), "build-a", "the old build serves");
    assert_eq!(bench.sessions().await, sessions, "both sessions run on");
    assert!(
        restart_event_then_end(client).await,
        "the client reads the restart event"
    );
    let shown = bench
        .controller(&["terminal", "show", &bench.fixture.target_prefix(), "alpha"])
        .await;
    assert_eq!(shown.code, 0, "the old holder serves: {}", shown.stderr);
    assert!(
        open_on_exec(holder).is_empty(),
        "close-on-exec is back on: {:?}",
        open_on_exec(holder)
    );
    assert!(
        threads_that_block_a_stop(holder).is_empty(),
        "no thread blocks a stop signal: {:?}",
        threads_that_block_a_stop(holder)
    );
    assert!(
        zombie_children(holder).is_empty(),
        "every child is reaped: {:?}",
        zombie_children(holder)
    );
    bench.install("build-b");
    let again = bench.target(&["holder", "restart"]).await;
    assert_eq!(again.code, 0, "{}", again.stderr);
    assert_eq!(bench.holder_pid(), holder, "the same process restarted");
}

/// The state letter of one process in `/proc`, or nothing when no such
/// process stands. A process that ended and waits for its reap shows `Z`.
fn process_state(pid: u32) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().next().map(str::to_string)
}

/// A bench whose old holder holds each restart between the export and
/// the exec. It has the sessions `ending` and `staying` and a watch of the
/// processes.
///
/// The session `ending` runs `sleep`, so SIGTERM ends its shell. The
/// session `staying` runs a shell.
struct HoldBench {
    bench: Bench,
    hold: PathBuf,
    ending: (String, u32),
    staying: (String, u32),
    watch: common::watch::WatchChild,
}

impl HoldBench {
    async fn start() -> Self {
        let bench = Bench::empty().await;
        let hold = bench.file("hold");
        let exe = build_script_with(
            bench.scripts.path(),
            "build-a",
            &format!("LPTR_TEST_HOLDER_EXEC_HOLD={}", hold.display()),
        );
        bench.fixture.target.daemon().terminal().set_holder_exe(exe);
        bench.new_session("ending", "exec sleep 60").await;
        bench.new_session("staying", "exec /bin/sh").await;
        let sessions = bench.sessions().await;
        let find = |name: &str| {
            sessions
                .iter()
                .find(|(_, session, ..)| session == name)
                .map(|(id, _, _, shell)| (id.clone(), *shell))
                .expect("the session is listed")
        };
        let (ending, staying) = (find("ending"), find("staying"));
        let mut watch = common::watch::WatchChild::spawn(
            bench.dir(),
            &["process", "list", "--watch", "--json"],
            "C",
        );
        let (_, first_line) = watch.next(BOUND);
        assert!(first_line.contains("\"snapshot\""), "{first_line}");
        Self {
            bench,
            hold,
            ending,
            staying,
            watch,
        }
    }

    /// Run `holder restart`. In the hold, end the shell of `ending` with
    /// SIGTERM and read its state, then let the restart go on. The answer
    /// is the output of the restart and the state of the shell in the hold.
    async fn restart_with_an_end_in_the_hold(&self) -> (Output, Option<String>) {
        let shell = self.ending.1;
        let act = async {
            let deadline = std::time::Instant::now() + BOUND;
            while !self.hold.exists() {
                assert!(std::time::Instant::now() < deadline, "the old image holds");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            // SAFETY: `kill` takes two numbers and touches no memory. The
            // number is the shell of the session `ending`.
            unsafe { libc::kill(i32::try_from(shell).unwrap_or(0), libc::SIGTERM) };
            let mut state = process_state(shell);
            let until = std::time::Instant::now() + Duration::from_secs(2);
            while state.as_deref() != Some("Z") && std::time::Instant::now() < until {
                tokio::time::sleep(Duration::from_millis(20)).await;
                state = process_state(shell);
            }
            // A reap in the hold would show only after a moment.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let state = process_state(shell);
            std::fs::remove_file(&self.hold).expect("the hold file goes");
            state
        };
        tokio::join!(self.bench.target(&["holder", "restart"]), act)
    }

    /// Check that the session `ending` ended and reached the watch and the
    /// list, and that the session `staying` runs on.
    async fn check_the_end(&mut self) {
        let (ending, shell) = self.ending.clone();
        assert!(
            wait_until(BOUND, || process_state(shell).is_none()),
            "the holder reaps the ended shell: {:?}",
            process_state(shell)
        );
        let mut removed = false;
        let deadline = std::time::Instant::now() + BOUND;
        while !removed {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            let Some((_, line)) = self.watch.try_next(left) else {
                break;
            };
            let value: serde_json::Value = serde_json::from_str(&line).expect("a JSON line");
            removed = value["kind"] == "removed" && value["row"]["id"] == ending.as_str();
        }
        assert!(removed, "the watch marks the end: {:?}", self.watch.seen);
        let sessions = self.bench.sessions().await;
        assert!(
            sessions.iter().all(|(id, ..)| *id != ending),
            "the ended session leaves the list: {sessions:?}"
        );
        assert!(
            sessions
                .iter()
                .any(|(id, _, _, pid)| *id == self.staying.0 && *pid == self.staying.1),
            "the other session runs on with its shell: {sessions:?}"
        );
        assert!(
            alive(i32::try_from(self.staying.1).unwrap_or(0)),
            "the other shell runs"
        );
    }
}

/// A shell that ends between the export and the exec crosses the restart.
///
/// The old holder holds the restart after its export. In the hold the
/// shell of the session `ending` gets SIGTERM. The old holder leaves it
/// unreaped: it shows as a zombie. The restart then exits 0 with build
/// `build-b` and the same process. The new image reaps the shell. The
/// session `ending` then ends: the watch prints its `removed` line, and the
/// list drops it. The session `staying` runs on with its shell.
///
/// Falsification: let a quiesced pane reap its shell (drop the guard of
/// `child.wait` in `run_task`). The shell is then gone in the hold, and
/// that assertion goes RED. The new image also refuses the load.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_that_ends_in_the_quiesce_crosses_the_restart() {
    let mut held = HoldBench::start().await;
    let holder = held.bench.holder_pid();
    held.bench.install("build-b");
    let (restarted, state) = held.restart_with_an_end_in_the_hold().await;
    assert_eq!(
        state.as_deref(),
        Some("Z"),
        "the shell waits unreaped in the hold"
    );
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    assert_eq!(
        held.bench.holder_pid(),
        holder,
        "the holder keeps its process"
    );
    let connection = connect(held.bench.dir())
        .await
        .expect("the holder must answer");
    assert_eq!(connection.holder_build(), "build-b", "the new image serves");
    drop(connection);
    held.check_the_end().await;
}

/// A shell that ends between the export and a failed exec ends in the old
/// image.
///
/// The install path turns into a directory after its state check, so the
/// `execve` fails. In the hold the shell of the session `ending` gets
/// SIGTERM, and it shows as a zombie. The restart exits 1 with
/// `restart_failed`. The old image keeps its process and its build. Its
/// undo reaps the shell, and the session `ending` ends with the reports of
/// the first case. The session `staying` runs on.
///
/// Falsification: drop the guard of `child.wait` in `run_task`. The shell
/// is then gone in the hold, and that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_that_ends_in_the_quiesce_of_a_failed_exec_ends_in_the_old_image() {
    let mut held = HoldBench::start().await;
    let holder = held.bench.holder_pid();
    let exe = vanishing_script(held.bench.scripts.path());
    held.bench
        .fixture
        .target
        .daemon()
        .terminal()
        .set_holder_exe(exe);
    let (refused, state) = held.restart_with_an_end_in_the_hold().await;
    assert_eq!(
        state.as_deref(),
        Some("Z"),
        "the shell waits unreaped in the hold"
    );
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert!(
        refused
            .stderr
            .contains("failed before the new binary started"),
        "{}",
        refused.stderr
    );
    assert_eq!(held.bench.holder_pid(), holder, "the old holder runs");
    let connection = connect(held.bench.dir())
        .await
        .expect("the holder must answer");
    assert_eq!(connection.holder_build(), "build-a", "the old build serves");
    drop(connection);
    held.check_the_end().await;
}

/// No log line holds screen content, and the restart writes its line.
///
/// The screen and the scrollback of the session hold `secret-text`. The
/// holder runs with `RUST_LOG=trace`. After the restart the log of the
/// holder holds no `secret-text`. The log of the Service and the files of
/// the data directory hold none either. The holder wrote one `info` line with
/// the builds, the count, and the time.
///
/// Falsification: let the new image skip its log line. The count of the
/// line then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_log_line_holds_screen_content() {
    let sink = common::log_sink::LogSink::install_with("trace");
    let bench = Bench::empty().await;
    let exe = build_script_with(bench.scripts.path(), "build-a", "RUST_LOG=trace");
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    bench
        .new_session(
            "secret",
            "i=0; while [ $i -lt 40 ]; do echo \"secret-text $i\"; i=$((i+1)); done\nexec /bin/sh",
        )
        .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let exe = build_script_with(bench.scripts.path(), "build-b", "RUST_LOG=trace");
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let log = holder_log(bench.scripts.path());
    let lines: Vec<&str> = log
        .lines()
        .filter(|line| {
            line.contains(
                "session holder restarted from build build-a to build build-b: 1 sessions in",
            )
        })
        .collect();
    assert_eq!(lines.len(), 1, "one info line: {log}");
    assert!(
        lines[0].contains("INFO") && lines[0].ends_with(" ms"),
        "{}",
        lines[0]
    );
    assert!(!log.contains("secret-text"), "the holder log: {log}");
    assert!(
        sink.lines_with("secret-text").is_empty(),
        "the Service log holds no screen content"
    );
    for entry in walk(bench.dir()) {
        let bytes = std::fs::read(&entry).unwrap_or_default();
        assert!(
            !String::from_utf8_lossy(&bytes).contains("secret-text"),
            "{} holds screen content",
            entry.display()
        );
    }
}

/// Every regular file below a folder.
fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return files;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => files.extend(walk(&path)),
            Ok(kind) if kind.is_file() => files.push(path),
            _ => {}
        }
    }
    files
}

/// The shell of a stopped session that runs on is reaped after the
/// restart.
///
/// The shell ignores SIGHUP, so a `terminal stop` leaves it running. After
/// the restart the test ends it with SIGKILL. The new image reaps it, so
/// no zombie stays.
///
/// Falsification: let the export leave `stopped_shells` empty. The ended
/// shell then stays a zombie of the new image, and the wait goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_shell_is_reaped_after_the_restart() {
    let bench = Bench::empty().await;
    let pid_file = bench.file("deaf.pid");
    let _kill = common::holders::PidFileGuard(vec![pid_file.clone()]);
    bench
        .new_session(
            "deaf",
            &format!(
                "trap '' HUP\necho $$ > {}\nexec sleep 60",
                pid_file.display()
            ),
        )
        .await;
    assert!(wait_until(BOUND, || pid_file.exists()), "the shell starts");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let deaf: i32 = std::fs::read_to_string(&pid_file)
        .expect("the pid file")
        .trim()
        .parse()
        .expect("a process ID");
    let prefix = bench.fixture.target_prefix();
    let stopped = bench
        .controller(&["terminal", "stop", &prefix, "deaf"])
        .await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
    assert!(
        stopped
            .stdout_text()
            .contains(&format!("still runs as process {deaf}")),
        "{}",
        stopped.stdout_text()
    );
    bench.install("build-b");
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    common::holders::send_signal(deaf, libc::SIGKILL);
    assert!(
        wait_until(BOUND, || common::holders::absent(deaf)),
        "the new image reaps the shell"
    );
}

/// A dry run on a remote Point lists the sessions that `--force` ends.
///
/// The Controller runs `holder restart <point> --dry-run`. The install
/// path of the Target fails the state check. The command exits 0 with the
/// `state_version` line and a line per session with its name and its ID.
/// Both sessions run on.
///
/// Falsification: let the Target answer that no holder runs. The command
/// then prints the no-holder line, and the error-line assertion goes RED.
/// The join of more parts has its own case
/// (`a_remote_dry_run_joins_more_sessions_than_one_part_holds`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_dry_run_lists_the_sessions() {
    let bench = Bench::start(&["alpha", "beta"]).await;
    let sessions = bench.sessions().await;
    let exe = script(
        bench.scripts.path(),
        "other-format",
        &format!(
            "if [ \"$3 $4\" = \"holder formats\" ]; then echo 'state 2-2 holder 1-4'; exit 0; fi\nexec {} \"$@\"",
            lptr().display()
        ),
    );
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let prefix = bench.fixture.target_prefix();
    let checked = bench
        .controller(&["holder", "restart", &prefix, "--dry-run"])
        .await;
    assert_eq!(checked.code, 0, "{}", checked.stderr);
    assert!(
        checked.stderr.contains("cannot read the saved state"),
        "{}",
        checked.stderr
    );
    let out = checked.stdout_text();
    assert!(out.contains("would end 2 sessions"), "{out}");
    for (id, name, ..) in &sessions {
        assert!(out.contains(&format!("{name} (${id})")), "{name}: {out}");
    }
    assert_eq!(bench.sessions().await, sessions, "both sessions run on");
    let passing = build_script(bench.scripts.path(), "build-b");
    bench
        .fixture
        .target
        .daemon()
        .terminal()
        .set_holder_exe(passing);
    let checked = bench
        .controller(&["holder", "restart", &prefix, "--dry-run"])
        .await;
    assert_eq!(checked.code, 0, "{}", checked.stderr);
    let line = checked.stdout_text();
    assert!(line.contains("2 sessions would stay"), "{line}");
    assert!(line.contains("from build-a to"), "{line}");
}

/// A new image that ends before its load leaves no process behind.
///
/// Three sessions hold more scrollback than a pipe takes, so the state
/// keeper still writes when the new image ends. The install path passes
/// the state check and exits 3 for every other command. The restart exits
/// 1. Then no keeper runs, the lock is free, and the shells end. The next
/// start of a session starts a new holder.
///
/// Falsification: let the keeper keep its copy of the read end of the
/// pipe. It then blocks in its write for ever and holds the lock, and the
/// lock assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_image_that_ends_before_the_load_leaves_no_keeper() {
    let bench = Bench::empty().await;
    for name in ["s1", "s2", "s3"] {
        bench
            .new_session(
                name,
                "awk 'BEGIN { for (i = 1; i <= 5200; i++) printf \"%0150d\\n\", i }'\nexec /bin/sh",
            )
            .await;
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let holder = bench.holder_pid();
    let shells: Vec<i32> = bench
        .sessions()
        .await
        .iter()
        .map(|(.., shell)| i32::try_from(*shell).unwrap_or(0))
        .collect();
    let dying = script(
        bench.scripts.path(),
        "dies-at-start",
        "if [ \"$3 $4\" = \"holder formats\" ]; then echo 'state 1-1 holder 1-4'; exit 0; fi\nexit 3",
    );
    bench
        .fixture
        .target
        .daemon()
        .terminal()
        .set_holder_exe(dying);
    let failed = bench.target(&["holder", "restart"]).await;
    assert_eq!(failed.code, 1, "{}", failed.stderr);
    assert!(
        wait_until(BOUND, || holder_pids(bench.dir()).is_empty()),
        "no holder and no keeper runs: {:?}",
        holder_pids(bench.dir())
    );
    assert!(
        common::holders::absent(holder) || !alive(holder),
        "the old image ended"
    );
    assert!(
        common::holders::lock_is_free(bench.dir()),
        "the lock is free"
    );
    for shell in shells {
        assert!(wait_until(BOUND, || !alive(shell)), "shell {shell} ends");
    }
    bench.install("build-b");
    bench.new_session("again", "exec /bin/sh").await;
    assert_eq!(holder_pids(bench.dir()).len(), 1, "a new holder runs");
}

/// `--force` after a stalled quiesce stops the old holder.
///
/// The program of the session sets its pty raw and never reads. The keys
/// of a client then fill the pane, until the holder answers
/// `input_stalled` to one more key. `holder restart --force` then stops
/// the old holder after the bound of the quiesce, as after a failed
/// check. It exits 0 with the forced line and the count 1, and it prints
/// no line with the `--force` form. A new holder runs with no session.
///
/// Falsification: let a failed quiesce answer its code also with `force`.
/// The command then exits 1, and the exit code goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn force_after_a_stalled_input_starts_a_new_holder() {
    let bench = Bench::empty().await;
    let raw = bench.file("raw");
    let id = bench
        .new_session(
            "stalled",
            &format!("stty raw -echo\n: > '{}'\nexec sleep 60", raw.display()),
        )
        .await;
    assert!(
        wait_until(BOUND, || raw.exists()),
        "the program sets its pty raw"
    );
    let holder = bench.holder_pid();
    let (mut client, pane) = bench.attach(&id, false).await;
    let flood = tokio::spawn(async move {
        let keys = vec![b'k'; 8 * 1024];
        for _ in 0..24 {
            if client
                .send(&SessionMsg::Input {
                    pane,
                    data: keys.clone(),
                })
                .await
                .is_err()
            {
                break;
            }
        }
    });
    bench.wait_for_stall(&id).await;
    bench.install("build-b");
    let forced = bench.target(&["holder", "restart", "--force"]).await;
    assert_eq!(forced.code, 0, "{}", forced.stderr);
    let line = forced.stdout_text();
    assert!(
        line.contains("the old session holder stopped and 1 session ended"),
        "{line}"
    );
    assert!(
        !forced.stderr.contains("lptr holder restart --force"),
        "no line names the --force form: {}",
        forced.stderr
    );
    assert!(
        wait_until(BOUND, || holder_pids(bench.dir())
            .first()
            .is_some_and(|pid| *pid != holder)),
        "a new holder runs"
    );
    assert!(
        bench.sessions().await.is_empty(),
        "the new holder holds no session"
    );
    flood.abort();
}

/// Attach one client of a size on the holder socket. The answer is the
/// connection and the size of the pane in the first full snapshot.
async fn attach_sized(
    dir: &Path,
    id: &str,
    size: Option<(u16, u16)>,
) -> (lptr_cap_terminal::client::HolderConnection, (u16, u16)) {
    let mut connection = connect(dir).await.expect("the holder must answer");
    connection
        .send(&SessionMsg::SessionAttach {
            session: format!("${id}"),
            cols: size.map(|size| size.0),
            rows: size.map(|size| size.1),
            control: size.is_none(),
            controller: None,
            rejoin: None,
        })
        .await
        .expect("the attach must go");
    loop {
        if let SessionMsg::Snapshot {
            cols,
            rows,
            more: false,
            ..
        } = next(&mut connection).await
        {
            return (connection, (cols, rows));
        }
    }
}

/// A client of a failed restart takes its slot back in the old holder.
///
/// Client A attaches at 100 by 30, and the restart fails at the exec. A
/// reads the restart event with its client ID and the end of its
/// connection. A rejoins with that ID and reads `attached` with the same
/// ID. B then attaches at 80 by 24 and leaves. The pane returns to 100 by
/// 30: the slot of A counts in the size rule again.
///
/// Falsification: let the undo of a failed quiesce drop the slots
/// (`PaneCmd::Resume`). The rejoin then joins as a new client. The pane
/// keeps 80 by 24 after B leaves, and the size assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_of_a_failed_restart_takes_its_slot_back() {
    let bench = Bench::start(&["alpha"]).await;
    let (id, ..) = bench.sessions().await.remove(0);
    let (first, size) = attach_sized(bench.dir(), &id, Some((100, 30))).await;
    assert_eq!(size, (100, 30));
    let first = follow(first);
    let exe = vanishing_script(bench.scripts.path());
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let failed = bench.target(&["holder", "restart"]).await;
    assert_eq!(failed.code, 1, "{}", failed.stderr);
    let (_, client) = first.await.expect("the follow must not panic");
    let client = client.expect("A reads the restart event");
    let mut rejoined = connect(bench.dir()).await.expect("the holder must answer");
    rejoined
        .send(&SessionMsg::SessionAttach {
            session: format!("${id}"),
            cols: Some(100),
            rows: Some(30),
            control: false,
            controller: None,
            rejoin: Some(client),
        })
        .await
        .expect("the rejoin must go");
    match next(&mut rejoined).await {
        SessionMsg::Attached { client: got, .. } => assert_eq!(got, client, "A keeps its ID"),
        other => panic!("the rejoin must attach: {other:?}"),
    }
    let (mut second, size) = attach_sized(bench.dir(), &id, Some((80, 24))).await;
    assert_eq!(size, (80, 24));
    second
        .send(&SessionMsg::Detach {})
        .await
        .expect("the detach must go");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (_viewer, size) = attach_sized(bench.dir(), &id, None).await;
    assert_eq!(size, (100, 30), "the slot of A sets the size again");
}

/// A SIGTERM during the quiesce ends the old holder by the stop rule.
///
/// The program of the session sleeps 3 s before it reads. Keys wait in
/// the pane, so the quiesce lasts about 3 s. A SIGTERM comes 1 s into it.
/// The restart then fails with `restart_failed` before the exec, and the
/// log names the step. The old holder ends: its process goes, and the
/// lock is free.
///
/// Falsification: let the restart skip its read of the stop signal. The
/// new image then runs on, and the end assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sigterm_during_the_quiesce_stops_the_holder() {
    let bench = Bench::empty().await;
    let go = bench.file("go");
    let id = bench
        .new_session(
            "slow",
            &format!(
                "stty raw -echo\nwhile [ ! -e {} ]; do sleep 0.05; done\nsleep 3\nexec cat > /dev/null",
                go.display()
            ),
        )
        .await;
    let holder = bench.holder_pid();
    let (mut client, pane) = bench.attach(&id, false).await;
    for _ in 0..10 {
        client
            .send(&SessionMsg::Input {
                pane,
                data: vec![b'k'; 2_048],
            })
            .await
            .expect("the keys must go");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    std::fs::write(&go, b"").expect("the start file");
    let _client = follow(client);
    bench.install("build-b");
    let restart = bench.target(&["holder", "restart"]);
    let signal = async {
        tokio::time::sleep(Duration::from_millis(1000)).await;
        common::holders::send_signal(holder, libc::SIGTERM);
    };
    let (failed, ()) = tokio::join!(restart, signal);
    assert_eq!(failed.code, 1, "{}", failed.stderr);
    assert!(
        holder_log(bench.scripts.path())
            .contains("restart failed at the step stop_signal: restart_failed"),
        "{}",
        holder_log(bench.scripts.path())
    );
    assert!(
        wait_until(BOUND, || common::holders::absent(holder) || !alive(holder)),
        "the old holder ends"
    );
    assert!(
        common::holders::lock_is_free(bench.dir()),
        "the lock is free"
    );
}

/// The hidden form takes no standard stream and no process ID 0.
///
/// `holder run --resume-fd 2` and `--resume-fd -1` are usage errors, and so
/// is `--keeper-pid 0`. Each exits 2 and starts no holder.
///
/// Falsification: drop the range of `--keeper-pid`. The command then runs
/// the resume, and the exit code goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hidden_arguments_out_of_range_are_usage_errors() {
    let bench = Bench::empty().await;
    for arguments in [
        ["holder", "run", "--resume-fd", "2", "--keeper-pid", "5"],
        ["holder", "run", "--resume-fd=-1", "--keeper-pid", "5", ""],
        ["holder", "run", "--resume-fd", "40", "--keeper-pid", "0"],
    ] {
        let arguments: Vec<&str> = arguments
            .into_iter()
            .filter(|word| !word.is_empty())
            .collect();
        let refused = bench.target(&arguments).await;
        assert_eq!(refused.code, 2, "{arguments:?}: {}", refused.stderr);
    }
    assert!(holder_pids(bench.dir()).is_empty(), "no holder started");
}

/// The number of the read end of the state pipe in a hand-made resume.
const RESUME_FD: i32 = 20;

/// An empty holder state document of the data folder `data` with the
/// holder descriptors `listener`, `lock`, and `request`.
fn bare_document(
    data: &Path,
    listener: i32,
    lock: i32,
    request: i32,
) -> lptr_cap_terminal::holder::state::StateDocument {
    use lptr_cap_terminal::holder::state::{StateDocument, TableState};
    StateDocument {
        writer_build: "build-a".to_string(),
        data_dir: data.to_path_buf(),
        activated: false,
        listener_fd: listener,
        lock_fd: lock,
        request_fd: request,
        table: TableState::default(),
        last_client: 0,
        sessions: Vec::new(),
        ephemeral: Vec::new(),
        orphans: Vec::new(),
        stopped_shells: Vec::new(),
        quiesced_millis: 0,
    }
}

/// Run the new image of a restart on a hand-made holder state document.
///
/// The test writes `document` into a pipe. The child gets the read end as
/// descriptor [`RESUME_FD`]. Each entry `(source, target)` of `fds` gives the
/// child the descriptor `source` of the test as `target`. Each `(name,
/// value)` of `env` is a variable of the child. The child runs `holder run
/// --resume-fd 20 --keeper-pid <keeper>` for `data`.
async fn resume_with(
    data: &Path,
    document: &lptr_cap_terminal::holder::state::StateDocument,
    fds: &[(i32, i32)],
    keeper: u32,
    env: &[(&str, &Path)],
) -> Output {
    use std::os::unix::process::CommandExt;
    // A source number above every target could meet a target that an
    // earlier copy took.
    for (source, target) in fds {
        assert!(source < target, "the source {source} lies below {target}");
    }
    let bytes = document.encode().expect("the document must encode");
    let mut ends = [0; 2];
    // SAFETY: `ends` is a live array of two numbers, which `pipe2` writes.
    // Both ends get close-on-exec, so the child keeps only its copy.
    assert_eq!(
        unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) },
        0,
        "the pipe must open"
    );
    let (read_end, write_end) = (ends[0], ends[1]);
    // SAFETY: the write end is open; the bytes are fewer than the pipe
    // takes, so the write does not block.
    let written = unsafe { libc::write(write_end, bytes.as_ptr().cast(), bytes.len()) };
    assert_eq!(usize::try_from(written).ok(), Some(bytes.len()));
    // SAFETY: the test owns the write end and closes it once.
    unsafe { libc::close(write_end) };
    let mut command = std::process::Command::new(lptr());
    command.env_remove("RUST_LOG");
    command
        .arg("--data-dir")
        .arg(data)
        .args(["holder", "run", "--resume-fd", &RESUME_FD.to_string()])
        .arg("--keeper-pid")
        .arg(keeper.to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    for (name, value) in env {
        command.env(name, value);
    }
    let copies: Vec<(i32, i32)> = std::iter::once((read_end, RESUME_FD))
        .chain(fds.iter().copied())
        .collect();
    // SAFETY: the hook runs in the child before the exec. `dup2` is
    // async-signal-safe, and it clears close-on-exec on each copy.
    unsafe {
        command.pre_exec(move || {
            for (source, target) in &copies {
                if libc::dup2(*source, *target) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let child = Guard::new(command.spawn().expect("the lptr binary must start"));
    // SAFETY: the parent copy of the read end is no longer needed.
    unsafe { libc::close(read_end) };
    common::services::wait_for_output_within(child, Duration::from_secs(10)).await
}

/// The resume refuses a document that names its own `--resume-fd`.
///
/// The test writes a holder state document into a pipe. Its listener
/// number equals the number of the read end in the child, 20. The new
/// image refuses the document with one error line that names the
/// descriptor twice, and it exits 1.
///
/// Falsification: let the resume skip its refusal of `--resume-fd`. The
/// error line then names another cause, and that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_resume_refuses_a_document_that_names_its_pipe() {
    let data = TempDir::new().expect("the data folder must exist");
    let document = bare_document(data.path(), RESUME_FD, 21, 22);
    let ended = resume_with(data.path(), &document, &[], std::process::id(), &[]).await;
    assert_eq!(ended.code, 1, "{}", ended.stderr);
    assert!(
        ended.stderr.contains("names the descriptor 20 twice"),
        "{}",
        ended.stderr
    );
}

/// The open descriptors of a new image before the call of its resume.
///
/// A probe start runs `holder run --resume-fd 21 --keeper-pid 1` with the
/// list of the entry. The command writes that list as its first step,
/// before it calls the resume. Descriptor 21 is closed, so the take
/// then refuses it. The Go runtime of the embedded overlay opens its
/// descriptors before `main`, so they are in the list.
async fn open_descriptors_at_the_load() -> Vec<i32> {
    let probe = TempDir::new().expect("the probe folder must exist");
    let list = probe.path().join("probe-fds.txt");
    let child = std::process::Command::new(lptr())
        .env_remove("RUST_LOG")
        .arg("--data-dir")
        .arg(probe.path())
        .args(["holder", "run", "--resume-fd", "21", "--keeper-pid", "1"])
        .env("LPTR_TEST_HOLDER_ENTRY_FD_LIST", &list)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the lptr binary must start");
    let ended =
        common::services::wait_for_output_within(Guard::new(child), Duration::from_secs(10)).await;
    assert_eq!(ended.code, 1, "the probe start: {}", ended.stderr);
    let text = std::fs::read_to_string(&list).expect("the probe start lists its descriptors");
    assert!(
        text.lines().any(|line| line == "resume 21"),
        "the list of the probe start: {text}"
    );
    text.lines()
        .find_map(|line| line.strip_prefix("open "))
        .unwrap_or_default()
        .split_whitespace()
        .map(|number| number.parse().expect("a descriptor number"))
        .collect()
}

/// The new image takes each descriptor of the document before it builds
/// its runtime.
///
/// A probe start gives the open descriptors of a new image at its load.
/// The Go runtime of the embedded overlay can hold low numbers there. Its
/// start runs on a thread of its own, beside short opens of the main
/// thread. So the numbers of the Go runtime can differ between two
/// starts, but their count stays. The probe counts the open numbers from
/// 3 up. The document names the number two above that count, then 61 and
/// 62. That number is closed with up to two gaps below the Go runtime.
/// It is one of the three lowest closed numbers. The runtime of the holder
/// opens more than three descriptors, so it would take the low number.
/// The descriptor list of the load shows the three closed. The new image
/// refuses the load with one error line: the low number is not open, with
/// `restart_failed`. It exits 1, and no holder serves the folder.
///
/// Falsification: let the resume build its runtime before the take, also
/// as its first statement. The probe lists the descriptors before the
/// resume, so the low number stays the same. The runtime then holds the
/// low number with close-on-exec. The descriptor list of the load shows
/// the number open, and the assertion on the closed numbers goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_resume_refuses_a_closed_descriptor_before_its_runtime() {
    let open_at_probe = open_descriptors_at_the_load().await;
    let held = open_at_probe.iter().filter(|fd| **fd >= 3).count();
    let low = 3 + i32::try_from(held).expect("a small count") + 2;
    assert!(
        low < RESUME_FD,
        "the probe holds few numbers: {open_at_probe:?}"
    );
    let data = TempDir::new().expect("the data folder must exist");
    let list = data.path().join("fds.txt");
    let document = bare_document(data.path(), low, 61, 62);
    let ended = resume_with(
        data.path(),
        &document,
        &[],
        std::process::id(),
        &[("LPTR_TEST_HOLDER_FD_LIST", &list)],
    )
    .await;
    assert_eq!(ended.code, 1, "{}", ended.stderr);
    let text = std::fs::read_to_string(&list).expect("the new image lists its descriptors");
    let open: Vec<i32> = text
        .lines()
        .find_map(|line| line.strip_prefix("open "))
        .unwrap_or_default()
        .split_whitespace()
        .map(|number| number.parse().expect("a descriptor number"))
        .collect();
    assert!(open.contains(&RESUME_FD), "the list holds the pipe: {text}");
    for fd in [low, 61, 62] {
        assert!(
            !open.contains(&fd),
            "descriptor {fd} is closed at the load (probe {open_at_probe:?}): {text}"
        );
    }
    assert!(
        ended.stderr.contains(&format!(
            "the descriptor {low} is not open (restart_failed)"
        )),
        "{}",
        ended.stderr
    );
    assert_eq!(ended.stderr.lines().count(), 1, "{}", ended.stderr);
    assert!(
        holder_pids(data.path()).is_empty(),
        "no holder serves the folder"
    );
}

/// The process IDs of the children of `pid`, read from `/proc`.
///
/// A child that ended and waits for its reap is in the list too.
fn proc_children(pid: i32) -> Vec<i32> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse::<i32>().ok())
        .filter(|child| {
            std::fs::read_to_string(format!("/proc/{child}/stat"))
                .ok()
                .and_then(|stat| {
                    let (_, rest) = stat.rsplit_once(')')?;
                    rest.split_whitespace().nth(1)?.parse::<i32>().ok()
                })
                == Some(pid)
        })
        .collect()
}

/// Two restarts in a short time leave no state keeper behind.
///
/// The holder has one session. Two restarts run one right after the
/// other, to build `build-b` and back to `build-a`. Each exits 0, and the
/// holder keeps its process. After both, the children of the holder in
/// `/proc` are its shells alone. No earlier state keeper waits there.
///
/// Falsification: let the resume skip the reap of the keeper. Each keeper
/// then waits as a zombie child of the holder, and the last assertion
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_restarts_leave_no_state_keeper() {
    let bench = Bench::start(&["alpha"]).await;
    let holder = bench.holder_pid();
    for build in ["build-b", "build-a"] {
        bench.install(build);
        let restarted = bench.target(&["holder", "restart"]).await;
        assert_eq!(restarted.code, 0, "{build}: {}", restarted.stderr);
    }
    assert_eq!(bench.holder_pid(), holder, "the holder keeps its process");
    let shells: Vec<i32> = bench
        .sessions()
        .await
        .iter()
        .map(|(.., shell)| i32::try_from(*shell).unwrap_or(0))
        .collect();
    let others: Vec<i32> = proc_children(holder)
        .into_iter()
        .filter(|child| !shells.contains(child))
        .collect();
    assert!(
        others.is_empty(),
        "the holder has no child but its shells: {others:?} beside {shells:?}"
    );
}

/// The number at which the test hook of the new image opens `/dev/null`
/// with close-on-exec.
const HOOK_FD: i32 = 50;

/// The new image refuses a descriptor that it opened itself.
///
/// The test hook of the new image opens `/dev/null` as descriptor 50, with
/// close-on-exec, before the take. The premise thus needs no descriptor
/// of the Go runtime, and it holds with no network feature. The document
/// names descriptor 50 as its listener. The lock and the request
/// connection are of their right kind. The descriptor list of the load
/// shows descriptor 50 open on `/dev/null` with the flag. The new image
/// refuses the load with one error line: descriptor 50 has close-on-exec,
/// with `restart_failed`. It exits 1, and no holder serves the folder.
///
/// Falsification: let the take skip its test of the flag. The take then
/// owns descriptor 50, and the kind check refuses it as no holder socket.
/// The assertion on the error line goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_resume_refuses_a_descriptor_that_the_new_image_opened() {
    use std::os::fd::AsRawFd;
    let data = TempDir::new().expect("the data folder must exist");
    let right = HolderFds::new(data.path());
    let list = data.path().join("fds.txt");
    let fds = [
        (right.lock.as_raw_fd(), 61),
        (right.request.as_raw_fd(), 62),
    ];
    let document = bare_document(data.path(), HOOK_FD, 61, 62);
    let hook = HOOK_FD.to_string();
    let ended = resume_with(
        data.path(),
        &document,
        &fds,
        std::process::id(),
        &[
            ("LPTR_TEST_HOLDER_FD_LIST", &list),
            ("LPTR_TEST_HOLDER_CLOEXEC_FD", Path::new(&hook)),
        ],
    )
    .await;
    assert_eq!(ended.code, 1, "{}", ended.stderr);
    let text = std::fs::read_to_string(&list).expect("the new image lists its descriptors");
    let links = text
        .lines()
        .find_map(|line| line.strip_prefix("links "))
        .unwrap_or_default();
    assert!(
        links
            .split_whitespace()
            .any(|item| item == format!("{HOOK_FD}=/dev/null:c")),
        "descriptor {HOOK_FD} is open on /dev/null with close-on-exec at the load: {text}"
    );
    assert!(
        ended.stderr.contains(&format!(
            "the descriptor {HOOK_FD} has close-on-exec, so the old image did not keep it (restart_failed)"
        )),
        "{}",
        ended.stderr
    );
    assert_eq!(ended.stderr.lines().count(), 1, "{}", ended.stderr);
    assert!(
        holder_pids(data.path()).is_empty(),
        "no holder serves the folder"
    );
}

/// The new image refuses a state pipe that it opened itself.
///
/// The command names descriptor 50 as `--resume-fd`. The test hook of the
/// new image opens `/dev/null` at that number, with close-on-exec, before
/// the take. The premise thus needs no descriptor of the Go runtime, and
/// it holds with no network feature. The new image refuses the load with
/// one error line: descriptor 50 has close-on-exec, with
/// `restart_failed`. It exits 1. The descriptor list after the refusal
/// shows descriptor 50 still open on `/dev/null` with the flag, and no
/// kept number. No holder serves the folder.
///
/// Falsification: let the resume own the pipe with no take. It then reads
/// `/dev/null` as a document, and the error line names another cause.
/// That assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_resume_refuses_a_state_pipe_that_the_new_image_opened() {
    let data = TempDir::new().expect("the data folder must exist");
    let list = data.path().join("fds.txt");
    let child = std::process::Command::new(lptr())
        .env_remove("RUST_LOG")
        .arg("--data-dir")
        .arg(data.path())
        .args(["holder", "run", "--resume-fd", &HOOK_FD.to_string()])
        .args(["--keeper-pid", "1"])
        .env("LPTR_TEST_HOLDER_FD_LIST", &list)
        .env("LPTR_TEST_HOLDER_CLOEXEC_FD", HOOK_FD.to_string())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the lptr binary must start");
    let ended =
        common::services::wait_for_output_within(Guard::new(child), Duration::from_secs(10)).await;
    assert_eq!(ended.code, 1, "{}", ended.stderr);
    assert!(
        ended.stderr.contains(&format!(
            "the descriptor {HOOK_FD} has close-on-exec, so the old image did not keep it (restart_failed)"
        )),
        "{}",
        ended.stderr
    );
    assert_eq!(ended.stderr.lines().count(), 1, "{}", ended.stderr);
    let text = std::fs::read_to_string(&list).expect("the refusal lists the descriptors");
    let line = |word: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(word))
            .unwrap_or_default()
            .to_string()
    };
    assert_eq!(line("kept "), "", "no number is kept: {text}");
    assert_eq!(line("resume "), HOOK_FD.to_string(), "{text}");
    assert!(
        line("links ")
            .split_whitespace()
            .any(|item| item == format!("{HOOK_FD}=/dev/null:c")),
        "descriptor {HOOK_FD} stays open on /dev/null with close-on-exec after the refusal: {text}"
    );
    assert!(
        holder_pids(data.path()).is_empty(),
        "no holder serves the folder"
    );
}

/// The holder descriptors of a hand-made resume for one data folder. They
/// are the lock, the listener, and the request connection, each of its
/// right kind.
struct HolderFds {
    lock: std::fs::File,
    listener: std::os::unix::net::UnixListener,
    request: std::os::unix::net::UnixStream,
    /// The Service end of the request connection.
    _service: std::os::unix::net::UnixStream,
}

impl HolderFds {
    /// Open the lock file and bind the holder socket of `data`.
    fn new(data: &Path) -> Self {
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(lptr_cap_terminal::holder::socket::lock_path(data))
            .expect("the lock file must open");
        let listener = std::os::unix::net::UnixListener::bind(
            lptr_cap_terminal::holder::socket::socket_path(data),
        )
        .expect("the holder socket must bind");
        let mut ends = [0; 2];
        // SAFETY: `ends` is a live array of two numbers, which `socketpair`
        // writes. Both get close-on-exec.
        let answer = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
                0,
                ends.as_mut_ptr(),
            )
        };
        assert_eq!(answer, 0, "the connected sockets must open");
        // SAFETY: both numbers are new descriptors that nothing else owns.
        let (request, service) = unsafe {
            use std::os::fd::FromRawFd;
            (
                std::os::unix::net::UnixStream::from_raw_fd(ends[0]),
                std::os::unix::net::UnixStream::from_raw_fd(ends[1]),
            )
        };
        Self {
            lock,
            listener,
            request,
            _service: service,
        }
    }
}

/// The new image checks the kind of each descriptor before the load.
///
/// Each case gives one wrong descriptor and two right ones. The lock is
/// another file, or the lock file while the test holds its lock. The
/// listener listens on another path. The request connection is a
/// listener. Each case ends with one error line that names the wrong
/// descriptor and `restart_failed`, and with exit code 1. No holder
/// serves the folder.
///
/// Falsification: let the resume skip `check_descriptors`. The first case
/// then gets past the check, and its assertion on the error line goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_resume_refuses_a_descriptor_of_another_kind() {
    use std::os::fd::AsRawFd;
    let (lock, listener, request) = (60, 61, 62);
    let cases = ["another file", "a held lock", "another path", "a listener"];
    for case in cases {
        let data = TempDir::new().expect("the data folder must exist");
        let right = HolderFds::new(data.path());
        let other = tempfile::NamedTempFile::new_in(data.path()).expect("a file");
        let elsewhere = std::os::unix::net::UnixListener::bind(data.path().join("other.sock"))
            .expect("another socket must bind");
        let holder_lock =
            std::fs::File::open(lptr_cap_terminal::holder::socket::lock_path(data.path()))
                .expect("a second open of the lock file");
        let mut fds = [
            (right.lock.as_raw_fd(), lock),
            (right.listener.as_raw_fd(), listener),
            (right.request.as_raw_fd(), request),
        ];
        let expected = match case {
            "another file" => {
                fds[0].0 = other.as_file().as_raw_fd();
                "the descriptor 60 is not the holder lock of the data directory"
            }
            "a held lock" => {
                holder_lock.try_lock().expect("the test takes the lock");
                "the descriptor 60 does not hold the holder lock"
            }
            "another path" => {
                fds[1].0 = elsewhere.as_raw_fd();
                "the descriptor 61 is not the holder socket of the data directory"
            }
            _ => {
                fds[2].0 = elsewhere.as_raw_fd();
                "the descriptor 62 is no Unix stream connection"
            }
        };
        let document = bare_document(data.path(), listener, lock, request);
        let ended = resume_with(data.path(), &document, &fds, std::process::id(), &[]).await;
        assert_eq!(ended.code, 1, "{case}: {}", ended.stderr);
        assert!(
            ended.stderr.contains(expected) && ended.stderr.contains("(restart_failed)"),
            "{case}: {}",
            ended.stderr
        );
        assert_eq!(ended.stderr.lines().count(), 1, "{case}: {}", ended.stderr);
        assert!(holder_pids(data.path()).is_empty(), "{case}: no holder");
    }
}

/// The new image proves each process of the document a child of its own.
///
/// The descriptors are all of their right kind. In the first case the
/// document names process 1 as a stopped shell. In the second case the
/// document names no process, and the state keeper is the test process.
/// Neither is a child of the new image. Each case ends with one error line
/// that names the process and `restart_failed`, and with exit code 1. No
/// holder serves the folder.
///
/// Falsification: let `check_processes` skip the proof of a child. The
/// second case then loads and serves, and its exit code goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_resume_refuses_a_process_that_is_no_child() {
    use std::os::fd::AsRawFd;
    let (lock, listener, request) = (60, 61, 62);
    let parent = std::process::id();
    for (stopped, foreign) in [(Some(1), 1), (None, parent)] {
        let data = TempDir::new().expect("the data folder must exist");
        let right = HolderFds::new(data.path());
        let fds = [
            (right.lock.as_raw_fd(), lock),
            (right.listener.as_raw_fd(), listener),
            (right.request.as_raw_fd(), request),
        ];
        let mut document = bare_document(data.path(), listener, lock, request);
        document.stopped_shells.extend(stopped);
        let ended = resume_with(data.path(), &document, &fds, parent, &[]).await;
        assert_eq!(ended.code, 1, "{foreign}: {}", ended.stderr);
        assert!(
            ended.stderr.contains(&format!(
                "the process {foreign} is not a child of the holder (restart_failed)"
            )),
            "{foreign}: {}",
            ended.stderr
        );
        assert_eq!(ended.stderr.lines().count(), 1, "{}", ended.stderr);
        assert!(holder_pids(data.path()).is_empty(), "{foreign}: no holder");
    }
}

/// The process lines of `ps` whose command line holds a marker.
fn processes_with(marker: &str) -> Vec<String> {
    let output = std::process::Command::new("ps")
        .args(["-A", "-ww", "-o", "pid=,args="])
        .output()
        .expect("ps must run");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.contains(marker))
        .map(str::to_string)
        .collect()
}

/// A synchronous exec streams on across two restarts in a row.
///
/// The child prints the numbers 1 to 100, one each 0.1 s. Two restarts run
/// 1.5 s apart, and both exit 0. The holder keeps its process ID. The
/// exec prints every number once and exits 0.
///
/// Falsification: let the new image keep no copy of an adopted stream
/// (`Holder::start_adopted`). The second export then names no connection,
/// the exec ends with the lost holder, and the output assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_restarts_keep_a_stream() {
    let bench = Bench::start(&["s"]).await;
    let holder = bench.holder_pid();
    let exec = bench.fixture.start_exec(
        0,
        &[
            "--session",
            "s",
            "--",
            "for i in $(seq 1 100); do echo $i; sleep 0.1; done",
        ],
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    bench.install("build-b");
    let first = bench.target(&["holder", "restart"]).await;
    assert_eq!(first.code, 0, "{}", first.stderr);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    bench.install("build-c");
    let second = bench.target(&["holder", "restart"]).await;
    assert_eq!(second.code, 0, "{}", second.stderr);
    assert_eq!(bench.holder_pid(), holder, "the holder keeps its process");
    let streamed = wait_for_output(exec).await;
    assert_eq!(streamed.code, 0, "{}", streamed.stderr);
    let expected: String = (1..=100).map(|number| format!("{number}\n")).collect();
    assert_eq!(
        streamed.stdout_text(),
        expected,
        "the stream survives two restarts"
    );
}

/// An ephemeral exec streams on across two restarts in a row.
///
/// The exec names no session, so its child runs in an ephemeral session.
/// The child prints the numbers 1 to 60, one each 0.1 s. Two restarts run
/// 1.5 s apart, and both exit 0. The exec prints every number once and
/// exits 0.
///
/// Falsification: let `serve_exec` keep no copy of the stream. The first
/// export then names no connection, and the output assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_restarts_keep_an_ephemeral_stream() {
    let bench = Bench::start(&["s"]).await;
    let exec = bench.fixture.start_exec(
        0,
        &["--", "for i in $(seq 1 60); do echo $i; sleep 0.1; done"],
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    bench.install("build-b");
    let first = bench.target(&["holder", "restart"]).await;
    assert_eq!(first.code, 0, "{}", first.stderr);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    bench.install("build-c");
    let second = bench.target(&["holder", "restart"]).await;
    assert_eq!(second.code, 0, "{}", second.stderr);
    let streamed = wait_for_output(exec).await;
    assert_eq!(streamed.code, 0, "{}", streamed.stderr);
    let expected: String = (1..=60).map(|number| format!("{number}\n")).collect();
    assert_eq!(
        streamed.stdout_text(),
        expected,
        "the stream survives two restarts"
    );
}

/// A restart in the stop window of a child whose Controller left keeps
/// the holder.
///
/// A synchronous child ignores SIGTERM and prints on. Its Controller ends,
/// so the holder writes into a dead stream, and the task drops its
/// connection. The restart then accepts its own request connection, which
/// can take the free number. The restart exits 0, and the holder keeps its
/// process ID and the session. The new image ends the child by the group
/// rule.
///
/// Falsification: let the export name the connection of the task, not the
/// copy of the entry. The document then names one descriptor twice or a
/// closed one, and the exit assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dead_stream_in_the_stop_window_keeps_the_holder() {
    let bench = Bench::start(&["s"]).await;
    let sessions = bench.sessions().await;
    let holder = bench.holder_pid();
    let marker = "dead-stream-marker";
    let mut exec = bench.fixture.start_exec(
        0,
        &[
            "--session",
            "s",
            "--",
            &format!("trap '' TERM; while true; do echo {marker}; sleep 0.2; done"),
        ],
    );
    tokio::time::sleep(Duration::from_millis(1500)).await;
    exec.end();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    bench.install("build-b");
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(
        restarted.code, 0,
        "the restart passes: {}",
        restarted.stderr
    );
    assert_eq!(bench.holder_pid(), holder, "the holder keeps its process");
    assert_eq!(bench.sessions().await, sessions, "the session stays");
    assert!(
        wait_until(BOUND, || processes_with(marker).is_empty()),
        "the new image ends the child: {:?}",
        processes_with(marker)
    );
}

/// A `terminal result` that waits across the restart gets the result.
///
/// The asynchronous child sleeps 4 s and then prints the numbers 1 to 50.
/// A reader waits for its result, and the restart runs 1 s later. The
/// restart exits 0. The reader gets every number once and exits 0.
///
/// Falsification: let the first reader keep no copy of its connection
/// (`serve_result`). The exec then closes the connection of the reader,
/// and the exit assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_waiting_result_reader_survives() {
    let bench = Bench::start(&["s"]).await;
    let prefix = bench.fixture.target_prefix();
    let queued = bench
        .controller(&[
            "terminal",
            "exec",
            &prefix,
            "--session",
            "s",
            "--async",
            "--",
            "sleep 4; seq 1 50",
        ])
        .await;
    assert_eq!(queued.code, 0, "{}", queued.stderr);
    let mut command = Fixture::command(bench.fixture.controllers[0].dir(), "C");
    command
        .env("LPTR_CONFIG_DIR", bench.config.path())
        .env_remove("LPTR_POINT")
        .args(["terminal", "result", &prefix, "s:1"]);
    let reader = Guard::new(command.spawn().expect("the lptr binary must start"));
    tokio::time::sleep(Duration::from_millis(1000)).await;
    bench.install("build-b");
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    let read = wait_for_output(reader).await;
    assert_eq!(read.code, 0, "{}", read.stderr);
    let expected: String = (1..=50).map(|number| format!("{number}\n")).collect();
    assert_eq!(
        read.stdout_text(),
        expected,
        "the waiting reader gets the whole result"
    );
}

/// An `exec_stop` that the old image saw still ends the child after the
/// restart.
///
/// A synchronous child on the holder socket ignores SIGTERM and prints
/// on. The Controller sends `exec_stop`. The old image asks for the end,
/// and its SIGTERM changes nothing. The restart runs 300 ms later, before
/// the second signal of the group rule, and exits 0. The new image reads
/// the same message on the kept connection. Its group rule then ends the
/// child with SIGKILL, and the Controller gets `exec_exit`.
///
/// Falsification: let the watch of the Controller take the message out
/// of the socket (`watch_controller`). The new image then sees no stop,
/// the child prints for ever, and the exit assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exec_stop_before_the_restart_ends_the_child() {
    let bench = Bench::start(&["s"]).await;
    let mut connection = connect(bench.dir()).await.expect("the holder must answer");
    connection
        .send(&SessionMsg::ExecStart {
            session: Some("s".to_string()),
            run_async: false,
            words: vec!["trap '' TERM; while :; do echo tick; sleep 0.1; done".to_string()],
            cwd: None,
            controller: None,
        })
        .await
        .expect("the start must go");
    loop {
        match next(&mut connection).await {
            SessionMsg::ExecStarted { .. } => break,
            SessionMsg::Error { code, .. } => panic!("the exec must start: {code}"),
            _ => {}
        }
    }
    loop {
        if let SessionMsg::ExecOutput { .. } = next(&mut connection).await {
            break;
        }
    }
    connection
        .send(&SessionMsg::ExecStop {})
        .await
        .expect("the stop must go");
    tokio::time::sleep(Duration::from_millis(300)).await;
    bench.install("build-b");
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    let deadline = tokio::time::Instant::now() + BOUND;
    let exit = loop {
        match tokio::time::timeout_at(deadline, connection.recv()).await {
            Ok(Ok(SessionMsg::ExecExit { code, signal })) => break (code, signal),
            Ok(Ok(_)) => {}
            Ok(Err(error)) => panic!("the kept connection must stay open: {error}"),
            Err(_) => panic!("the child must end after the restart"),
        }
    };
    assert_eq!(exit, (None, Some(libc::SIGKILL)), "the group rule ends it");
}

/// A remote dry run joins more sessions than one part holds.
///
/// The Target holds 300 sessions with long names, more than one message
/// body holds. The precondition checks that the answer of the Target
/// splits into two or more parts. The install path fails the state check.
/// The Controller then lists every session by its ID and exits 0.
///
/// Falsification: let the join of the Controller stop after the first part
/// (`collect_holder_restart_checked`). The sessions of the later parts
/// then go missing, and the list assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_remote_dry_run_joins_more_sessions_than_one_part_holds() {
    use lptr_cap_terminal::session_msg::{SessionRef, split_holder_restart_checked};
    const COUNT: usize = 300;
    let bench = Bench::start(&["first"]).await;
    for index in 1..COUNT {
        let mut connection = connect(bench.dir()).await.expect("the holder must answer");
        connection
            .send(&SessionMsg::SessionNew {
                name: Some(format!("{}{index:04}", "\u{1d538}".repeat(60))),
                cwd: None,
                shell: Some("/bin/sh".to_string()),
                cols: 80,
                rows: 24,
                attach: false,
                controller: None,
                kind: None,
                agent: None,
                program: None,
            })
            .await
            .expect("the start must go");
        match next(&mut connection).await {
            SessionMsg::SessionStarted { .. } => {}
            other => panic!("session {index} must start: {other:?}"),
        }
    }
    let mut connection = connect(bench.dir()).await.expect("the holder must answer");
    let list = connection.list().await.expect("the list must come");
    assert_eq!(list.len(), COUNT, "every session runs");
    let refs: Vec<SessionRef> = list.iter().map(SessionRef::from).collect();
    let parts = split_holder_restart_checked(
        true,
        false,
        Some("state_version".to_string()),
        Some("build-a".to_string()),
        Some("build-a".to_string()),
        refs,
    )
    .expect("the answer must split");
    assert!(
        parts.len() >= 2,
        "the answer needs more parts: {}",
        parts.len()
    );
    let exe = script(
        bench.scripts.path(),
        "other-format",
        &format!(
            "if [ \"$3 $4\" = \"holder formats\" ]; then echo 'state 2-2 holder 1-4'; exit 0; fi\nexec {} \"$@\"",
            lptr().display()
        ),
    );
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let prefix = bench.fixture.target_prefix();
    let checked = bench
        .controller(&["holder", "restart", &prefix, "--dry-run"])
        .await;
    assert_eq!(checked.code, 0, "{}", checked.stderr);
    let out = checked.stdout_text();
    assert!(
        out.contains(&format!("would end {COUNT} sessions")),
        "{out}"
    );
    let missing: Vec<&str> = list
        .iter()
        .map(|session| session.id.as_str())
        .filter(|id| !out.contains(&format!("(${id})")))
        .collect();
    assert!(missing.is_empty(), "every session is listed: {missing:?}");
}

/// The stop of an orphan child crosses a restart in its stop window.
///
/// A synchronous child ignores SIGTERM and prints one number each 0.1 s,
/// up to 150. The end of its session asks the child to stop, so the child
/// runs on as an orphan. The restart runs 0.5 s after the stop and exits
/// 0. The new image asks the orphan to stop again, and its group rule ends
/// it with SIGKILL. The exec thus ends with code 137 within 12 s, before
/// its last number. Without a restart the old image ends it 6 s after the
/// stop.
///
/// Falsification: let the import give the orphan no new ask to stop
/// (`Holder::import_state`). The child then prints all 150 numbers and
/// exits 0 after 15 s, and the exit assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_orphan_stop_crosses_the_restart() {
    let bench = Bench::start(&["s"]).await;
    let prefix = bench.fixture.target_prefix();
    let started = std::time::Instant::now();
    let exec = bench.fixture.start_exec(
        0,
        &[
            "--session",
            "s",
            "--",
            "trap '' TERM; for i in $(seq 1 150); do echo $i; sleep 0.1; done",
        ],
    );
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let stopped = bench.controller(&["terminal", "stop", &prefix, "s"]).await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
    tokio::time::sleep(Duration::from_millis(500)).await;
    bench.install("build-b");
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    let streamed = wait_for_output(exec).await;
    let ended = started.elapsed();
    let lines = streamed.stdout_text().lines().count();
    assert_eq!(
        streamed.code, 137,
        "the group rule ends the orphan after {ended:?} and {lines} lines: {}",
        streamed.stderr
    );
    assert!(
        lines < 150,
        "the orphan ends before its last number: {lines}"
    );
    assert!(
        ended < Duration::from_secs(12),
        "the orphan ends in its stop window: {ended:?}"
    );
}

/// Start a `terminal result` of the first Controller that waits for a
/// result.
fn result_reader(bench: &Bench, prefix: &str, handle: &str) -> Guard {
    let mut command = Fixture::command(bench.fixture.controllers[0].dir(), "C");
    command
        .env("LPTR_CONFIG_DIR", bench.config.path())
        .env_remove("LPTR_POINT")
        .args(["terminal", "result", prefix, handle]);
    Guard::new(command.spawn().expect("the lptr binary must start"))
}

/// The output of `seq 1 <count>`.
fn numbers(count: u32) -> String {
    (1..=count).map(|number| format!("{number}\n")).collect()
}

/// A second reader that leaves keeps the connection of the first reader.
///
/// The asynchronous child sleeps 5 s and then prints the numbers 1 to 50.
/// Two readers wait for its result, and the second one ends before the
/// restart. The restart exits 0. The first reader gets every number once
/// and exits 0.
///
/// Falsification: let the end of a reader drop the kept copy also when it
/// kept none (`serve_result`). The second reader then closes the copy of
/// the first. The exec closes its connection, and the exit assertion goes
/// RED. A copy that takes a later connection (`SessionTable::keep_exec_fd`)
/// goes RED the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_reader_that_leaves_keeps_the_first() {
    let bench = Bench::start(&["s"]).await;
    let prefix = bench.fixture.target_prefix();
    let queued = bench
        .controller(&[
            "terminal",
            "exec",
            &prefix,
            "--session",
            "s",
            "--async",
            "--",
            "sleep 5; seq 1 50",
        ])
        .await;
    assert_eq!(queued.code, 0, "{}", queued.stderr);
    let first = result_reader(&bench, &prefix, "s:1");
    tokio::time::sleep(Duration::from_millis(800)).await;
    let mut second = result_reader(&bench, &prefix, "s:1");
    tokio::time::sleep(Duration::from_millis(800)).await;
    second.end();
    tokio::time::sleep(Duration::from_millis(800)).await;
    bench.install("build-b");
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    let read = wait_for_output(first).await;
    assert_eq!(read.code, 0, "the first reader stays: {}", read.stderr);
    assert_eq!(
        read.stdout_text(),
        numbers(50),
        "the first reader gets the whole result"
    );
}

/// Of two readers that wait across a restart, only the first keeps its
/// connection.
///
/// The asynchronous child sleeps 5 s and then prints the numbers 1 to 50.
/// Two readers wait for its result while the restart runs. The restart
/// exits 0. The first reader gets every number once and exits 0. The
/// second reader gets `restart_running` at the restart event and exits 1.
/// Its line names the restart, not a lost holder.
///
/// Falsification: let each later reader replace the kept copy
/// (`SessionTable::keep_exec_fd`). The second reader then keeps its
/// connection, the first loses it, and the first exit assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_waiting_readers_the_first_keeps_its_connection() {
    let bench = Bench::start(&["s"]).await;
    let prefix = bench.fixture.target_prefix();
    let queued = bench
        .controller(&[
            "terminal",
            "exec",
            &prefix,
            "--session",
            "s",
            "--async",
            "--",
            "sleep 5; seq 1 50",
        ])
        .await;
    assert_eq!(queued.code, 0, "{}", queued.stderr);
    let first = result_reader(&bench, &prefix, "s:1");
    tokio::time::sleep(Duration::from_millis(800)).await;
    let second = result_reader(&bench, &prefix, "s:1");
    tokio::time::sleep(Duration::from_millis(800)).await;
    bench.install("build-b");
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    let read = wait_for_output(first).await;
    let other = wait_for_output(second).await;
    assert_eq!(read.code, 0, "the first reader stays: {}", read.stderr);
    assert_eq!(
        read.stdout_text(),
        numbers(50),
        "the first reader gets the whole result"
    );
    assert_eq!(
        other.code, 1,
        "the second reader loses its connection: {}",
        other.stderr
    );
    assert!(
        other.stdout_text().is_empty(),
        "the second reader prints no result: {}",
        other.stdout_text()
    );
    assert!(
        other
            .stderr
            .contains("a restart of the session holder of the target point ran"),
        "the line names the restart: {}",
        other.stderr
    );
    assert!(
        !other.stderr.contains("terminal sessions are gone"),
        "the line names no lost holder: {}",
        other.stderr
    );
}

/// An orphan child streams on across two restarts.
///
/// A synchronous child ignores SIGTERM and prints the numbers 1 to 40, one
/// each 0.1 s. The end of its session makes it an orphan. Two restarts run
/// in its stop window, and both exit 0. The child ends by itself before
/// the group rule of the last ask ends it. The exec prints every number
/// once and in order, and exits 0.
///
/// Falsification: let `SessionTable::child_mut` skip the orphans. The new
/// image then keeps no copy of the stream of the orphan. The second exec
/// closes it, and the exit assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_orphan_streams_across_two_restarts() {
    let bench = Bench::start(&["s"]).await;
    let prefix = bench.fixture.target_prefix();
    let exec = bench.fixture.start_exec(
        0,
        &[
            "--session",
            "s",
            "--",
            "trap '' TERM; for i in $(seq 1 40); do echo $i; sleep 0.1; done",
        ],
    );
    tokio::time::sleep(Duration::from_millis(800)).await;
    let stopped = bench.controller(&["terminal", "stop", &prefix, "s"]).await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
    tokio::time::sleep(Duration::from_millis(300)).await;
    bench.install("build-b");
    let first = bench.target(&["holder", "restart"]).await;
    assert_eq!(first.code, 0, "{}", first.stderr);
    tokio::time::sleep(Duration::from_millis(500)).await;
    bench.install("build-c");
    let second = bench.target(&["holder", "restart"]).await;
    assert_eq!(second.code, 0, "{}", second.stderr);
    let streamed = wait_for_output(exec).await;
    assert_eq!(
        streamed.code, 0,
        "the orphan ends by itself: {}",
        streamed.stderr
    );
    assert_eq!(
        streamed.stdout_text(),
        numbers(40),
        "each number once and in order"
    );
}

/// One control client of the first Controller over its IPC socket, which
/// reads the bodies that reach the Controller.
struct ControlWire {
    reader: tokio::net::unix::OwnedReadHalf,
    _writer: tokio::net::unix::OwnedWriteHalf,
}

impl ControlWire {
    /// Attach to a session of the Target and read `attached`.
    async fn attach(bench: &Bench, session: &str) -> Self {
        use lptr_ipc::{CMD_TERMINAL_ATTACH, ServerMsg, TerminalAttachParams, encode_body};
        let (mut reader, mut writer) =
            lptr::client::open_connection(bench.fixture.controllers[0].dir())
                .await
                .expect("the Controller must answer");
        let params = encode_body(&TerminalAttachParams {
            point: bench.fixture.target_prefix(),
            session: session.to_string(),
            cols: None,
            rows: None,
            control: true,
            network: None,
        })
        .expect("the params must encode");
        lptr::client::send_request(&mut writer, CMD_TERMINAL_ATTACH, &params)
            .await
            .expect("the request must go out");
        let answer = tokio::time::timeout(BOUND, lptr::client::read_server_msg(&mut reader))
            .await
            .expect("the attach answers inside its bound")
            .expect("an answer must come");
        match answer {
            ServerMsg::Update { body } => match lptr_cap_terminal::session_msg::decode(&body) {
                Ok(SessionMsg::Attached { .. }) => {}
                other => panic!("the control attach must pass, got {other:?}"),
            },
            other => panic!("the control attach must pass, got {other:?}"),
        }
        Self {
            reader,
            _writer: writer,
        }
    }

    /// The kind words of the bodies that come until a whole snapshot or
    /// the bound.
    async fn kinds_until_snapshot(&mut self, bound: Duration) -> Vec<&'static str> {
        use lptr_ipc::ServerMsg;
        let deadline = tokio::time::Instant::now() + bound;
        let mut kinds = Vec::new();
        loop {
            let Ok(read) =
                tokio::time::timeout_at(deadline, lptr::client::read_server_msg(&mut self.reader))
                    .await
            else {
                return kinds;
            };
            let Ok(ServerMsg::Update { body }) = read else {
                kinds.push("end");
                return kinds;
            };
            let Ok(message) = lptr_cap_terminal::session_msg::decode(&body) else {
                kinds.push("undecodable");
                return kinds;
            };
            kinds.push(message.kind());
            if matches!(
                message,
                SessionMsg::Snapshot { more: false, .. }
                    | SessionMsg::SnapshotMore { more: false, .. }
            ) {
                return kinds;
            }
        }
    }
}

/// Start `terminal attach` of the first Controller on a pty of 80 by 24.
fn attach_client(bench: &Bench, session: &str) -> common::pty::PtyClient {
    let prefix = bench.fixture.target_prefix();
    let config = bench.config.path().display().to_string();
    common::pty::PtyClient::spawn(
        bench.fixture.controllers[0].dir(),
        &["terminal", "attach", &prefix, session],
        &[("LPTR_CONFIG_DIR", &config)],
        80,
        24,
    )
}

/// An attached client rejoins the new image and redraws within 5 s.
///
/// An interactive client under a pty attaches to a session and prints a
/// marker. A control client of the same Controller reads its bodies. The
/// restart exits 0. Within 5 s of its end the interactive client gets a
/// redraw, and its screen still shows the marker. A key after the redraw
/// reaches the shell. The client prints no error and stays attached. The
/// control client reads a snapshot after the restart, and no `attached`
/// and no restart event.
///
/// Falsification: let the relay pass the restart event and the end of the
/// old connection to the Controller (`TerminalService::relay`). The client
/// then reads `holder_lost` and exits, and the redraw assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attached_client_rejoins_and_redraws() {
    let bench = Bench::start(&["alpha"]).await;
    let mut client = attach_client(&bench, "alpha");
    assert!(
        client.wait_text("line 330 of the scrollback", BOUND),
        "the client shows the screen: {}",
        client.screen_text()
    );
    client.type_bytes(b"echo marker-$((6*7))\r");
    assert!(
        client.wait_text("marker-42", BOUND),
        "the marker shows: {}",
        client.screen_text()
    );
    let mut wire = ControlWire::attach(&bench, "alpha").await;
    let first = wire.kinds_until_snapshot(BOUND).await;
    assert!(first.contains(&"snapshot"), "the first snapshot: {first:?}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = client.raw_text().len();
    bench.install("build-b");
    let restarted = bench.target(&["holder", "restart"]).await;
    let ended = std::time::Instant::now();
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    let mut redrawn = false;
    while ended.elapsed() < Duration::from_secs(5) {
        client.pump();
        if client.raw_text().len() > before {
            redrawn = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        redrawn,
        "the client got a redraw within 5 s of the restart end"
    );
    assert!(
        client.screen_text().contains("marker-42"),
        "the replica shows the marker: {}",
        client.screen_text()
    );
    client.type_bytes(b"echo after-$((40+2))\r");
    assert!(
        client.wait_text("after-42", BOUND),
        "the key reaches the shell: {}",
        client.screen_text()
    );
    assert!(client.running(), "the client stays attached");
    let raw = client.raw_text();
    assert!(!raw.contains("error"), "the client prints no error: {raw}");
    let kinds = wire.kinds_until_snapshot(BOUND).await;
    assert!(
        kinds.last() == Some(&"snapshot") || kinds.last() == Some(&"snapshot_more"),
        "a snapshot after the restart: {kinds:?}"
    );
    assert!(
        !kinds.contains(&"attached") && !kinds.contains(&"holder_restarting"),
        "no attached and no restart event on the wire: {kinds:?}"
    );
    client.hang_up();
    assert!(client.wait_exit(BOUND).is_some(), "the client ends");
}

/// After a restart that fails at the quiesce, a client rejoins the old
/// holder.
///
/// A second session runs a program that reads no input, and a raw client
/// floods it with keys. An interactive client attaches to the first
/// session. The restart exits 1 with the stalled input. The interactive
/// client stays attached, and a key then reaches the shell.
///
/// Falsification: let the relay pass the restart event to the Controller
/// (`TerminalService::relay`). The client then ends with a protocol error,
/// and the key assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_rejoins_the_old_holder_after_a_failed_restart() {
    let bench = Bench::empty().await;
    bench.new_session("alpha", "exec /bin/sh").await;
    let stalled = bench
        .new_session("stalled", "stty raw -echo\nexec sleep 60")
        .await;
    let mut client = attach_client(&bench, "alpha");
    client.type_bytes(b"echo marker-$((6*7))\r");
    assert!(
        client.wait_text("marker-42", BOUND),
        "the marker shows: {}",
        client.screen_text()
    );
    let (mut flooder, pane) = bench.attach(&stalled, false).await;
    let flood = tokio::spawn(async move {
        let keys = vec![b'k'; 8 * 1024];
        for _ in 0..24 {
            if flooder
                .send(&SessionMsg::Input {
                    pane,
                    data: keys.clone(),
                })
                .await
                .is_err()
            {
                break;
            }
        }
        flooder
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    bench.install("build-b");
    let refused = bench.target(&["holder", "restart"]).await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert!(
        refused.stderr.contains("read no input for 5 seconds"),
        "{}",
        refused.stderr
    );
    client.type_bytes(b"echo back-$((40+2))\r");
    assert!(
        client.wait_text("back-42", BOUND),
        "the key reaches the shell of the old holder: {}",
        client.screen_text()
    );
    assert!(client.running(), "the client stays attached");
    flood.abort();
    client.hang_up();
    assert!(client.wait_exit(BOUND).is_some(), "the client ends");
}

/// A paste larger than the pane input crosses a restart through the relay.
///
/// The program waits for a start file and sleeps 3 s. It then copies its
/// input into a file. An interactive client under a pty pastes 400 000
/// bytes, far more than the pane input of 64 KiB. The pty, the pane input,
/// and its key channel fill. The holder then waits for room, and bytes
/// still wait in the connection of the relay. The restart then runs, and
/// the relay closes its write half at the restart event. The restart exits
/// 0. The file holds every byte once, in the order of the paste. The
/// client stays attached.
///
/// This case is a smoke test of the whole path. Its result depends on the
/// buffer sizes and the timing of the host. The holder unit test
/// `keys_behind_a_full_channel_survive_the_restart_event` is the falsifier.
/// Let `offer_keys` give up at the close of the connection after the event
/// too. The bytes behind the full channel then go nowhere. The length
/// assertion of this case then goes RED in nearly every run, but not in
/// every run. The unit test decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_paste_crosses_the_restart_through_the_relay() {
    let bench = Bench::empty().await;
    let out = bench.file("paste.out");
    let go = bench.file("go");
    let reader = bash_script(
        bench.scripts.path(),
        "paste",
        &format!(
            "stty raw -echo\nwhile [ ! -e {go} ]; do sleep 0.05; done\nsleep 3\nexec cat > {out}",
            go = go.display(),
            out = out.display()
        ),
    );
    bench.new_session_with("paste", &reader).await;
    let mut client = attach_client(&bench, "paste");
    assert!(
        wait_until(BOUND, || !client.raw_text().is_empty()),
        "the client draws the screen"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut paste = Vec::with_capacity(400_000);
    for number in 0..40_000u32 {
        paste.extend_from_slice(format!("{number:09}\n").as_bytes());
    }
    assert!(paste.len() > 4 * 64 * 1024, "the paste overfills the pane");
    let typed = {
        let paste = paste.clone();
        tokio::task::spawn_blocking(move || {
            client.type_bytes(&paste);
            client
        })
    };
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    std::fs::write(&go, b"").expect("the start file");
    bench.install("build-b");
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    let mut client = tokio::time::timeout(BOUND, typed)
        .await
        .expect("the paste goes in")
        .expect("the paste task must not panic");
    assert!(
        wait_until(BOUND, || std::fs::metadata(&out)
            .is_ok_and(|meta| meta.len() >= paste.len() as u64)),
        "every byte reaches the program: {} of {} bytes",
        std::fs::metadata(&out).map(|meta| meta.len()).unwrap_or(0),
        paste.len()
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    let read = std::fs::read(&out).expect("the paste file");
    assert_eq!(read.len(), paste.len(), "every byte once");
    assert!(read == paste, "every byte in the order of the paste");
    assert!(client.running(), "the client stays attached");
    client.hang_up();
    assert!(client.wait_exit(BOUND).is_some(), "the client ends");
}

/// The number of attached clients of one session in `terminal list`.
async fn attached_of(bench: &Bench, name: &str) -> u64 {
    let listed = bench
        .controller(&["terminal", "list", &bench.fixture.target_prefix(), "--json"])
        .await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let json: serde_json::Value =
        serde_json::from_slice(&listed.stdout).expect("the list must be JSON");
    json["sessions"]
        .as_array()
        .expect("the list holds sessions")
        .iter()
        .find(|session| session["name"] == name)
        .and_then(|session| session["attached"].as_u64())
        .unwrap_or_else(|| panic!("the list names {name} with its clients: {json}"))
}

/// The length of a file, or 0 when it does not exist.
fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0)
}

/// A failed restart during a large paste keeps every key in order.
///
/// The program waits for a start file and sleeps 12 s. It then copies its
/// input into a file. An interactive client under a pty pastes 2 000 000
/// bytes. The pty, the pane input, its key channel, and the socket take
/// less. The old attach thus waits for room. The restart fails at the
/// quiesce with the stalled input. The old attach still holds its client
/// ID, so each rejoin of the relay gets `restart_running`. `terminal list`
/// then shows one attached client. The client types `MARKA` after the
/// failure. The program reads again within the rejoin bound of 15 s. The
/// old attach ends after the last body of the relay, and the rejoin takes
/// the slot back. The client types `MARKB` after the rejoin. The file holds
/// the paste, `MARKA`, and `MARKB`, each byte once and in order. The client
/// stays attached and prints no error. The list shows one attached client.
///
/// Falsification: let `Holder::register` give a new ID to a rejoin whose
/// ID an attached client holds. The relay then drops its old writer with
/// the bodies that it holds. The list then shows two attached clients, and
/// that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_restart_during_a_large_paste_keeps_every_key() {
    let bench = Bench::empty().await;
    let out = bench.file("paste.out");
    let go = bench.file("go");
    let reader = bash_script(
        bench.scripts.path(),
        "paste",
        &format!(
            "stty raw -echo\nwhile [ ! -e {go} ]; do sleep 0.05; done\nsleep 12\nexec cat > {out}",
            go = go.display(),
            out = out.display()
        ),
    );
    bench.new_session_with("paste", &reader).await;
    let mut client = attach_client(&bench, "paste");
    assert!(
        wait_until(BOUND, || !client.raw_text().is_empty()),
        "the client draws the screen"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut paste = Vec::with_capacity(2_000_000);
    for number in 0..200_000u32 {
        paste.extend_from_slice(format!("{number:09}\n").as_bytes());
    }
    let typed = client.type_in_background(paste.clone());
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    std::fs::write(&go, b"").expect("the start file");
    bench.install("build-b");
    let refused = bench.target(&["holder", "restart"]).await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert!(
        refused.stderr.contains("read no input for 5 seconds"),
        "{}",
        refused.stderr
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        attached_of(&bench, "paste").await,
        1,
        "one attached client after the failed restart"
    );
    tokio::task::spawn_blocking(move || typed.recv_timeout(BOUND))
        .await
        .expect("the wait must not panic")
        .expect("the paste goes in");
    client.type_bytes(b"MARKA");
    let mut expected = paste.clone();
    expected.extend_from_slice(b"MARKA");
    assert!(
        wait_until(BOUND, || file_len(&out) >= expected.len() as u64),
        "the paste and the key after the failure reach the program: {} of {} bytes",
        file_len(&out),
        expected.len()
    );
    client.type_bytes(b"MARKB");
    expected.extend_from_slice(b"MARKB");
    assert!(
        wait_until(BOUND, || file_len(&out) >= expected.len() as u64),
        "the key after the rejoin reaches the program: {} of {} bytes",
        file_len(&out),
        expected.len()
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    let read = std::fs::read(&out).expect("the paste file");
    assert_eq!(read.len(), expected.len(), "every byte once");
    assert!(read == expected, "every byte and each later key in order");
    assert!(client.running(), "the client stays attached");
    let raw = client.raw_text();
    assert!(!raw.contains("error"), "the client prints no error: {raw}");
    assert_eq!(
        attached_of(&bench, "paste").await,
        1,
        "one attached client after the rejoin"
    );
    client.hang_up();
    assert!(client.wait_exit(BOUND).is_some(), "the client ends");
}

/// A client that reads slowly while its shell writes much does not block
/// the restart.
///
/// An interactive client attaches, and its shell runs `yes`. The client
/// then stops its reads, so the output waits for it in the holder. After
/// 2 s the restart starts, and 1 s later the client reads again. The
/// restart exits 0 with the restart line. After `^C` the client shows the
/// output of a new command, so it rejoined, and it stays attached.
///
/// A client that reads nothing during the whole quiesce still fails the
/// restart. Its relay reads the holder only with the credit of the
/// stream, so it never reads the restart event.
///
/// The case is a smoke test of the rejoin under load. The client of this
/// bench reads fast, so the case also passes when the event keeps the
/// output backlog. The unit test `the_restart_event_drops_only_the_output`
/// of the pane decides the drop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_reads_slowly_does_not_block_the_restart() {
    let bench = Bench::start(&["flood"]).await;
    let mut client = attach_client(&bench, "flood");
    assert!(
        client.wait_text("line 330 of the scrollback", BOUND),
        "the client shows the screen: {}",
        client.screen_text()
    );
    client.type_bytes(b"yes\r");
    tokio::time::sleep(Duration::from_millis(500)).await;
    client.hold_reads(true);
    tokio::time::sleep(Duration::from_secs(2)).await;
    bench.install("build-b");
    let started = std::time::Instant::now();
    let restart = bench.target(&["holder", "restart"]);
    tokio::pin!(restart);
    let restarted = tokio::select! {
        restarted = &mut restart => restarted,
        () = tokio::time::sleep(Duration::from_secs(1)) => {
            client.hold_reads(false);
            restart.await
        }
    };
    let took = started.elapsed();
    client.hold_reads(false);
    assert_eq!(
        restarted.code, 0,
        "the restart passes after {took:?}: {}",
        restarted.stderr
    );
    assert!(
        restarted.stdout_text().contains("from build-a to build-b"),
        "{}",
        restarted.stdout_text()
    );
    client.type_bytes(b"\x03");
    tokio::time::sleep(Duration::from_secs(1)).await;
    client.type_bytes(b"echo ALIVE-$((6*7))\r");
    assert!(
        client.wait_text("ALIVE-42", BOUND),
        "the client rejoined: {}",
        client.screen_text()
    );
    assert!(client.running(), "the client stays attached");
}

/// A failed restart ends a client whose old attach never ends.
///
/// The program sets the pty raw and reads nothing. An interactive client
/// pastes 2 000 000 bytes. The pty, the pane input, its key channel, and
/// the socket take less. The old attach thus waits for room. The restart
/// fails at the quiesce with the stalled input. The old attach still holds
/// its client ID, so each rejoin of the relay gets `restart_running`. At
/// the rejoin bound of 15 s after the restart event, the client exits 1
/// with the `holder_lost` line. The holder keeps its process ID. The
/// session runs on, and its shell lives. The `warn` line of the holder
/// names the quiesce, `input_stalled`, and one open connection: the old
/// attach.
///
/// Falsification: let `Holder::register` give a new ID to a rejoin whose
/// ID an attached client holds. The rejoin then passes, the client stays
/// attached, and the exit assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_restart_with_a_program_that_reads_nothing_ends_the_client() {
    let bench = Bench::empty().await;
    let id = bench
        .new_session("stalled", "stty raw -echo\nexec sleep 120")
        .await;
    let holder = bench.holder_pid();
    let shell = bench
        .sessions()
        .await
        .into_iter()
        .find(|session| session.0 == id)
        .map(|session| i32::try_from(session.3).expect("a process ID"))
        .expect("the session must be listed");
    let mut client = attach_client(&bench, "stalled");
    assert!(
        wait_until(BOUND, || !client.raw_text().is_empty()),
        "the client draws the screen"
    );
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _typed = client.type_in_background(vec![b'k'; 2_000_000]);
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    bench.install("build-b");
    let started = std::time::Instant::now();
    let refused = bench.target(&["holder", "restart"]).await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert!(
        refused.stderr.contains("read no input for 5 seconds"),
        "{}",
        refused.stderr
    );
    let Some(status) = client.wait_exit(BOUND) else {
        let raw = client.raw_text();
        let attached = attached_of(&bench, "stalled").await;
        panic!(
            "the client ends at the rejoin bound: {:?}, attached {attached}, screen {raw:?}, log {}",
            started.elapsed(),
            holder_log(bench.scripts.path())
        );
    };
    let waited = started.elapsed();
    assert_eq!(status.code(), Some(1), "the client exits 1");
    assert!(
        client
            .raw_text()
            .contains("the session holder of the target point ended"),
        "the client prints the holder_lost line: {}",
        client.raw_text()
    );
    assert!(
        waited >= Duration::from_secs(14) && waited <= Duration::from_secs(18),
        "the client ends at the rejoin bound of 15 s: {waited:?}"
    );
    assert_eq!(bench.holder_pid(), holder, "the old holder serves");
    let mut connection = connect(bench.dir()).await.expect("the holder must answer");
    let list = connection.list().await.expect("the list must come");
    assert!(
        list.iter()
            .any(|session| session.id == id && session.state == "running"),
        "the session runs on: {list:?}"
    );
    assert!(alive(shell), "the shell lives");
    let log = holder_log(bench.scripts.path());
    let warned: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("session holder restart failed at the step"))
        .collect();
    assert_eq!(warned.len(), 1, "one warn line: {log}");
    assert!(
        warned[0].ends_with("at the step quiesce: input_stalled (open connections: 1)"),
        "the warn line counts the attach that did not end: {}",
        warned[0]
    );
}

/// Rejoin one followed client of the holder socket with the client ID of
/// its restart event. The answer is the new connection and the size of the
/// pane in its first whole snapshot.
async fn rejoin_sized(
    dir: &Path,
    id: &str,
    client: u32,
    size: (u16, u16),
) -> (lptr_cap_terminal::client::HolderConnection, (u16, u16)) {
    let mut connection = connect(dir).await.expect("the holder must answer");
    connection
        .send(&SessionMsg::SessionAttach {
            session: format!("${id}"),
            cols: Some(size.0),
            rows: Some(size.1),
            control: false,
            controller: None,
            rejoin: Some(client),
        })
        .await
        .expect("the rejoin must go");
    match next(&mut connection).await {
        SessionMsg::Attached { client: got, .. } => {
            assert_eq!(got, client, "the client keeps its ID")
        }
        other => panic!("the rejoin must attach: {other:?}"),
    }
    loop {
        if let SessionMsg::Snapshot {
            cols,
            rows,
            more: false,
            ..
        } = next(&mut connection).await
        {
            return (connection, (cols, rows));
        }
    }
}

/// Two clients of different sizes keep the size rule across a restart.
///
/// Client A of 100 by 30 attaches first, and client B of 80 by 24 second.
/// The pane is then 80 by 24. Both follow the restart as the relay does, and
/// B rejoins 1 s after A. The restart exits 0. The snapshot of the rejoin
/// of A is 80 by 24: the waiting slot of B keeps its later order. After
/// both rejoins the pane is 80 by 24. When B detaches, the pane is 100 by
/// 30.
///
/// Falsification: let a rejoin take a new slot (`PaneCmd::Attach`). A then
/// counts as the last attach, and the snapshot of its rejoin of 100 by 30
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_clients_keep_the_attach_order() {
    let bench = Bench::start(&["alpha"]).await;
    let (id, ..) = bench.sessions().await.remove(0);
    let (a, size) = attach_sized(bench.dir(), &id, Some((100, 30))).await;
    assert_eq!(size, (100, 30));
    let (b, size) = attach_sized(bench.dir(), &id, Some((80, 24))).await;
    assert_eq!(size, (80, 24));
    let (a, b) = (follow(a), follow(b));
    bench.install("build-b");
    let restarted = bench.target(&["holder", "restart"]).await;
    assert_eq!(restarted.code, 0, "{}", restarted.stderr);
    let a_id = a
        .await
        .expect("the follow must not panic")
        .1
        .expect("A reads the event");
    let b_id = b
        .await
        .expect("the follow must not panic")
        .1
        .expect("B reads the event");
    let (_a, size) = rejoin_sized(bench.dir(), &id, a_id, (100, 30)).await;
    assert_eq!(size, (80, 24), "the waiting slot of B keeps the size");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (mut b, size) = rejoin_sized(bench.dir(), &id, b_id, (80, 24)).await;
    assert_eq!(size, (80, 24), "B attached last before the restart");
    let (_viewer, size) = attach_sized(bench.dir(), &id, None).await;
    assert_eq!(size, (80, 24), "the pane after both rejoins");
    b.send(&SessionMsg::Detach {})
        .await
        .expect("the detach must go");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (_viewer, size) = attach_sized(bench.dir(), &id, None).await;
    assert_eq!(size, (100, 30), "A sets the size after B leaves");
}

/// A new image that fails after the exec gives `holder_lost`.
///
/// An interactive client attaches to a session. The install path sets
/// `LPTR_TEST_HOLDER_RESUME_FAIL`, so the new image fails its load. The
/// restart exits 1 with the `holder_lost` line. The client exits 1 with
/// that line too. The shell ended, and the lock is free. `terminal new -d`
/// then starts a new holder and exits 0.
///
/// Falsification: let the relay try its rejoin also when the holder lock
/// is free (`TerminalService::rejoin_holder`). The client then waits 15 s,
/// and its exit assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_load_gives_holder_lost() {
    let bench = Bench::start(&["alpha"]).await;
    let holder = bench.holder_pid();
    let shell = bench.sessions().await.remove(0).3;
    let shell = i32::try_from(shell).expect("a process ID");
    let mut client = attach_client(&bench, "alpha");
    assert!(
        client.wait_text("line 330 of the scrollback", BOUND),
        "the client shows the screen: {}",
        client.screen_text()
    );
    let exe = build_script_with(
        bench.scripts.path(),
        "build-b",
        "LPTR_TEST_HOLDER_RESUME_FAIL=1",
    );
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let lost = bench.target(&["holder", "restart"]).await;
    assert_eq!(lost.code, 1, "{}", lost.stderr);
    assert!(
        lost.stderr
            .contains("the session holder of the target point ended"),
        "{}",
        lost.stderr
    );
    let status = client
        .wait_exit(Duration::from_secs(10))
        .expect("the client ends within 10 s");
    assert_eq!(status.code(), Some(1), "the client exits 1");
    assert!(
        client
            .raw_text()
            .contains("the session holder of the target point ended"),
        "the client prints the holder_lost line: {}",
        client.raw_text()
    );
    assert!(
        wait_until(BOUND, || common::holders::absent(holder)),
        "the new image ended"
    );
    assert!(wait_until(BOUND, || !alive(shell)), "the shell ended");
    assert!(
        common::holders::lock_is_free(bench.dir()),
        "the lock is free"
    );
    let started = bench
        .controller(&[
            "terminal",
            "new",
            &bench.fixture.target_prefix(),
            "-d",
            "--name",
            "fresh",
        ])
        .await;
    assert_eq!(started.code, 0, "{}", started.stderr);
    assert_eq!(holder_pids(bench.dir()).len(), 1, "a new holder runs");
}
