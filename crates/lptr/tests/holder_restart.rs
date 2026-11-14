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
use lptr_cap_terminal::client::connect;
use lptr_cap_terminal::session_msg::SessionMsg;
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
    script(
        dir,
        build,
        &format!(
            "LPTR_TEST_HOLDER_BUILD={build} exec {} \"$@\" 2>>{}",
            lptr().display(),
            dir.join("holder.log").display()
        ),
    )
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
        let fixture = Fixture::start(1).await;
        let scripts = TempDir::new().expect("the script folder must exist");
        let exe = build_script(scripts.path(), "build-a");
        fixture.target.daemon().terminal().set_holder_exe(exe);
        let shell = script(
            scripts.path(),
            "printing-shell",
            "i=1; while [ $i -le 330 ]; do echo \"line $i of the scrollback\"; i=$((i+1)); done\nexec /bin/sh",
        );
        let bench = Self {
            fixture,
            scripts,
            config: TempDir::new().expect("the config folder must exist"),
        };
        let prefix = bench.fixture.target_prefix();
        for name in names {
            let started = bench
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
        }
        bench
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
                count: 300,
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
/// `build-b`. `holder restart --dry-run` exits 0 with the line of the two
/// sessions that would stay. The holder keeps its process ID and still
/// names `build-a`, and the sessions stay.
///
/// Falsification: let the dry run of the holder run the restart. The
/// holder then names `build-b`, and that assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_with_a_passing_check_changes_nothing() {
    let bench = Bench::start(&["alpha", "beta"]).await;
    let holder = bench.holder_pid();
    let sessions = bench.sessions().await;
    let exe = build_script(bench.scripts.path(), "build-b");
    bench.fixture.target.daemon().terminal().set_holder_exe(exe);
    let checked = bench.target(&["holder", "restart", "--dry-run"]).await;
    assert_eq!(checked.code, 0, "{}", checked.stderr);
    let line = String::from_utf8_lossy(&checked.stdout);
    assert!(line.contains("2 sessions would stay"), "{line}");
    assert!(line.contains("from build-a to"), "{line}");
    assert_eq!(
        bench.holder_pid(),
        holder,
        "the holder keeps its process ID"
    );
    let connection = connect(bench.dir()).await.expect("the holder must answer");
    assert_eq!(
        connection.holder_build(),
        "build-a",
        "the holder serves the old build"
    );
    assert_eq!(bench.sessions().await, sessions, "the sessions stay");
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
