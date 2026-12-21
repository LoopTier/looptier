//! Command-line tests of `lptr file terminal`.
//!
//! One Target and one Controller run inside the test process. The test
//! starts the session holder of the Target itself, with a temporary
//! `HOME` and the test history file. The files home of the Target is the
//! same temporary folder. No pane shell thus reads or writes a file in
//! the home of the host.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::holders::{HolderGuard, send_signal, wait_until};
use common::log_sink::LogSink;
use common::services::{Fixture, Output};

/// The bound of the start of the holder.
const WAIT_BOUND: Duration = Duration::from_secs(20);

/// The log line of the Service at the start of a terminal session.
const SESSION_START: &str = "terminal session start";

/// The log filter that keeps the session start line.
const LOG_FILTER: &str = "info,lptr_daemon=debug";

/// The session holder of the Target, started by the test.
///
/// The drop ends the holder and its pane shells: SIGTERM, then SIGKILL
/// after 5 s.
struct HomeHolder {
    /// The holder process.
    child: std::process::Child,
    /// The fixture log entry of the holder.
    tracked: common::fixture_log::Tracked,
}

impl HomeHolder {
    /// Start the holder of a data directory with `home` as its `HOME`.
    ///
    /// The Target then finds this holder and starts none.
    fn start(data_dir: &Path, home: &Path) -> Self {
        let mut command = Command::new(assert_cmd::cargo::cargo_bin("lptr"));
        command.env_remove("RUST_LOG");
        common::with_test_history(&mut command)
            .env("HOME", home)
            .arg("--data-dir")
            .arg(data_dir)
            .arg("holder")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = command.spawn().expect("the holder must start");
        let tracked = common::fixture_log::Tracked::child(&command, &child);
        tracked.log_start();
        let socket = lptr_cap_terminal::holder::socket::socket_path(data_dir);
        assert!(
            wait_until(WAIT_BOUND, || socket.exists()),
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
                    .log_stop(common::fixture_log::End::of_wait(Ok(status)));
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        self.tracked
            .log_stop(common::fixture_log::End::of_wait(self.child.wait()));
    }
}

/// One Target with a temporary home and its holder, and one Controller.
struct Terminal {
    /// The Target and the Controller.
    fixture: Fixture,
    /// The folder that holds the home of the Target.
    root: tempfile::TempDir,
    /// The holder of the Target. It ends before the fixture.
    holder: Option<HomeHolder>,
    /// The end of every holder of the Target data directory.
    _guard: HolderGuard,
}

impl Terminal {
    /// Start the two Services, the home, and the holder.
    async fn start() -> Self {
        let fixture = Fixture::start(1).await;
        let guard = HolderGuard {
            data_dir: fixture.target.dir().to_path_buf(),
        };
        let root = tempfile::TempDir::new().expect("the fixture root must exist");
        let home = root.path().join("home");
        std::fs::create_dir(&home).expect("the home must exist");
        fixture.target.daemon().files().set_home(home.clone());
        let holder = HomeHolder::start(fixture.target.dir(), &home);
        Self {
            fixture,
            root,
            holder: Some(holder),
            _guard: guard,
        }
    }

    /// The home of the Target.
    fn home(&self) -> PathBuf {
        self.root.path().join("home")
    }

    /// One remote argument: the Target prefix, a colon, and the path.
    fn remote(&self, path: &str) -> String {
        format!("{}:{path}", self.fixture.target_prefix())
    }

    /// Run one `lptr` command of the Controller and take its output.
    async fn run(&self, arguments: &[&str]) -> Output {
        self.fixture.controller_run(0, arguments).await
    }

    /// The sessions of the Target as JSON.
    async fn sessions(&self) -> Vec<serde_json::Value> {
        let prefix = self.fixture.target_prefix();
        let output = self.run(&["terminal", "list", &prefix, "--json"]).await;
        assert_eq!(output.code, 0, "the list must pass: {}", output.stderr);
        let list: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("the list must be JSON");
        list["sessions"]
            .as_array()
            .expect("the list holds sessions")
            .clone()
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        // The holder ends first, while the fixture still runs.
        self.holder.take();
    }
}

/// `file terminal` starts a session in the folder. A command in the
/// session prints the absolute path of the folder. `~/work` gives the
/// same folder, and the list shows that directory for both sessions.
///
/// Falsification: send the path as the person wrote it in place of the
/// absolute path of the stat. The session then gets a relative start
/// directory, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn starts_in_the_folder() {
    let log = LogSink::install_with(LOG_FILTER);
    let terminal = Terminal::start().await;
    let work = terminal.home().join("work");
    std::fs::create_dir(&work).expect("mkdir");
    let absolute = work.display().to_string();
    let prefix = terminal.fixture.target_prefix();

    let started = terminal
        .run(&[
            "file",
            "terminal",
            &terminal.remote("work"),
            "-d",
            "--name",
            "w",
        ])
        .await;
    assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    assert_eq!(started.stdout_text(), "w\n", "the start prints the name");
    let ran = terminal
        .run(&["terminal", "exec", &prefix, "--session", "w", "--", "pwd"])
        .await;
    assert_eq!(ran.code, 0, "{}", ran.stderr);
    let canonical = work.canonicalize().expect("the folder must resolve");
    assert_eq!(
        ran.stdout_text(),
        format!("{}\n", canonical.display()),
        "the shell runs in the folder"
    );

    let second = terminal
        .run(&["file", "terminal", &terminal.remote("~/work"), "-d"])
        .await;
    assert_eq!(second.code, 0, "{}", second.stderr);
    let name = second.stdout_text().trim_end().to_string();
    let sessions = terminal.sessions().await;
    for wanted in ["w", name.as_str()] {
        let session = sessions
            .iter()
            .find(|session| session["name"] == wanted)
            .unwrap_or_else(|| panic!("the list holds {wanted}: {sessions:?}"));
        assert_eq!(session["directory"], absolute.as_str(), "{wanted}");
    }
    assert_eq!(
        log.lines_with(SESSION_START).len(),
        2,
        "the log names each start"
    );
}

/// A missing path and a file fail with exit 1 before any session. The
/// list then shows no session, and the log of the Service shows no
/// session start.
///
/// Falsification: skip the folder check of `terminal_folder`. The
/// file `f` then reaches the terminal request. The holder refuses it
/// with another error, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_folder_fails_first() {
    let log = LogSink::install_with(LOG_FILTER);
    let terminal = Terminal::start().await;
    let home = terminal.home();
    std::fs::write(home.join("f"), b"F").expect("write");

    let missing = terminal
        .run(&["file", "terminal", &terminal.remote("nosuch"), "-d"])
        .await;
    assert_eq!(missing.code, 1, "{}", missing.stderr);
    assert!(
        missing.stderr.contains(&format!(
            "{} does not exist on the target point",
            home.join("nosuch").display()
        )),
        "{}",
        missing.stderr
    );

    let file = terminal
        .run(&["file", "terminal", &terminal.remote("f"), "-d"])
        .await;
    assert_eq!(file.code, 1, "{}", file.stderr);
    assert!(
        file.stderr
            .contains(&format!("{} is not a folder", home.join("f").display())),
        "{}",
        file.stderr
    );

    assert!(terminal.sessions().await.is_empty(), "no session exists");
    assert!(
        log.lines_with(SESSION_START).is_empty(),
        "no session started: {:?}",
        log.lines_with(SESSION_START)
    );
}

/// `file terminal` follows a link. A link to a folder starts the
/// session at the absolute path of the link. The shell runs in the
/// folder behind it. A link to a file gives `not_a_folder`, and a broken
/// link gives `not_found`. Both errors name the link, exit 1, and start
/// no session.
///
/// Falsification: let `terminal_folder` take a link as no folder. The
/// link to the folder then fails with `not_a_folder`, and the test goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn follows_a_link() {
    let log = LogSink::install_with(LOG_FILTER);
    let terminal = Terminal::start().await;
    let home = terminal.home();
    let work = home.join("work");
    std::fs::create_dir(&work).expect("mkdir");
    std::fs::write(home.join("f"), b"F").expect("write");
    // The links: a relative link to the folder and an absolute link to
    // the file. Then a link to that first link, and a broken link.
    std::os::unix::fs::symlink("work", home.join("to-work")).expect("link");
    std::os::unix::fs::symlink(home.join("f"), home.join("to-file")).expect("link");
    std::os::unix::fs::symlink("to-work", home.join("to-link")).expect("link");
    std::os::unix::fs::symlink("nosuch", home.join("broken")).expect("link");
    let prefix = terminal.fixture.target_prefix();

    for (name, link) in [("w", "to-work"), ("l", "to-link")] {
        let started = terminal
            .run(&[
                "file",
                "terminal",
                &terminal.remote(link),
                "-d",
                "--name",
                name,
            ])
            .await;
        assert_eq!(started.code, 0, "{link}: {}", started.stderr);
        let ran = terminal
            .run(&["terminal", "exec", &prefix, "--session", name, "--", "pwd"])
            .await;
        assert_eq!(ran.code, 0, "{}", ran.stderr);
        let physical = std::fs::canonicalize(home.join(link)).expect("the link resolves");
        assert_eq!(physical, work.canonicalize().expect("the folder resolves"));
        assert!(
            [
                format!("{}\n", physical.display()),
                format!("{}\n", home.join(link).display())
            ]
            .contains(&ran.stdout_text()),
            "the shell runs in the folder: {}",
            ran.stdout_text()
        );
    }
    let sessions = terminal.sessions().await;
    for (name, link) in [("w", "to-work"), ("l", "to-link")] {
        let session = sessions
            .iter()
            .find(|session| session["name"] == name)
            .unwrap_or_else(|| panic!("the list holds {name}: {sessions:?}"));
        let named = home.join(link).display().to_string();
        assert_eq!(session["directory"], named.as_str(), "the path as named");
    }

    let to_file = terminal
        .run(&["file", "terminal", &terminal.remote("to-file"), "-d"])
        .await;
    assert_eq!(to_file.code, 1, "{}", to_file.stderr);
    assert_eq!(
        to_file.stderr.lines().collect::<Vec<_>>(),
        vec![format!(
            "error: {} is not a folder",
            home.join("to-file").display()
        )]
    );
    let broken = terminal
        .run(&["file", "terminal", &terminal.remote("broken"), "-d"])
        .await;
    assert_eq!(broken.code, 1, "{}", broken.stderr);
    assert_eq!(
        broken.stderr.lines().collect::<Vec<_>>(),
        vec![format!(
            "error: {} does not exist on the target point",
            home.join("broken").display()
        )]
    );
    assert_eq!(terminal.sessions().await.len(), 2, "no third session");
    assert_eq!(
        log.lines_with(SESSION_START).len(),
        2,
        "the refusals start no session"
    );
}
