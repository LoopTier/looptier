//! Command-line tests of `lptr terminal exec` without a session.
//!
//! One Target and one Controller run inside the test process, over the
//! loopback address. The Target starts its session holder from the `lptr`
//! binary of this build. The holder runs each command in an ephemeral
//! terminal session. The guard of the fixture ends the holder at the end
//! of the case. No case advertises or browses on the local network.

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::holders::{alive, children_of, holder_pids, send_signal, wait_until};
use common::services::{Fixture, Guard, Output, wait_for_output};
use lptr::i18n::Catalog;

/// The bound of the end of a child after Ctrl-C or a lost Session.
const END_BOUND: Duration = Duration::from_secs(5);

/// Read the English catalog.
fn english() -> Catalog {
    Catalog::load(&["en".parse().expect("a valid language tag")])
}

/// A text with each run of spaces as one space.
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Run one `terminal` command of the Controller against the Target.
async fn terminal(fixture: &Fixture, arguments: &[&str]) -> Output {
    let prefix = fixture.target_prefix();
    let mut all = vec!["terminal", arguments[0], prefix.as_str()];
    all.extend_from_slice(&arguments[1..]);
    fixture.controller_run(0, &all).await
}

/// Start one `terminal exec` of the Controller and keep it running.
fn start_exec(fixture: &Fixture, command: &str) -> Guard {
    fixture.start_exec(0, &["--", command])
}

/// The rows of `process list --json` on the Target.
async fn process_rows(fixture: &Fixture) -> Vec<serde_json::Value> {
    let listed = fixture.target_run(&["process", "list", "--json"]).await;
    assert_eq!(listed.code, 0, "the list must pass: {}", listed.stderr);
    let json: serde_json::Value =
        serde_json::from_slice(&listed.stdout).expect("the list must be JSON");
    json["processes"]
        .as_array()
        .expect("the list holds processes")
        .clone()
}

/// The sessions of `terminal list --json` on the Controller.
async fn listed_sessions(fixture: &Fixture) -> Vec<serde_json::Value> {
    let listed = terminal(fixture, &["list", "--json"]).await;
    assert_eq!(listed.code, 0, "the list must pass: {}", listed.stderr);
    let json: serde_json::Value =
        serde_json::from_slice(&listed.stdout).expect("the list must be JSON");
    json["sessions"]
        .as_array()
        .expect("the list holds sessions")
        .clone()
}

/// Wait until a file holds a process ID, and read it.
fn wait_pid(path: &Path) -> i32 {
    let mut pid = None;
    assert!(
        wait_until(Duration::from_secs(20), || {
            pid = std::fs::read_to_string(path)
                .ok()
                .and_then(|text| text.trim().parse::<i32>().ok());
            pid.is_some()
        }),
        "the child must write its PID"
    );
    pid.unwrap_or_default()
}

/// Check that nothing of a command remains on the Target.
///
/// `terminal list` shows no session, and `process list` shows no row.
/// `ps` shows no process of the child. Its PID is gone, and the holder
/// has no child process.
async fn assert_nothing_remains(fixture: &Fixture, pid: Option<i32>, step: &str) {
    assert!(
        listed_sessions(fixture).await.is_empty(),
        "{step}: terminal list shows no session"
    );
    let text = terminal(fixture, &["list"]).await;
    assert_eq!(text.code, 0, "{step}: {}", text.stderr);
    assert!(
        squash(&text.stdout_text()).contains(&squash(&english().get("msg-terminal-list-empty"))),
        "{step}: the text list prints the empty line: {}",
        text.stdout_text()
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut rows = process_rows(fixture).await;
    while !rows.is_empty() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
        rows = process_rows(fixture).await;
    }
    assert!(
        rows.is_empty(),
        "{step}: process list shows no row: {rows:?}"
    );
    if let Some(pid) = pid {
        assert!(!alive(pid), "{step}: ps shows no process of the child");
    }
    let holders = holder_pids(fixture.target.dir());
    assert_eq!(holders.len(), 1, "{step}: one holder runs");
    assert!(
        wait_until(Duration::from_secs(5), || children_of(holders[0])
            .is_empty()),
        "{step}: ps shows no child of the holder: {:?}",
        children_of(holders[0])
    );
}

/// Poll a running command line for its exit code, with a bound.
fn wait_code(guard: &mut Guard, bound: Duration) -> Option<i32> {
    let deadline = Instant::now() + bound;
    loop {
        if let Some(code) = guard.try_code() {
            return Some(code);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// An exec without a session leaves nothing behind.
///
/// `terminal exec -- echo hi; exit 3` prints `hi` and exits with 3. After
/// it, `terminal list`, `process list`, and `ps` show nothing of it. The
/// child runs in the login form. `HOME` is the home of the user, and no
/// `TERM` of a pane reaches it. `--async` without `--session` is a usage
/// error, exit code 2, and nothing starts.
///
/// A long child then runs. `process list` shows its row, and the row and
/// `process show` name no session: the ephemeral session is hidden.
/// `terminal list` shows no session. The child ID as a session selector
/// reaches nothing: `terminal show`, `terminal stop`, and `terminal exec
/// --session` with it give `session_not_found`. Ctrl-C
/// exits with 130, the child ends within five seconds, and nothing
/// remains. A second long child loses its Session: the Controller drops
/// the row of its Session table. The command line reports the lost
/// Session with exit code 1. The child ends within five seconds, and
/// nothing remains.
///
/// Falsification: let `SessionTable::child_ended` keep the ephemeral
/// session of a child. The row of the ended child then stays in
/// `process list`, and the first check of what remains goes RED. Let
/// `child_entry` of the mirror name the session of every child: the
/// session assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nothing_remains() {
    let fixture = Fixture::start(1).await;
    let cat = english();
    let work = tempfile::TempDir::new().expect("the work directory must exist");

    let ran = terminal(&fixture, &["exec", "--", "echo", "hi;", "exit", "3"]).await;
    assert_eq!(ran.stdout_text(), "hi\n", "the output: {}", ran.stderr);
    assert_eq!(ran.code, 3, "the code of the command");
    assert_nothing_remains(&fixture, None, "after the exit").await;

    let env = terminal(
        &fixture,
        &[
            "exec",
            "--",
            "printf",
            "'%s|%s'",
            "\"$HOME\"",
            "\"${TERM:-none}\"",
        ],
    )
    .await;
    assert_eq!(env.code, 0, "{}", env.stderr);
    let home = std::env::var("HOME").unwrap_or_default();
    let text = env.stdout_text();
    let (seen_home, seen_term) = text.split_once('|').expect("two fields");
    assert_eq!(seen_home, home, "the login form: the home of the user");
    assert_ne!(
        seen_term,
        lptr_cap_terminal::holder::pty::PANE_TERM,
        "the login form: no pane TERM"
    );

    let lone = terminal(&fixture, &["exec", "--async", "--", "true"]).await;
    assert_eq!(lone.code, 2, "a usage error: {}", lone.stderr);
    assert_nothing_remains(&fixture, None, "after the usage error").await;

    let pid_file = work.path().join("long.pid");
    let _pids = common::holders::PidFileGuard(vec![pid_file.clone()]);
    let mut running = start_exec(
        &fixture,
        &format!("echo $$ > {}; exec sleep 600", pid_file.display()),
    );
    let pid = wait_pid(&pid_file);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut rows = process_rows(&fixture).await;
    while rows.is_empty() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
        rows = process_rows(&fixture).await;
    }
    assert_eq!(rows.len(), 1, "one row for the running child: {rows:?}");
    assert_eq!(rows[0]["pid"], pid, "the row names the child");
    assert!(
        rows[0]["session"].is_null(),
        "the row names no session: the ephemeral session is hidden"
    );
    let child_id = rows[0]["id"]
        .as_str()
        .expect("the row has an ID")
        .to_string();
    let shown = fixture
        .target_run(&["process", "show", &child_id, "--json"])
        .await;
    assert_eq!(shown.code, 0, "{}", shown.stderr);
    let shown: serde_json::Value =
        serde_json::from_slice(&shown.stdout).expect("the show must be JSON");
    assert!(
        shown.get("session").is_none(),
        "the show names no session: {shown}"
    );
    assert!(
        listed_sessions(&fixture).await.is_empty(),
        "terminal list shows no ephemeral session"
    );
    // A Controller that names the child ID as a session reaches nothing.
    let selector = format!("${child_id}");
    for arguments in [
        vec!["show", selector.as_str()],
        vec!["stop", selector.as_str()],
        vec!["exec", "--session", selector.as_str(), "--", "true"],
    ] {
        let refused = terminal(&fixture, &arguments).await;
        assert_eq!(refused.code, 1, "{arguments:?}: {}", refused.stderr);
        assert!(
            squash(&refused.stderr).contains(&squash(&cat.get("error-session-not-found"))),
            "{arguments:?}: {}",
            refused.stderr
        );
    }
    assert!(alive(pid), "the child runs on");

    send_signal(running.pid().expect("the command runs"), libc::SIGINT);
    let asked = Instant::now();
    assert_eq!(
        wait_code(&mut running, Duration::from_secs(2)),
        Some(130),
        "Ctrl-C exits with 130"
    );
    assert!(
        wait_until(END_BOUND, || !alive(pid)),
        "Ctrl-C ends the child within five seconds"
    );
    assert!(asked.elapsed() <= END_BOUND + Duration::from_secs(1));
    assert_nothing_remains(&fixture, Some(pid), "after Ctrl-C").await;

    let lost_file = work.path().join("lost.pid");
    let _lost_pids = common::holders::PidFileGuard(vec![lost_file.clone()]);
    let lost = start_exec(
        &fixture,
        &format!("echo $$ > {}; exec sleep 600", lost_file.display()),
    );
    let lost_pid = wait_pid(&lost_file);
    {
        let daemon = fixture.controllers[0].daemon();
        let mut table = daemon.sessions().lock().expect("the table lock must hold");
        *table = lptr_secure::session::SessionTable::new(daemon.identity().device_id().clone());
    }
    let asked = Instant::now();
    let output = wait_for_output(lost).await;
    assert_eq!(output.code, 1, "a lost Session: {}", output.stderr);
    assert!(
        squash(&output.stderr).contains(&squash(&cat.get("error-session-lost"))),
        "{}",
        output.stderr
    );
    assert!(
        wait_until(END_BOUND, || !alive(lost_pid)),
        "a lost Session ends the child within five seconds"
    );
    assert!(asked.elapsed() <= END_BOUND + Duration::from_secs(2));
    assert_nothing_remains(&fixture, Some(lost_pid), "after the lost Session").await;
}
