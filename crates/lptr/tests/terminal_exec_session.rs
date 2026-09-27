//! Command-line tests of `lptr terminal exec --session` and
//! `lptr terminal result`.
//!
//! One Target and one Controller run inside the test process, over the
//! loopback address. The Target starts its session holder from the `lptr`
//! binary of this build. A guard ends that holder at the end of each case.
//! No case advertises or browses on the local network.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::holders::{HolderGuard, alive, send_signal, wait_until};
use common::pty::{PTY_BOUND, PtyClient};
use common::services::{Fixture, Guard, Output, wait_for_output};
use lptr::i18n::Catalog;

/// The bound of the end of a child: SIGTERM, then SIGKILL after 5 s.
const END_BOUND: Duration = Duration::from_secs(6);

/// Read the English catalog.
fn english() -> Catalog {
    Catalog::load(&["en".parse().expect("a valid language tag")])
}

/// Run one `terminal` command of the Controller against the Target.
async fn terminal(fixture: &Fixture, arguments: &[&str]) -> Output {
    let prefix = fixture.target_prefix();
    let mut all = vec!["terminal", arguments[0], prefix.as_str()];
    all.extend_from_slice(&arguments[1..]);
    fixture.controller_run(0, &all).await
}

/// Start one `terminal` command of the Controller and keep it running.
fn start_terminal(fixture: &Fixture, arguments: &[&str]) -> Guard {
    let mut command = Fixture::command(fixture.controllers[0].dir(), "C");
    command
        .arg("terminal")
        .arg(arguments[0])
        .arg(fixture.target_prefix())
        .args(&arguments[1..]);
    Guard::new(command.spawn().expect("the lptr binary must start"))
}

/// Read the JSON answer of a command that passed.
fn json_of(output: &Output) -> serde_json::Value {
    assert_eq!(output.code, 0, "the command must pass: {}", output.stderr);
    serde_json::from_slice(&output.stdout).expect("the output must be JSON")
}

/// The lines of an output as JSON values.
fn json_lines(output: &Output) -> Vec<serde_json::Value> {
    output
        .stdout_text()
        .lines()
        .map(|line| serde_json::from_str(line).expect("each line must be JSON"))
        .collect()
}

/// A text with each run of spaces as one space.
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Create a named session of `/bin/sh` in a directory, without an attach.
async fn new_session(fixture: &Fixture, name: &str, cwd: &Path) {
    let cwd = cwd.display().to_string();
    let started = terminal(
        fixture,
        &[
            "new", "-d", "--name", name, "--shell", "/bin/sh", "--cwd", &cwd,
        ],
    )
    .await;
    assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
}

/// The ID of a session, from the JSON list.
async fn session_id(fixture: &Fixture, name: &str) -> String {
    let list = json_of(&terminal(fixture, &["list", "--json"]).await);
    list["sessions"]
        .as_array()
        .expect("the list holds sessions")
        .iter()
        .find(|session| session["name"] == name)
        .and_then(|session| session["id"].as_str())
        .unwrap_or_else(|| panic!("the list must hold {name}: {list}"))
        .to_string()
}

/// The exec children of a session, from the JSON show.
async fn children(fixture: &Fixture, name: &str) -> Vec<serde_json::Value> {
    let shown = json_of(&terminal(fixture, &["show", name, "--json"]).await);
    shown["children"]
        .as_array()
        .expect("the show holds children")
        .clone()
}

/// A process ID of a JSON field.
fn pid_of(value: &serde_json::Value) -> i32 {
    value
        .as_i64()
        .and_then(|pid| i32::try_from(pid).ok())
        .expect("the field must hold a process ID")
}

/// Attach one interactive client and wait for its shell.
fn attach(fixture: &Fixture, name: &str) -> PtyClient {
    let prefix = fixture.target_prefix();
    let mut client = PtyClient::spawn(
        fixture.controllers[0].dir(),
        &["terminal", "attach", &prefix, name],
        &[],
        120,
        30,
    );
    client.type_bytes(b"echo ready-$((6*7))\r");
    assert!(
        client.wait_text("ready-42", PTY_BOUND),
        "the shell must answer: {}",
        client.screen_text()
    );
    client
}

/// The canonical form of a path, as the kernel reports a directory.
fn canonical(path: &str) -> PathBuf {
    Path::new(path)
        .canonicalize()
        .expect("the path must resolve")
}

/// A command in a named session runs in the directory of the pane shell.
/// It gets the environment that the shell started with.
///
/// The pane shell changes to `/tmp` and exports `X`. A program then reads
/// every byte of the pty in raw mode and logs it. `exec --session` runs
/// `pwd; echo $X; exit 3`: it prints the directory of the shell, an empty
/// `X`, and exits with 3. With `--cwd /` it prints `/`. The selector of
/// the session ID gives the same directory. The program of the pane logs
/// no byte. The session and its program run on.
///
/// A second session starts with `--shell` and a test shell that differs
/// from the login shell. The test shell prints each command that it reads
/// with `-c`, and then runs it with `/bin/sh`. `exec --session` in that
/// session prints that line first: the test shell read the command.
///
/// Falsification: let `Holder::start_child` take the start directory of
/// the session in place of the directory of the pane shell. The first
/// command then prints the start directory, and its assertion goes RED.
/// Let it run the login shell of the holder user in place of the shell of
/// the session. The line of the test shell is then missing, and its
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sync_in_pane_directory() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let start = tempfile::TempDir::new().expect("the directory must exist");
    new_session(&fixture, "s", start.path()).await;
    let mut pane = attach(&fixture, "s");
    let log = start.path().join("pane-input.log");
    pane.type_bytes(b"cd /tmp; export X=1; echo moved-$((6*7))\r");
    assert!(
        pane.wait_text("moved-42", PTY_BOUND),
        "{}",
        pane.screen_text()
    );
    // The program of the pane: raw mode, and a log of every byte of the pty.
    pane.type_bytes(
        format!(
            "stty raw -echo; printf 'reading-%d' $((6*7)); cat > '{}'\r",
            log.display()
        )
        .as_bytes(),
    );
    assert!(
        pane.wait_text("reading-42", PTY_BOUND),
        "{}",
        pane.screen_text()
    );

    let ran = terminal(
        &fixture,
        &[
            "exec",
            "--session",
            "s",
            "--",
            "pwd;",
            "echo",
            "$X;",
            "exit",
            "3",
        ],
    )
    .await;
    assert_eq!(ran.code, 3, "the code of the command: {}", ran.stderr);
    let expected = format!("{}\n\n", canonical("/tmp").display());
    assert_eq!(
        ran.stdout_text(),
        expected,
        "the directory of the pane shell, then an empty X"
    );

    let rooted = terminal(
        &fixture,
        &["exec", "--session", "s", "--cwd", "/", "--", "pwd"],
    )
    .await;
    assert_eq!(rooted.code, 0, "{}", rooted.stderr);
    assert_eq!(rooted.stdout_text(), "/\n", "--cwd names the directory");

    let id = session_id(&fixture, "s").await;
    let selector = format!("${id}");
    let by_id = terminal(&fixture, &["exec", "--session", &selector, "--", "pwd"]).await;
    assert_eq!(by_id.code, 0, "{}", by_id.stderr);
    assert_eq!(
        by_id.stdout_text(),
        format!("{}\n", canonical("/tmp").display())
    );

    // The program of the pane got nothing from the three children.
    std::thread::sleep(Duration::from_millis(300));
    let logged = std::fs::read(&log).expect("the log of the pane program must exist");
    assert!(logged.is_empty(), "the pane program received {logged:?}");
    assert!(pane.running(), "the attach runs on");
    let listed = json_of(&terminal(&fixture, &["list", "--json"]).await);
    assert_eq!(listed["sessions"][0]["name"], "s", "the session stays");
    assert!(children(&fixture, "s").await.is_empty(), "no child stays");

    let stopped = terminal(&fixture, &["stop", "s"]).await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
    drop(pane);

    // The test shell differs from the login shell by its path.
    let test_shell = start.path().join("test-shell");
    std::fs::write(
        &test_shell,
        "#!/bin/sh\nif [ \"$1\" = -c ]; then printf 'test shell read: %s\\n' \"$2\"; fi\nexec /bin/sh \"$@\"\n",
    )
    .expect("the test shell must be written");
    std::fs::set_permissions(&test_shell, std::fs::Permissions::from_mode(0o755))
        .expect("the test shell must be executable");
    let cwd = start.path().display().to_string();
    let shell = test_shell.display().to_string();
    let started = terminal(
        &fixture,
        &["new", "-d", "--name", "t", "--shell", &shell, "--cwd", &cwd],
    )
    .await;
    assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    let read = terminal(
        &fixture,
        &["exec", "--session", "t", "--", "echo", "inside"],
    )
    .await;
    assert_eq!(read.code, 0, "{}", read.stderr);
    assert_eq!(
        read.stdout_text(),
        "test shell read: echo inside\ninside\n",
        "the shell of the session reads the command"
    );
    let stopped = terminal(&fixture, &["stop", "t"]).await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
}

/// Wait until a command of a guard ends, and take its code.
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

/// The asynchronous form gives a handle at once. One read of the handle
/// gives the whole output and the code.
///
/// `--async -- sleep 2; seq -f %.0f 1 3000000; exit 5` prints only `s:1`.
/// The format keeps every number whole. By default the `seq` of macOS
/// prints a large number in the exponent form. The
/// human show lists the child with its handle and the running state. The read
/// waits for the end and prints every number, and it exits with 5. A
/// second read gives `result_not_found`. A second child gets `s:2`. The
/// stop of the session ends that child within the end bound, and its
/// handle gives `result_not_found`. A new session then takes the name `s`.
/// The old handle still gives `result_not_found`, and the next handle
/// number is above the old ones. Ctrl-C during a read exits with 130
/// and changes nothing: a later read gets the result. With `--json` the
/// asynchronous form prints one `queued` line, and a read prints `output`
/// lines and one `exit` line.
///
/// Falsification: let `SessionTable::take_child` leave the child in its
/// session. The second read then gets the result again, and its
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn async_handle_and_result() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let start = tempfile::TempDir::new().expect("the directory must exist");
    new_session(&fixture, "s", start.path()).await;

    let queued = terminal(
        &fixture,
        &[
            "exec",
            "--session",
            "s",
            "--async",
            "--",
            "sleep",
            "2;",
            "seq",
            "-f",
            "%.0f",
            "1",
            "3000000;",
            "exit",
            "5",
        ],
    )
    .await;
    assert_eq!(queued.code, 0, "{}", queued.stderr);
    assert_eq!(queued.stdout_text(), "s:1\n", "only the handle");
    let running = children(&fixture, "s").await;
    assert_eq!(running.len(), 1, "the show lists the child: {running:?}");
    assert_eq!(running[0]["handle"], "s:1");
    assert!(running[0]["code"].is_null(), "the child runs: {running:?}");
    // The human show names the child with its handle and its state.
    let shown = terminal(&fixture, &["show", "s"]).await;
    assert_eq!(shown.code, 0, "{}", shown.stderr);
    let child_id = running[0]["id"].as_str().expect("the child has an ID");
    let child_line = format!(
        "{}: {child_id} s:1 {}",
        cat.get("label-process-id"),
        cat.process_state_word("running")
    );
    assert!(
        shown
            .stdout_text()
            .lines()
            .any(|line| squash(line) == child_line),
        "the show lists the child: {}",
        shown.stdout_text()
    );

    let read = terminal(&fixture, &["result", "s:1"]).await;
    assert_eq!(read.code, 5, "the code of the child: {}", read.stderr);
    let mut expected = String::with_capacity(21_000_000);
    for number in 1..=3_000_000u32 {
        expected.push_str(&number.to_string());
        expected.push('\n');
    }
    assert_eq!(
        read.stdout.len(),
        expected.len(),
        "every byte of the output"
    );
    assert!(read.stdout == expected.as_bytes(), "every number, in order");

    let again = terminal(&fixture, &["result", "s:1"]).await;
    assert_eq!(again.code, 1, "a second read fails");
    assert!(
        squash(&again.stderr).contains(&squash(&cat.get("error-result-not-found"))),
        "{}",
        again.stderr
    );
    assert!(again.stdout.is_empty());

    // Ctrl-C during a read ends the read alone.
    let late = terminal(
        &fixture,
        &[
            "exec",
            "--session",
            "s",
            "--async",
            "--",
            "sleep",
            "4;",
            "echo",
            "late;",
            "exit",
            "4",
        ],
    )
    .await;
    assert_eq!(
        late.stdout_text(),
        "s:2\n",
        "the next number of the session"
    );
    let mut waiting = start_terminal(&fixture, &["result", "s:2"]);
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(waiting.try_code(), None, "the read waits for the child");
    let pid = waiting.pid().expect("the read runs");
    send_signal(pid, libc::SIGINT);
    assert_eq!(
        wait_code(&mut waiting, Duration::from_secs(5)),
        Some(130),
        "Ctrl-C of a read exits with 130"
    );
    let after = terminal(&fixture, &["result", "s:2", "--json"]).await;
    assert_eq!(after.code, 4, "the result stays: {}", after.stderr);
    let lines = json_lines(&after);
    assert_eq!(
        lines,
        vec![
            serde_json::json!({ "type": "output", "fd": 1, "data": "late\n", "encoding": "utf8" }),
            serde_json::json!({ "type": "exit", "code": 4 }),
        ],
        "the JSON lines of a read"
    );

    // The JSON form of the asynchronous start, and the end of a session.
    let json_queued = terminal(
        &fixture,
        &[
            "exec",
            "--session",
            "s",
            "--async",
            "--json",
            "--",
            "sleep",
            "30",
        ],
    )
    .await;
    assert_eq!(json_queued.code, 0, "{}", json_queued.stderr);
    assert_eq!(
        json_lines(&json_queued),
        vec![serde_json::json!({ "type": "queued", "handle": "s:3" })]
    );
    let sleeping = children(&fixture, "s").await;
    let sleeper = sleeping
        .iter()
        .find(|child| child["handle"] == "s:3")
        .map(|child| pid_of(&child["pid"]))
        .expect("the show lists the sleeper");
    assert!(alive(sleeper), "the child runs");
    let stopped = terminal(&fixture, &["stop", "s"]).await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
    assert!(
        wait_until(END_BOUND, || !alive(sleeper)),
        "the end of the session ends the child"
    );
    let gone = terminal(&fixture, &["result", "s:3"]).await;
    assert_eq!(gone.code, 1, "the result went with the session");
    assert!(
        squash(&gone.stderr).contains(&squash(&cat.get("error-result-not-found"))),
        "{}",
        gone.stderr
    );

    // A new session takes the name. The old handle never reaches it, and
    // its numbers go on above the old ones.
    new_session(&fixture, "s", start.path()).await;
    let old = terminal(&fixture, &["result", "s:3"]).await;
    assert_eq!(old.code, 1, "the old handle names no result");
    assert!(
        squash(&old.stderr).contains(&squash(&cat.get("error-result-not-found"))),
        "{}",
        old.stderr
    );
    let renewed = terminal(
        &fixture,
        &["exec", "--session", "s", "--async", "--", "exit", "0"],
    )
    .await;
    assert_eq!(renewed.code, 0, "{}", renewed.stderr);
    let number: u64 = renewed
        .stdout_text()
        .trim_end()
        .strip_prefix("s:")
        .and_then(|number| number.parse().ok())
        .expect("a handle of the session s");
    assert!(number > 3, "the number is above the old ones: {number}");
    let stopped = terminal(&fixture, &["stop", "s"]).await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
}

/// The JSON form of a synchronous command, with bytes that are no UTF-8.
///
/// The command writes `a` on its output and the byte `ff` on its error
/// output, then exits with 2. The JSON lines hold one `output` line per
/// block and one `exit` line. The blocks follow the byte rule of the
/// control client.
/// A command that a signal ends gives an `exit` line with the signal and
/// the code 128 plus the number.
///
/// Falsification: let `output_line` put every block as UTF-8 text. The
/// byte `ff` then stands as a replacement character, and the base64
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn json_lines_follow_the_byte_rule() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let start = tempfile::TempDir::new().expect("the directory must exist");
    new_session(&fixture, "j", start.path()).await;
    let ran = terminal(
        &fixture,
        &[
            "exec",
            "--session",
            "j",
            "--json",
            "--",
            "printf",
            "a;",
            "printf",
            "'\\377'",
            ">&2;",
            "exit",
            "2",
        ],
    )
    .await;
    assert_eq!(ran.code, 2, "{}", ran.stderr);
    let mut lines = json_lines(&ran);
    let exit = lines.pop().expect("an exit line");
    assert_eq!(exit, serde_json::json!({ "type": "exit", "code": 2 }));
    assert!(
        lines.contains(
            &serde_json::json!({ "type": "output", "fd": 1, "data": "a", "encoding": "utf8" })
        ),
        "{lines:?}"
    );
    assert!(
        lines.contains(
            &serde_json::json!({ "type": "output", "fd": 2, "data": "/w==", "encoding": "base64" })
        ),
        "{lines:?}"
    );
    let killed = terminal(
        &fixture,
        &["exec", "--session", "j", "--json", "--", "kill", "-9", "$$"],
    )
    .await;
    assert_eq!(killed.code, 128 + 9, "{}", killed.stderr);
    assert_eq!(
        json_lines(&killed),
        vec![serde_json::json!({ "type": "exit", "signal": 9 })]
    );
    let stopped = terminal(&fixture, &["stop", "j"]).await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
}

/// `--async` without `--session` is a usage error, and a handle of the
/// wrong form too.
///
/// Falsification: drop `requires = "session"` from the `--async` flag. The
/// command then reaches the Service, and the exit code goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn usage_errors_exit_with_two() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let lone = terminal(&fixture, &["exec", "--async", "--", "true"]).await;
    assert_eq!(lone.code, 2, "{}", lone.stderr);
    for handle in ["s", "s:0", "s:x", ":1", "$abc:1", "a.b:1"] {
        let bad = terminal(&fixture, &["result", handle]).await;
        assert_eq!(bad.code, 2, "{handle}: {}", bad.stderr);
    }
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

/// A command that keeps SIGTERM: it logs the signal and runs on.
fn keeps_term(log: &Path, pid: &Path) -> String {
    format!(
        "trap 'echo term >> {}' TERM; echo $$ > {}; while :; do sleep 0.2; done",
        log.display(),
        pid.display()
    )
}

/// The point before the SIGKILL at which the case finds the child alive.
///
/// The SIGKILL comes five seconds after the SIGTERM. A grace of four
/// seconds thus fails the check at this point.
const BEFORE_KILL: Duration = Duration::from_millis(4500);

/// The time of the SIGTERM of a child, from the log of its trap.
///
/// The trap writes the log when the signal comes, so the time of that
/// write marks the SIGTERM. The case reads the time from the file. A late
/// look of the case thus moves no bound. The SIGTERM never comes before
/// `asked`, the time of the ask.
fn term_time(log: &Path, asked: Instant) -> Instant {
    let written = std::fs::metadata(log)
        .and_then(|meta| meta.modified())
        .expect("the log must hold its time");
    let age = std::time::SystemTime::now()
        .duration_since(written)
        .unwrap_or_default();
    Instant::now()
        .checked_sub(age)
        .map_or(asked, |term| term.max(asked))
}

/// Check the group rule on a child that keeps SIGTERM.
///
/// The child logs SIGTERM within two seconds of `asked`. The time of that
/// log marks the SIGTERM. The child still runs 4.5 seconds after it, so
/// no SIGKILL comes before the grace of five seconds. The child is gone
/// within the end bound of six seconds after it.
fn assert_group_rule(log: &Path, pid: i32, asked: Instant) {
    assert!(
        wait_until(Duration::from_secs(2), || {
            std::fs::read_to_string(log).is_ok_and(|text| text.contains("term"))
        }),
        "the child gets SIGTERM first"
    );
    let term = term_time(log, asked);
    std::thread::sleep((term + BEFORE_KILL).saturating_duration_since(Instant::now()));
    let looked = term.elapsed();
    assert!(
        alive(pid),
        "no SIGKILL comes before the grace: the child is gone {looked:?} after SIGTERM"
    );
    let bound = (term + END_BOUND).saturating_duration_since(Instant::now());
    assert!(
        wait_until(bound, || !alive(pid)),
        "SIGKILL ends the child within {END_BOUND:?} of SIGTERM"
    );
}

/// Ctrl-C and a lost Session end a synchronous child by the group rule,
/// and the session stays.
///
/// A synchronous child keeps SIGTERM: it logs the signal and runs on.
/// Ctrl-C of the command line exits with 130 at once. The child logs
/// SIGTERM, still runs 4.5 seconds after it, and SIGKILL ends it within
/// the end bound of six seconds. A second child of the same kind loses its Session: the
/// Controller drops the row of its Session table. The command line
/// reports the lost Session and exits with 1, and the child ends in the
/// same way. The session stays after both.
///
/// Falsification: let the kill arm of `job::run` send no signal. The
/// child then runs on past the end bound, and the SIGKILL assertion goes
/// RED. Set `END_GRACE` (`lptr-cap-terminal/src/spawn.rs`) to four
/// seconds. The child is then gone at 4.5 seconds, and the grace
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ctrl_c_ends_child() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let start = tempfile::TempDir::new().expect("the directory must exist");
    new_session(&fixture, "c", start.path()).await;

    let (log, pid_file) = (
        start.path().join("first.log"),
        start.path().join("first.pid"),
    );
    let _pids = common::holders::PidFileGuard(vec![pid_file.clone()]);
    let command = keeps_term(&log, &pid_file);
    let mut running = start_terminal(&fixture, &["exec", "--session", "c", "--", &command]);
    let pid = wait_pid(&pid_file);
    send_signal(running.pid().expect("the command runs"), libc::SIGINT);
    let asked = Instant::now();
    assert_eq!(
        wait_code(&mut running, Duration::from_secs(2)),
        Some(130),
        "Ctrl-C exits with 130 at once"
    );
    assert_group_rule(&log, pid, asked);

    let (log, lost_pid_file) = (start.path().join("lost.log"), start.path().join("lost.pid"));
    let _lost_pids = common::holders::PidFileGuard(vec![lost_pid_file.clone()]);
    let command = keeps_term(&log, &lost_pid_file);
    let lost = start_terminal(&fixture, &["exec", "--session", "c", "--", &command]);
    let pid = wait_pid(&lost_pid_file);
    {
        let daemon = fixture.controllers[0].daemon();
        let mut table = daemon.sessions().lock().expect("the table lock must hold");
        *table = lptr_secure::session::SessionTable::new(daemon.identity().device_id().clone());
    }
    let asked = Instant::now();
    let output = wait_for_output(lost).await;
    assert_eq!(
        output.code, 1,
        "a lost Session exits with 1: {}",
        output.stderr
    );
    assert!(
        squash(&output.stderr).contains(&squash(&cat.get("error-session-lost"))),
        "{}",
        output.stderr
    );
    assert_group_rule(&log, pid, asked);

    let listed = json_of(&terminal(&fixture, &["list", "--json"]).await);
    assert_eq!(listed["sessions"][0]["name"], "c", "the session stays");
    let stopped = terminal(&fixture, &["stop", "c"]).await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
}
