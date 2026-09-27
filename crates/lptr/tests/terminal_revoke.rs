//! Command-line tests of a revoke and a removal of an attached
//! Controller.
//!
//! One Target and two Controllers run inside the test process, over the
//! loopback address. The Target starts its session holder from the `lptr`
//! binary of this build. A guard ends that holder at the end of each case.
//! No case advertises or browses on the local network.

mod common;

use std::path::Path;
use std::time::{Duration, Instant};

use common::holders::{HolderGuard, PidFileGuard, alive};
use common::pty::{PTY_BOUND, PtyClient};
use common::services::{Fixture, Guard, Output, WAIT_BOUND, controller_name, wait_for_output};
use lptr::i18n::Catalog;

/// The bound of a revoke and a removal on an attachment, as the spec
/// states it.
const CLOSE_BOUND: Duration = Duration::from_secs(5);

/// Read the English catalog.
fn english() -> Catalog {
    Catalog::load(&["en".parse().expect("a valid language tag")])
}

/// A text with each run of spaces as one space.
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The prefix of one Controller for a command of the Target.
fn prefix_of(fixture: &Fixture, controller: usize) -> String {
    fixture.controllers[controller].device_id().full()[..12].to_string()
}

/// Type a line that prints a marker, and wait until the screen shows it.
///
/// The marker comes from the arithmetic of the shell, so the echo of the
/// typed line never holds it.
fn wait_marker(client: &mut PtyClient, tag: &str) {
    client.type_bytes(format!("echo {tag}-$((6*7))\r").as_bytes());
    assert!(
        client.wait_text(&format!("{tag}-42"), PTY_BOUND),
        "the shell must answer: {}",
        client.screen_text()
    );
}

/// Start the session `keep` of `/bin/sh` from Controller 0 and enter it.
///
/// The shell prints the marker `mark-42`. A later attach shows it.
fn new_keep_session(fixture: &Fixture) -> PtyClient {
    let prefix = fixture.target_prefix();
    let mut client = PtyClient::spawn(
        fixture.controllers[0].dir(),
        &[
            "terminal", "new", &prefix, "--name", "keep", "--shell", "/bin/sh",
        ],
        &[],
        80,
        24,
    );
    wait_marker(&mut client, "ready");
    wait_marker(&mut client, "mark");
    client
}

/// Run one `terminal` command of a Controller against the Target.
async fn terminal(fixture: &Fixture, controller: usize, arguments: &[&str]) -> Output {
    let prefix = fixture.target_prefix();
    let mut all = vec!["terminal", arguments[0], prefix.as_str()];
    all.extend_from_slice(&arguments[1..]);
    fixture.controller_run(controller, &all).await
}

/// Start one command of the owner on the Target, without a wait.
fn start_target_command(fixture: &Fixture, arguments: &[&str]) -> Guard {
    let mut command = Fixture::command(fixture.target.dir(), "C");
    command.args(arguments);
    Guard::new(command.spawn().expect("the lptr binary must start"))
}

/// Wait until the Service of one Controller holds no Session with the
/// Target.
///
/// The next command of that Controller then dials a new Session.
async fn wait_no_session(fixture: &Fixture, controller: usize) {
    let target = fixture.target.device_id();
    let daemon = fixture.controllers[controller].daemon();
    let deadline = Instant::now() + WAIT_BOUND;
    while daemon
        .sessions()
        .lock()
        .expect("the session table lock must hold")
        .get(&target)
        .is_some()
    {
        assert!(
            Instant::now() < deadline,
            "the Session of the Controller must end"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Wait until a file holds a process ID and return it.
async fn wait_for_pid(path: &Path) -> i32 {
    let deadline = Instant::now() + WAIT_BOUND;
    loop {
        if let Some(pid) = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| text.trim().parse::<i32>().ok())
        {
            return pid;
        }
        assert!(Instant::now() < deadline, "the command must write its PID");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Check that the session `keep` stays after the loss of its client.
///
/// Controller 1 lists the session: it runs, no client is attached, and
/// its creator is Controller 0. Its shell still runs. The answer is the
/// shell PID.
async fn assert_session_stays(fixture: &Fixture) -> i32 {
    let listed = terminal(fixture, 1, &["list", "--json"]).await;
    assert_eq!(listed.code, 0, "the list must pass: {}", listed.stderr);
    let list: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("the list is JSON");
    let sessions = list["sessions"]
        .as_array()
        .expect("the list holds sessions");
    assert_eq!(sessions.len(), 1, "the session stays: {list}");
    let keep = &sessions[0];
    assert_eq!(keep["name"], "keep");
    assert_eq!(keep["state"], "running", "the session still runs: {keep}");
    assert_eq!(keep["attached"], 0, "no client stays attached: {keep}");
    assert_eq!(
        keep["creator"]["short_id"],
        fixture.controllers[0].short_id(),
        "the creator is Controller 0"
    );
    assert_eq!(keep["creator"]["name"], controller_name(0));
    let shell = keep["shell_pid"]
        .as_i64()
        .and_then(|pid| i32::try_from(pid).ok())
        .expect("the row holds the shell PID");
    assert!(alive(shell), "the shell of the session still runs");
    shell
}

/// Controller 1 enters the session of Controller 0.
///
/// The screen shows the marker of Controller 0 from the grid of the
/// holder, with no new command. Controller 1 then types into the shell
/// and detaches with the exit code 0.
fn assert_other_enters(fixture: &Fixture) {
    let prefix = fixture.target_prefix();
    let mut other = PtyClient::spawn(
        fixture.controllers[1].dir(),
        &["terminal", "attach", &prefix, "keep"],
        &[],
        80,
        24,
    );
    assert!(
        other.wait_text("mark-42", PTY_BOUND),
        "Controller 1 sees the shell of Controller 0: {}",
        other.screen_text()
    );
    wait_marker(&mut other, "other");
    other.type_bytes(b"\x1cd");
    assert_eq!(
        other.wait_exit(PTY_BOUND).and_then(|status| status.code()),
        Some(0),
        "Controller 1 detaches"
    );
}

/// Check the end of the attachment of Controller 0.
///
/// The client reports the lost Session and exits with code 1 within the
/// bound of the spec. The answer is the time of that end after `asked`.
fn assert_attachment_ends(client: &mut PtyClient, asked: Instant, cat: &Catalog) -> Duration {
    let status = client
        .wait_exit(CLOSE_BOUND + Duration::from_secs(5))
        .expect("the attachment must end");
    let took = asked.elapsed();
    assert!(
        took < CLOSE_BOUND,
        "the attachment must end within {CLOSE_BOUND:?}: {took:?}"
    );
    assert_eq!(status.code(), Some(1), "the lost Session exits with 1");
    assert!(
        squash(&client.screen_text()).contains(&squash(&cat.get("error-session-lost"))),
        "the client reports the lost Session: {}",
        client.screen_text()
    );
    took
}

/// A revoke closes the attachments of the Controller only.
///
/// Controller 0 creates the session `keep` and stays attached. Its shell
/// prints `mark-42`. Controller 0 also runs one command without a session
/// that keeps SIGTERM. The revoke therefore waits about five seconds: the
/// flow of that command carries its end first. The owner then revokes Controller 0. The
/// Target keeps the record, because it controls Controller 0 as well.
///
/// The attachment ends within one second, well before the revoke ends.
/// The client reports the lost Session and exits with code 1. The revoke
/// ends after the grace of the command. The session stays: it runs with
/// no client, its creator is Controller 0, and its shell runs. Controller
/// 0 then gets `no_grant` for `terminal list` and for `terminal attach`.
/// Controller 1 lists the session, enters it, and sees `mark-42`.
///
/// Controller 0 also starts two exec children in `keep`: an asynchronous
/// one and a synchronous one. The synchronous child ends within five
/// seconds of the revoke. The asynchronous child runs on after the revoke.
/// Controller 1 reads its handle once: the output and the code. A second
/// read of Controller 1 gives `result_not_found`. The report of the revoke
/// counts two ended processes: the synchronous child in `keep` and the
/// command without a session.
///
/// Falsification: drop the `close_flows_of` call of
/// `revoke_grant_by_prefix` (`lptr-daemon/src/session_lifecycle.rs`). The
/// attachment then ends only with the Session, after the grace of the
/// command, and the one-second assertion goes RED. Let `watch_controller`
/// of the holder ask for no end. The synchronous child then runs on, and
/// its assertion goes RED. Let the relay mark the child of a named session
/// only (the `ExecStarted` arm of `TerminalService::relay`). The report
/// then counts one process, and the count assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_keeps_sessions() {
    let fixture = Fixture::start(2).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    // The Target controls Controller 0 too, so the revoke keeps the
    // record, and a later request meets the stream gate.
    fixture
        .target
        .seed_record(&fixture.controllers[0], true, true, &controller_name(0));
    let mut attached = new_keep_session(&fixture);

    let work = tempfile::TempDir::new().expect("the work directory must exist");
    // Controller 0 starts an asynchronous child and a synchronous one in
    // its session.
    let queued = terminal(
        &fixture,
        0,
        &[
            "exec",
            "--session",
            "keep",
            "--async",
            "--",
            "sleep 12; echo kept; exit 6",
        ],
    )
    .await;
    assert_eq!(queued.stdout_text(), "keep:1\n", "{}", queued.stderr);
    let sync_file = work.path().join("sync.pid");
    let sync_command = format!("echo $$ > {}; exec sleep 600", sync_file.display());
    let sync_child = fixture.start_exec(0, &["--session", "keep", "--", &sync_command]);
    let sync_pid = wait_for_pid(&sync_file).await;
    let shown = terminal(&fixture, 0, &["show", "keep", "--json"]).await;
    assert_eq!(shown.code, 0, "{}", shown.stderr);
    let shown: serde_json::Value =
        serde_json::from_slice(&shown.stdout).expect("the show must be JSON");
    let async_pid = shown["children"]
        .as_array()
        .and_then(|children| children.iter().find(|child| child["handle"] == "keep:1"))
        .and_then(|child| child["pid"].as_i64())
        .and_then(|pid| i32::try_from(pid).ok())
        .expect("the show lists the asynchronous child");

    let pid_file = work.path().join("trapped.pid");
    let _pids = PidFileGuard(vec![pid_file.clone(), sync_file.clone()]);
    let command = format!(
        "trap '' TERM; echo $$ > {}; exec sleep 600",
        pid_file.display()
    );
    let trapped = fixture.start_exec(0, &["--", &command]);
    let trapped_pid = wait_for_pid(&pid_file).await;
    // The session, the two children in it, and the command.
    fixture.wait_entries(4).await;

    let asked = Instant::now();
    let revoke = start_target_command(&fixture, &["grant", "revoke", &prefix_of(&fixture, 0)]);
    let attachment_took = assert_attachment_ends(&mut attached, asked, &cat);
    let sync_deadline = asked + CLOSE_BOUND;
    while alive(sync_pid) && Instant::now() < sync_deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !alive(sync_pid),
        "the synchronous child ends within five seconds"
    );
    drop(sync_child);
    let revoked = wait_for_output(revoke).await;
    assert!(alive(async_pid), "the asynchronous child runs on");
    let revoke_took = asked.elapsed();
    assert_eq!(revoked.code, 0, "the revoke must pass: {}", revoked.stderr);
    assert_eq!(
        ended_processes(&cat, &revoked),
        Some(2),
        "the revoke ends the two synchronous children: {}",
        revoked.stdout_text()
    );
    assert!(
        attachment_took < Duration::from_secs(1),
        "the attachment ends at once: {attachment_took:?}"
    );
    assert!(
        revoke_took >= Duration::from_secs(4),
        "the revoke waits for the command that keeps SIGTERM: {revoke_took:?}"
    );
    drop(trapped);
    // The session and its asynchronous child stay.
    fixture.wait_entries(2).await;
    assert!(!alive(trapped_pid), "the command without a session ends");

    assert_session_stays(&fixture).await;
    let record = fixture
        .target
        .daemon()
        .trust_store()
        .lock()
        .expect("the trust store lock must hold")
        .get(&fixture.controllers[0].device_id())
        .cloned()
        .expect("the record of Controller 0 stays");
    assert!(record.control_grant.is_none(), "the grant is gone");

    wait_no_session(&fixture, 0).await;
    let no_grant = cat.get("error-no-grant");
    let listed = terminal(&fixture, 0, &["list"]).await;
    assert_eq!(listed.code, 1, "the list of Controller 0 exits with 1");
    assert!(
        squash(&listed.stderr).contains(&squash(&no_grant)),
        "the list of Controller 0 gets no_grant: {}",
        listed.stderr
    );
    let prefix = fixture.target_prefix();
    let mut refused = PtyClient::spawn(
        fixture.controllers[0].dir(),
        &["terminal", "attach", &prefix, "keep"],
        &[],
        80,
        24,
    );
    assert_eq!(
        refused
            .wait_exit(PTY_BOUND)
            .and_then(|status| status.code()),
        Some(1),
        "the attach of Controller 0 exits with 1"
    );
    assert!(
        squash(&refused.screen_text()).contains(&squash(&no_grant)),
        "the attach of Controller 0 gets no_grant: {}",
        refused.screen_text()
    );

    assert_other_enters(&fixture);
    assert_session_stays(&fixture).await;

    let read = terminal(&fixture, 1, &["result", "keep:1"]).await;
    assert_eq!(
        read.code, 6,
        "Controller 1 reads the handle: {}",
        read.stderr
    );
    assert_eq!(read.stdout_text(), "kept\n");
    let again = terminal(&fixture, 1, &["result", "keep:1"]).await;
    assert_eq!(again.code, 1, "the handle is read once");
    assert!(
        squash(&again.stderr).contains(&squash(&cat.get("error-result-not-found"))),
        "{}",
        again.stderr
    );
}

/// `point remove` of an attached Controller closes its attachment, and
/// the session stays.
///
/// Controller 0 creates the session `keep` and stays attached. Its shell
/// prints `mark-42`. The owner removes Controller 0. The attachment ends
/// within five seconds: the client reports the lost Session and exits
/// with code 1. The record of Controller 0 is gone. The session stays: it
/// runs with no client, its creator is Controller 0, and its shell runs.
/// A later list of Controller 0 meets the refusal of the handshake.
/// Controller 1 lists the session, enters it, and sees `mark-42`.
///
/// Falsification: let a closed flow stop the session of its request (the
/// close branch of `TerminalService::serve`). The session then ends with
/// the removal, and the list assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn point_remove_keeps_sessions() {
    let fixture = Fixture::start(2).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let mut attached = new_keep_session(&fixture);

    let asked = Instant::now();
    let removed = fixture
        .target_run(&["point", "remove", &prefix_of(&fixture, 0)])
        .await;
    assert_eq!(removed.code, 0, "the removal must pass: {}", removed.stderr);
    assert_attachment_ends(&mut attached, asked, &cat);
    assert!(
        fixture
            .target
            .daemon()
            .trust_store()
            .lock()
            .expect("the trust store lock must hold")
            .get(&fixture.controllers[0].device_id())
            .is_none(),
        "the record of Controller 0 is gone"
    );

    assert_session_stays(&fixture).await;
    wait_no_session(&fixture, 0).await;
    let listed = terminal(&fixture, 0, &["list"]).await;
    assert_eq!(listed.code, 1, "the list of Controller 0 exits with 1");
    assert!(
        squash(&listed.stderr).contains(&squash(&cat.get("error-peer-rejected"))),
        "the handshake refuses Controller 0: {}",
        listed.stderr
    );

    assert_other_enters(&fixture);
    assert_session_stays(&fixture).await;
}

/// Read the process count of `grant show --json` for one Controller.
async fn shown_processes(fixture: &Fixture, controller: usize) -> u64 {
    let shown = fixture
        .target_run(&["grant", "show", &prefix_of(fixture, controller), "--json"])
        .await;
    assert_eq!(shown.code, 0, "the show must pass: {}", shown.stderr);
    let json: serde_json::Value =
        serde_json::from_slice(&shown.stdout).expect("the show must be JSON");
    json["processes"]
        .as_u64()
        .expect("the show holds the process count")
}

/// Read `grant show` of one Controller until it counts `count` processes.
///
/// The answer is the last count. The wait ends at the close bound.
async fn wait_shown_processes(fixture: &Fixture, controller: usize, count: u64) -> u64 {
    let deadline = Instant::now() + CLOSE_BOUND;
    loop {
        let shown = shown_processes(fixture, controller).await;
        if shown == count || Instant::now() >= deadline {
            return shown;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Read the count of ended processes in the report of `grant revoke`.
///
/// The second line of the report holds the closed Sessions and the ended
/// processes. The answer is `None` for any other line.
fn ended_processes(cat: &Catalog, revoked: &Output) -> Option<u64> {
    let lines = revoked.lines();
    let line = lines.get(1)?;
    (0..8u64)
        .flat_map(|sessions| (0..8u64).map(move |processes| (sessions, processes)))
        .find(|(sessions, processes)| *line == cat.msg_grant_revoke_counts(*sessions, *processes))
        .map(|(_, processes)| processes)
}

/// The process counts of a grant hold the synchronous exec children of
/// that Controller only.
///
/// Controller 0 creates the session `keep` and stays attached. It starts
/// an asynchronous child in `keep`. `grant show` of Controller 0 counts no
/// process. Controller 1 then runs a synchronous child in the session of
/// Controller 0. `grant show` of Controller 1 counts one process. The
/// count of Controller 0 stays zero: a child of another Controller never
/// counts for it.
///
/// A revoke of Controller 0 reports no ended process. Its asynchronous
/// child and the child of Controller 1 run on. A revoke of Controller 1
/// reports one ended process, and its child ends within five seconds.
///
/// Falsification: let `Daemon::process_count` answer zero. The show of
/// Controller 1 goes RED. Let `running_sync_children` count every open
/// flow of the peer. The attachment then counts, and the show of
/// Controller 0 goes RED. Let it count the flows of every peer, and the
/// show of Controller 0 goes RED too. Let the revoke report zero, and the
/// revoke of Controller 1 goes RED. Let the revoke report the closed
/// flows, and the revoke of Controller 0 goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grant_counts_hold_synchronous_children_only() {
    let fixture = Fixture::start(2).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let mut attached = new_keep_session(&fixture);

    let work = tempfile::TempDir::new().expect("the work directory must exist");
    let async_file = work.path().join("async.pid");
    let sync_file = work.path().join("sync.pid");
    let _pids = PidFileGuard(vec![async_file.clone(), sync_file.clone()]);
    let async_command = format!("echo $$ > {}; exec sleep 60", async_file.display());
    let queued = terminal(
        &fixture,
        0,
        &["exec", "--session", "keep", "--async", "--", &async_command],
    )
    .await;
    assert_eq!(queued.stdout_text(), "keep:1\n", "{}", queued.stderr);
    let async_pid = wait_for_pid(&async_file).await;
    // The session and its asynchronous child.
    fixture.wait_entries(2).await;
    assert_eq!(
        shown_processes(&fixture, 0).await,
        0,
        "a session and an asynchronous child count no process"
    );

    let sync_command = format!("echo $$ > {}; exec sleep 600", sync_file.display());
    let sync_child = fixture.start_exec(1, &["--session", "keep", "--", &sync_command]);
    let sync_pid = wait_for_pid(&sync_file).await;
    assert_eq!(
        wait_shown_processes(&fixture, 1, 1).await,
        1,
        "a synchronous child counts one process"
    );
    assert_eq!(
        shown_processes(&fixture, 0).await,
        0,
        "the child of another Controller does not count"
    );

    let first = fixture
        .target_run(&["grant", "revoke", &prefix_of(&fixture, 0)])
        .await;
    assert_eq!(first.code, 0, "the revoke must pass: {}", first.stderr);
    assert_eq!(
        ended_processes(&cat, &first),
        Some(0),
        "a revoke with an asynchronous child alone ends no process: {}",
        first.stdout_text()
    );
    assert!(alive(async_pid), "the asynchronous child runs on");
    assert!(alive(sync_pid), "the child of Controller 1 runs on");
    assert!(
        attached.wait_exit(CLOSE_BOUND).is_some(),
        "the attachment of Controller 0 ends"
    );

    let asked = Instant::now();
    let second = fixture
        .target_run(&["grant", "revoke", &prefix_of(&fixture, 1)])
        .await;
    assert_eq!(second.code, 0, "the revoke must pass: {}", second.stderr);
    assert_eq!(
        ended_processes(&cat, &second),
        Some(1),
        "a revoke during a synchronous child ends one process: {}",
        second.stdout_text()
    );
    while alive(sync_pid) && asked.elapsed() < CLOSE_BOUND {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!alive(sync_pid), "the synchronous child ends");
    drop(sync_child);
    assert!(alive(async_pid), "the asynchronous child runs on");
}
