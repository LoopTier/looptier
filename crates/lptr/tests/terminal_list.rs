//! Command-line tests of `lptr terminal list`, `terminal show`, and
//! `terminal stop`.
//!
//! One Target and two Controllers run inside the test process, over the
//! loopback address. The Target starts its session holder from the `lptr`
//! binary of this build. A guard ends that holder at the end of each case.
//! No case advertises or browses on the local network.

mod common;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::holders::{HolderGuard, PidFileGuard, alive, holder_pids, wait_until};
use common::pty::{PTY_BOUND, PtyClient};
use common::services::{Fixture, Output, controller_name};
use lptr::client::{open_connection, read_server_msg, send_request};
use lptr::i18n::Catalog;
use lptr_cap_terminal::session_msg::{SessionMsg, decode};
use lptr_ipc::{CMD_TERMINAL_ATTACH, ServerMsg, TerminalAttachParams, encode_body};

/// The bound of the stop of a terminal session, as the spec states it.
const STOP_BOUND: Duration = Duration::from_secs(5);

/// The variable that turns [`setsid_child`] into a helper process.
///
/// The value is the file that receives the process ID of the helper.
const SETSID_PID_FILE: &str = "LPTR_TEST_SETSID_PID_FILE";

/// The variable that names the signal log of the helper process.
const SETSID_LOG: &str = "LPTR_TEST_SETSID_LOG";

/// The keys of a list row in the JSON form.
const ROW_KEYS: [&str; 9] = [
    "attached",
    "created_ms",
    "creator",
    "directory",
    "id",
    "name",
    "shell",
    "shell_pid",
    "state",
];

/// Read the English catalog.
fn english() -> Catalog {
    Catalog::load(&["en".parse().expect("a valid language tag")])
}

/// Run one `terminal` command of a Controller against the Target.
async fn terminal(fixture: &Fixture, controller: usize, arguments: &[&str]) -> Output {
    let prefix = fixture.target_prefix();
    let mut all = vec!["terminal", arguments[0], prefix.as_str()];
    all.extend_from_slice(&arguments[1..]);
    fixture.controller_run(controller, &all).await
}

/// Read a JSON answer of a command that passed.
fn json_of(output: &Output) -> serde_json::Value {
    assert_eq!(output.code, 0, "the command must pass: {}", output.stderr);
    serde_json::from_slice(&output.stdout).expect("the output must be JSON")
}

/// The keys of one JSON object.
fn keys(value: &serde_json::Value) -> BTreeSet<String> {
    value
        .as_object()
        .expect("the value must be an object")
        .keys()
        .cloned()
        .collect()
}

/// The session of one name in a JSON list.
fn row<'a>(list: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
    list["sessions"]
        .as_array()
        .expect("the list holds sessions")
        .iter()
        .find(|session| session["name"] == name)
        .unwrap_or_else(|| panic!("the list must hold {name}: {list}"))
}

/// A process ID of a JSON field.
fn pid_of(value: &serde_json::Value) -> i32 {
    value
        .as_i64()
        .and_then(|pid| i32::try_from(pid).ok())
        .expect("the field must hold a process ID")
}

/// A text with each run of spaces as one space.
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Write a shell script for a pane and return its path.
fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("the script must be written");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
        .expect("the script must run");
    path
}

/// Type a line that prints a marker, and wait until the screen shows it.
///
/// The marker comes from the arithmetic of the shell, so the echo of the
/// typed line never holds it.
fn wait_ready(client: &mut PtyClient, tag: &str) {
    client.type_bytes(format!("echo {tag}-$((6*7))\r").as_bytes());
    assert!(
        client.wait_text(&format!("{tag}-42"), PTY_BOUND),
        "the shell must answer: {}",
        client.screen_text()
    );
}

/// Attach one interactive client of a Controller and wait for its shell.
fn attach(fixture: &Fixture, controller: usize, name: &str, tag: &str) -> PtyClient {
    let prefix = fixture.target_prefix();
    let mut client = PtyClient::spawn(
        fixture.controllers[controller].dir(),
        &["terminal", "attach", &prefix, name],
        &[],
        80,
        24,
    );
    wait_ready(&mut client, tag);
    client
}

/// The two halves of one IPC connection of a control client.
type ControlClient = (
    tokio::net::unix::OwnedReadHalf,
    tokio::net::unix::OwnedWriteHalf,
);

/// Attach one control client of a Controller over its IPC socket.
///
/// The command line has no public form of a control client yet. The
/// client sends the attach request of the IPC and reads `attached`. The
/// connection stays open while the answer lives.
async fn attach_control(fixture: &Fixture, controller: usize, name: &str) -> ControlClient {
    let (mut reader, mut writer) = open_connection(fixture.controllers[controller].dir())
        .await
        .expect("the Controller must answer");
    let params = encode_body(&TerminalAttachParams {
        point: fixture.target_prefix(),
        session: name.to_string(),
        cols: None,
        rows: None,
        control: true,
        network: None,
    })
    .expect("the params must encode");
    send_request(&mut writer, CMD_TERMINAL_ATTACH, &params)
        .await
        .expect("the request must go out");
    match read_server_msg(&mut reader)
        .await
        .expect("an answer must come")
    {
        ServerMsg::Update { body } => match decode(&body) {
            Ok(SessionMsg::Attached { name: got, .. }) => assert_eq!(got, name),
            other => panic!("the control attach must pass, got {other:?}"),
        },
        other => panic!("the control attach must pass, got {other:?}"),
    }
    (reader, writer)
}

/// The list and the show name every field, the creator, and the clients.
///
/// Controller 0 starts `alpha` in one directory, and Controller 1 starts
/// `beta` in another. Controller 0 attaches an interactive client to `alpha`,
/// and Controller 1 a control client. The table has the columns NAME, ID,
/// SHELL, DIRECTORY, CREATED, ATTACHED, and STATE. Each row holds the fields
/// of its session. `alpha` has 2 attached clients, and `beta` has none. The
/// JSON rows hold stable keys and name the creator. The show of `alpha` names
/// every field of its row, the creator, and the shell PID. It names both
/// clients with their Controller, their attach time, and their kind. Its JSON
/// adds `clients` and `children` to the keys of a row. After the stop of both
/// sessions the list prints the catalog line and exits with code 0. Its JSON
/// then holds no session.
///
/// Falsification: let the holder count no client in `Registration`
/// (`SessionEntry::join` pushes nothing). The show then lists no client,
/// and the client assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_and_show() {
    let fixture = Fixture::start(2).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let dirs = [
        tempfile::TempDir::new().expect("the directory must exist"),
        tempfile::TempDir::new().expect("the directory must exist"),
    ];
    for (controller, name) in [(0, "alpha"), (1, "beta")] {
        let cwd = dirs[controller].path().display().to_string();
        let started = terminal(
            &fixture,
            controller,
            &[
                "new", "-d", "--name", name, "--shell", "/bin/sh", "--cwd", &cwd,
            ],
        )
        .await;
        assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    }
    let mut interactive = attach(&fixture, 0, "alpha", "joined");
    let control = attach_control(&fixture, 1, "alpha").await;

    let list = json_of(&terminal(&fixture, 0, &["list", "--json"]).await);
    assert_eq!(list["holder"], "running");
    let sessions = list["sessions"]
        .as_array()
        .expect("the list holds sessions");
    assert_eq!(sessions.len(), 2, "two sessions: {list}");
    let wanted: BTreeSet<String> = ROW_KEYS.iter().map(|key| key.to_string()).collect();
    for (index, session) in sessions.iter().enumerate() {
        assert_eq!(keys(session), wanted, "the keys of a row are stable");
        assert_eq!(
            keys(&session["creator"]),
            BTreeSet::from(["name".to_string(), "short_id".to_string()])
        );
        let creator = &fixture.controllers[index];
        assert_eq!(session["creator"]["short_id"], creator.short_id());
        assert_eq!(session["creator"]["name"], controller_name(index));
        assert_eq!(session["shell"], "/bin/sh");
        assert_eq!(
            session["directory"],
            dirs[index].path().display().to_string()
        );
        assert_eq!(session["state"], "running");
        assert!(alive(pid_of(&session["shell_pid"])), "the shell runs");
    }
    let alpha = row(&list, "alpha").clone();
    let beta = row(&list, "beta").clone();
    assert_eq!(
        alpha["attached"], 2,
        "one interactive and one control client"
    );
    assert_eq!(beta["attached"], 0);

    let table = terminal(&fixture, 0, &["list"]).await;
    assert_eq!(table.code, 0, "the list must pass: {}", table.stderr);
    let lines = table.lines();
    assert_eq!(lines.len(), 3, "a header and two rows: {lines:?}");
    let header = [
        "header-peer-name",
        "header-id",
        "header-shell",
        "header-directory",
        "header-created",
        "header-attached",
        "header-state",
    ]
    .map(|key| cat.get(key))
    .join(" ");
    assert_eq!(squash(&lines[0]), header, "the columns of the table");
    for (line, session, attached) in [(&lines[1], &alpha, "2"), (&lines[2], &beta, "0")] {
        let created = session["created_ms"]
            .as_u64()
            .expect("the time is a number");
        let expected = format!(
            "{} {} /bin/sh {} {} {attached} {}",
            session["name"].as_str().unwrap_or_default(),
            session["id"].as_str().unwrap_or_default(),
            session["directory"].as_str().unwrap_or_default(),
            lptr_daemon::format_unix_time(created / 1000),
            cat.process_state_word("running"),
        );
        assert_eq!(squash(line), expected, "the row of a session");
    }

    let shown = terminal(&fixture, 0, &["show", "alpha"]).await;
    assert_eq!(shown.code, 0, "the show must pass: {}", shown.stderr);
    let text = shown.stdout_text();
    let field = |key: &str, value: &str| format!("{}:  {value}", cat.get(key));
    let created = alpha["created_ms"].as_u64().unwrap_or_default();
    for line in [
        field("label-name", "alpha"),
        field("label-session-id", alpha["id"].as_str().unwrap_or_default()),
        field("label-shell", "/bin/sh"),
        field(
            "label-directory",
            alpha["directory"].as_str().unwrap_or_default(),
        ),
        field(
            "label-created",
            &lptr_daemon::format_unix_time(created / 1000),
        ),
        field("label-attached", "2"),
        field("label-state", &cat.process_state_word("running")),
        field("label-pid", &pid_of(&alpha["shell_pid"]).to_string()),
    ] {
        assert!(
            text.lines().any(|shown| shown == line),
            "the show holds {line:?}: {text}"
        );
    }
    let creator = text
        .lines()
        .find(|line| line.starts_with(&format!("{}:", cat.get("label-creator"))))
        .expect("the show names the creator");
    assert_eq!(
        squash(creator),
        squash(&field(
            "label-creator",
            &format!(
                "{} {}",
                fixture.controllers[0].short_id(),
                controller_name(0)
            )
        )),
        "the creator is Controller 0"
    );
    let clients: Vec<String> = text
        .lines()
        .filter(|line| line.starts_with(&format!("{}:", cat.get("label-client"))))
        .map(squash)
        .collect();
    assert_eq!(clients.len(), 2, "one line per client: {text}");

    let detail = json_of(&terminal(&fixture, 0, &["show", "alpha", "--json"]).await);
    let mut shown_keys = wanted.clone();
    shown_keys.insert("clients".to_string());
    shown_keys.insert("children".to_string());
    assert_eq!(keys(&detail), shown_keys, "the keys of a show are stable");
    assert_eq!(detail["id"], alpha["id"]);
    assert_eq!(
        detail["shell_pid"], alpha["shell_pid"],
        "the show names the shell PID"
    );
    assert_eq!(
        detail["creator"], alpha["creator"],
        "the show names the creator"
    );
    assert_eq!(detail["children"], serde_json::json!([]));
    let listed = detail["clients"]
        .as_array()
        .expect("the show lists clients");
    assert_eq!(listed.len(), 2);
    for (client, (index, kind)) in listed.iter().zip([(0, "interactive"), (1, "control")]) {
        assert_eq!(
            keys(client),
            BTreeSet::from(
                ["attached_ms", "client", "kind", "name", "short_id"].map(str::to_string)
            )
        );
        assert_eq!(client["kind"], kind, "each client with its kind");
        assert_eq!(client["short_id"], fixture.controllers[index].short_id());
        assert_eq!(client["name"], controller_name(index));
        let at = client["attached_ms"]
            .as_u64()
            .expect("the time is a number");
        assert!(at >= created, "the attach comes after the start");
        let word = cat.get(if kind == "interactive" {
            "kind-interactive"
        } else {
            "kind-control"
        });
        let line = squash(&field(
            "label-client",
            &format!(
                "{} {} {} {word}",
                fixture.controllers[index].short_id(),
                controller_name(index),
                lptr_daemon::format_unix_time(at / 1000)
            ),
        ));
        assert!(
            clients.contains(&line),
            "the client line {line:?}: {clients:?}"
        );
    }

    for name in ["alpha", "beta"] {
        let stopped = terminal(&fixture, 0, &["stop", name]).await;
        assert_eq!(stopped.code, 0, "the stop must pass: {}", stopped.stderr);
    }
    assert_eq!(
        interactive
            .wait_exit(PTY_BOUND)
            .and_then(|status| status.code()),
        Some(0)
    );
    drop(control);
    let empty = terminal(&fixture, 0, &["list"]).await;
    assert_eq!(empty.code, 0, "an empty list exits with code 0");
    assert_eq!(
        empty.stdout_text().trim(),
        cat.get("msg-terminal-list-empty"),
        "an empty list prints the catalog line"
    );
    let empty = json_of(&terminal(&fixture, 0, &["list", "--json"]).await);
    assert_eq!(empty["sessions"], serde_json::json!([]));
}

/// A session word is a name first. An ID needs the `$` prefix.
///
/// Session `20260925` has a name of 8 hex characters, the form of an ID.
/// Session `other` has an ID of its own. `show 20260925` selects the first
/// session. `show '$<ID of other>'` selects `other`. The bare ID of `other`
/// selects nothing: the not-found line, exit code 1. So do `$20260925`, `$`
/// and a name, and `$` and a word that is no ID. `new --name '$x'` is a
/// usage error, exit code 2, and no session starts. `stop` takes both forms
/// and stops the right session.
///
/// Falsification: let `SessionTable::find_mut` match an ID for a bare word
/// again. The bare ID then selects `other`, and its assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn selector_is_a_name_first() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    for name in ["20260925", "other"] {
        let started = terminal(
            &fixture,
            0,
            &["new", "-d", "--name", name, "--shell", "/bin/sh"],
        )
        .await;
        assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    }
    let list = json_of(&terminal(&fixture, 0, &["list", "--json"]).await);
    let dated = row(&list, "20260925")["id"]
        .as_str()
        .expect("the row holds an ID")
        .to_string();
    let other = row(&list, "other")["id"]
        .as_str()
        .expect("the row holds an ID")
        .to_string();

    let shown = json_of(&terminal(&fixture, 0, &["show", "20260925", "--json"]).await);
    assert_eq!(shown["id"], dated.as_str(), "the name selects its session");
    let by_id = format!("${other}");
    let shown = json_of(&terminal(&fixture, 0, &["show", &by_id, "--json"]).await);
    assert_eq!(shown["name"], "other", "$ and the ID select the session");

    let not_found = cat.get("error-session-not-found");
    let mut unknown = vec![other.clone(), "$xyz".to_string(), "$other".to_string()];
    if dated != "20260925" {
        unknown.push("$20260925".to_string());
    }
    for word in &unknown {
        let output = terminal(&fixture, 0, &["show", word]).await;
        assert_eq!(
            output.code, 1,
            "{word:?} selects nothing: {}",
            output.stderr
        );
        assert!(
            squash(&output.stderr).contains(&squash(&not_found)),
            "{word:?} gives the not-found line: {}",
            output.stderr
        );
    }

    let refused = terminal(&fixture, 0, &["new", "-d", "--name", "$x"]).await;
    assert_eq!(refused.code, 2, "a name with $ first is a usage error");
    let stopped = terminal(&fixture, 0, &["stop", &by_id]).await;
    assert_eq!(stopped.code, 0, "the stop must pass: {}", stopped.stderr);
    let list = json_of(&terminal(&fixture, 0, &["list", "--json"]).await);
    let names: Vec<&str> = list["sessions"]
        .as_array()
        .expect("the list holds sessions")
        .iter()
        .filter_map(|session| session["name"].as_str())
        .collect();
    assert_eq!(names, ["20260925"], "the ID form stopped other alone");
    let stopped = terminal(&fixture, 0, &["stop", "20260925"]).await;
    assert_eq!(stopped.code, 0, "the stop must pass: {}", stopped.stderr);
}

/// Check that `status` on the Target counts every row of `process list`.
///
/// The JSON list holds `expected` rows. The text status names that count,
/// and the JSON status holds it.
async fn assert_status_counts(fixture: &Fixture, cat: &Catalog, expected: usize) {
    let list = json_of(&fixture.target_run(&["process", "list", "--json"]).await);
    let rows = list["processes"]
        .as_array()
        .expect("the list holds processes");
    assert_eq!(rows.len(), expected, "the rows of the list: {list}");
    let status = fixture.target_run(&["status"]).await;
    assert_eq!(status.code, 0, "the status must pass: {}", status.stderr);
    assert!(
        status
            .stdout_text()
            .lines()
            .any(|line| line.trim() == cat.status_processes_line(expected)),
        "the status counts {expected} rows: {}",
        status.stdout_text()
    );
    let status = json_of(&fixture.target_run(&["status", "--json"]).await);
    assert_eq!(
        status["processes"],
        serde_json::json!(expected),
        "the JSON status counts {expected} rows: {status}"
    );
}

/// `status` counts every row of `process list`, also a terminal session.
///
/// A Controller starts one terminal session and one command on the
/// Target. The list of the Target then holds two rows: the session and
/// the command, both of the holder. The text and the JSON status both
/// count 2. After the stop of the session both count 1. After the end
/// of the command both count 0.
///
/// Falsification: let `ProcessRegistry::row_count` count the exec children
/// alone. The count then leaves the session out, and the first check goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_counts_every_listed_row() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let started = terminal(
        &fixture,
        0,
        &["new", "-d", "--name", "counted", "--shell", "/bin/sh"],
    )
    .await;
    assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    let command = fixture.start_exec(0, &["--", "sleep 600"]);
    fixture.wait_entries(2).await;
    assert_status_counts(&fixture, &cat, 2).await;

    let stopped = terminal(&fixture, 0, &["stop", "counted"]).await;
    assert_eq!(stopped.code, 0, "the stop must pass: {}", stopped.stderr);
    assert_status_counts(&fixture, &cat, 1).await;

    fixture.end_commands(vec![command]).await;
    assert_status_counts(&fixture, &cat, 0).await;
}

/// Report whether a signal log holds a SIGTERM line.
fn logged_term(log: &Path) -> bool {
    std::fs::read_to_string(log)
        .unwrap_or_default()
        .contains("TERM")
}

/// Read a process ID from a file, with a bound.
fn read_pid(path: &Path) -> i32 {
    let deadline = Instant::now() + PTY_BOUND;
    loop {
        if let Some(pid) = std::fs::read_to_string(path)
            .ok()
            .and_then(|text| text.trim().parse().ok())
        {
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "{} must name a process",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The session ID of a process.
fn session_of(pid: i32) -> i32 {
    // SAFETY: `getsid` takes one number and touches no memory.
    unsafe { libc::getsid(pid) }
}

/// A stop closes the pty only, as tmux does.
///
/// (a) A normal shell with two clients logs SIGTERM. The stop returns within
/// 5 seconds and names signal 1 or code 0. The close of the pty first wakes
/// the read of the shell with an error, and it then sends SIGHUP. A shell
/// can run between the two steps. It then reads the end of its input and
/// exits with the code of its last command, 0. Both clients print the
/// stopped line and exit with code 0. The shell is gone. (b) A shell that runs `trap '' HUP` runs
/// on: the stop names it as process N, and N runs. (c) A shell that started a
/// child with `setsid` ends by signal 1. The child runs on in its own
/// session. The log of each program holds no SIGTERM, and each end names no
/// SIGKILL: the holder sent neither.
///
/// Falsification: let the close branch of `pane::run` send SIGKILL to
/// the shell before it drops the master end. The stop of (a) then names
/// signal 9, and its assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_closes_the_pty() {
    let fixture = Fixture::start(2).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let work = tempfile::TempDir::new().expect("the work directory must exist");
    let logs = [
        work.path().join("plain.log"),
        work.path().join("deaf.log"),
        work.path().join("child.log"),
    ];
    let term_trap = |log: &Path| format!("trap 'echo TERM $$ >> \"{}\"' TERM", log.display());
    let deaf_ready = work.path().join("deaf.ready");
    let child_pid_file = work.path().join("child.pid");
    // The two programs that outlive the stop end with the case.
    let _left = PidFileGuard(vec![deaf_ready.clone(), child_pid_file.clone()]);
    let deaf = script(
        work.path(),
        "deaf-shell",
        &format!(
            "trap '' HUP\n{}\necho $$ > \"{}\"\nwhile :; do sleep 1; done",
            term_trap(&logs[1]),
            deaf_ready.display()
        ),
    );
    let helper = std::env::current_exe().expect("the test binary must have a path");
    let parent = script(
        work.path(),
        "parent-shell",
        &format!(
            "{SETSID_PID_FILE}='{}' {SETSID_LOG}='{}' '{}' --exact setsid_child \
             --nocapture --test-threads 1 </dev/null >/dev/null 2>&1 &\n\
             while :; do sleep 1; done",
            child_pid_file.display(),
            logs[2].display(),
            helper.display()
        ),
    );
    let deaf_text = deaf.display().to_string();
    let parent_text = parent.display().to_string();
    for (name, shell) in [
        ("plain", "/bin/sh"),
        ("deaf", deaf_text.as_str()),
        ("parent", parent_text.as_str()),
    ] {
        let started = terminal(
            &fixture,
            0,
            &["new", "-d", "--name", name, "--shell", shell],
        )
        .await;
        assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    }
    let mut first = attach(&fixture, 0, "plain", "first");
    first.type_bytes(format!("{}\r", term_trap(&logs[0])).as_bytes());
    wait_ready(&mut first, "trapped");
    let mut second = attach(&fixture, 1, "plain", "second");
    let deaf_pid = read_pid(&deaf_ready);
    let child_pid = read_pid(&child_pid_file);
    let list = json_of(&terminal(&fixture, 0, &["list", "--json"]).await);
    let plain_pid = pid_of(&row(&list, "plain")["shell_pid"]);
    let parent_pid = pid_of(&row(&list, "parent")["shell_pid"]);
    assert_eq!(pid_of(&row(&list, "deaf")["shell_pid"]), deaf_pid);
    assert_eq!(
        session_of(parent_pid),
        parent_pid,
        "the shell leads its session"
    );
    assert_eq!(
        session_of(child_pid),
        child_pid,
        "the child left the session of its shell"
    );

    // Each stop is timed alone. The three run at once, so the wait of (b)
    // holds neither of the others.
    let timed = |arguments: [&'static str; 2], controller: usize| {
        let fixture = &fixture;
        async move {
            let begun = Instant::now();
            let output = terminal(fixture, controller, &arguments).await;
            (output, begun.elapsed())
        }
    };
    let ((plain, plain_took), (deaf, deaf_took), (parent, _)) = tokio::join!(
        timed(["stop", "plain"], 0),
        timed(["stop", "deaf"], 1),
        timed(["stop", "parent"], 0),
    );
    let signal_line = cat.getn1("msg-session-ended-signal", "signal", 1);

    // (a) The normal shell ends within 5 seconds, by signal 1 or by its own
    // exit. The own exit comes when it reads the end of its input first.
    assert_eq!(plain.code, 0, "the stop must pass: {}", plain.stderr);
    assert!(plain_took < STOP_BOUND, "(a) the stop took {plain_took:?}");
    let own_exit = cat.getn1("msg-session-ended-code", "code", 0);
    let ended = plain.stdout_text();
    assert!(
        [signal_line.as_str(), own_exit.as_str()].contains(&ended.trim_end()),
        "(a) names signal 1 or code 0: {ended}"
    );
    let stopped_line = cat.get1("msg-session-stopped", "name", "plain");
    for client in [&mut first, &mut second] {
        let status = client.wait_exit(PTY_BOUND).expect("the client must end");
        assert_eq!(status.code(), Some(0), "(a) the client returns with code 0");
        assert!(
            client.screen_text().contains(&stopped_line),
            "(a) the client prints the stopped line: {}",
            client.screen_text()
        );
    }
    assert!(
        wait_until(PTY_BOUND, || !alive(plain_pid)),
        "(a) the shell is gone"
    );

    // (b) The shell that ignores SIGHUP runs on.
    assert_eq!(deaf.code, 0, "the stop must pass: {}", deaf.stderr);
    assert_eq!(
        deaf.stdout_text().trim_end(),
        cat.get1(
            "msg-session-ended-still-running",
            "pid",
            &deaf_pid.to_string()
        ),
        "(b) names the shell that still runs"
    );
    assert!(alive(deaf_pid), "(b) process N runs");

    // (c) The shell ends, and its child in a session of its own runs on.
    assert_eq!(parent.code, 0, "the stop must pass: {}", parent.stderr);
    assert_eq!(
        parent.stdout_text().trim_end(),
        signal_line,
        "(c) names signal 1"
    );
    assert!(
        wait_until(PTY_BOUND, || !alive(parent_pid)),
        "(c) the shell is gone"
    );
    assert!(alive(child_pid), "(c) the setsid child runs on");

    assert!(deaf_took >= STOP_BOUND, "(b) the stop waits for its shell");
    for log in &logs {
        assert!(
            !logged_term(log),
            "no program got SIGTERM: {}",
            log.display()
        );
    }
    let list = json_of(&terminal(&fixture, 0, &["list", "--json"]).await);
    assert_eq!(
        list["sessions"],
        serde_json::json!([]),
        "every session ended"
    );
}

/// The helper process of case (c) of [`stop_closes_the_pty`].
///
/// Without [`SETSID_PID_FILE`] the test does nothing. With it, the
/// process leaves the session of its shell with `setsid`, writes its
/// process ID, and waits. It writes `TERM` to its log when SIGTERM comes.
/// The wait carries a bound, so a lost case never leaves it behind.
#[test]
fn setsid_child() {
    /// Whether SIGTERM came.
    static TERM: AtomicBool = AtomicBool::new(false);
    /// The handler of SIGTERM: it sets the flag alone.
    extern "C" fn on_term(_: libc::c_int) {
        TERM.store(true, Ordering::SeqCst);
    }
    let Some(pid_file) = std::env::var_os(SETSID_PID_FILE) else {
        return;
    };
    let log = std::env::var_os(SETSID_LOG).expect("the log must be named");
    // SAFETY: `setsid` takes no argument. The shell started this process
    // in the background, so it leads no group, and the call can pass.
    let session = unsafe { libc::setsid() };
    assert!(session > 0, "the helper must lead a new session");
    let handler = on_term as extern "C" fn(libc::c_int);
    // SAFETY: the handler only stores to an atomic, which is safe in a
    // signal handler. The value is the address of that function.
    unsafe { libc::signal(libc::SIGTERM, handler as libc::sighandler_t) };
    std::fs::write(&pid_file, std::process::id().to_string()).expect("the pid must be written");
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        if TERM.swap(false, Ordering::SeqCst) {
            let _ = std::fs::write(&log, "TERM\n");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Run `show`, `stop`, `exec --session`, and `attach` of an unknown name.
/// Check that each prints the not-found line and exits with code 1.
///
/// Each command runs twice: with a name, and with a `$` word of 65
/// characters. The `$` word is longer than a name and is no ID, so the
/// holder finds no session for it.
async fn check_unknown(fixture: &Fixture, line: &str) {
    let long = format!("${}", "f".repeat(65));
    for word in ["nosuch", long.as_str()] {
        let runs: [&[&str]; 4] = [
            &["show", word],
            &["stop", word],
            &["exec", "--session", word, "--", "true"],
            &["exec", "--session", word, "--async", "--", "true"],
        ];
        for arguments in runs {
            let command = arguments.join(" ");
            let output = terminal(fixture, 0, arguments).await;
            assert_eq!(output.code, 1, "{command} of an unknown name exits with 1");
            assert!(
                squash(&output.stderr).contains(&squash(line)),
                "{command} names the cause: {}",
                output.stderr
            );
            assert!(output.stdout.is_empty(), "{command} prints no answer");
        }
        let prefix = fixture.target_prefix();
        // The terminal is wide enough for the whole line, so no row break
        // cuts a word of it.
        let mut attached = PtyClient::spawn(
            fixture.controllers[0].dir(),
            &["terminal", "attach", &prefix, word],
            &[],
            200,
            24,
        );
        let status = attached.wait_exit(PTY_BOUND).expect("the attach must end");
        assert_eq!(status.code(), Some(1), "attach of {word} exits with 1");
        assert!(
            squash(&attached.screen_text()).contains(&squash(line)),
            "attach names the cause: {}",
            attached.screen_text()
        );
    }
}

/// A name that no session holds gives `session_not_found`.
///
/// Without a holder, five commands name an unknown name: `show`, `stop`,
/// `attach`, and `exec --session` with and without `--async`. Each prints
/// the not-found line. Each exits with code 1. None of them starts a holder. With a
/// running session `real`, each gives the same answer, and `real` runs on
/// with its shell. Each command also runs with a `$` word of 65
/// characters, which is no ID and longer than a name.
///
/// Falsification: let `answer_without_holder` answer `holder_unavailable`
/// in place of `session_not_found` when no holder runs. The show without
/// a holder then prints another line, and its assertion goes RED. Let
/// `check_session_selector` bound a `$` word by the name length. The
/// long word then gives a usage error, and its exit assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_session() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let line = cat.get("error-session-not-found");
    check_unknown(&fixture, &line).await;
    assert!(
        holder_pids(fixture.target.dir()).is_empty(),
        "no command starts a holder"
    );

    let started = terminal(
        &fixture,
        0,
        &["new", "-d", "--name", "real", "--shell", "/bin/sh"],
    )
    .await;
    assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    let list = json_of(&terminal(&fixture, 0, &["list", "--json"]).await);
    let shell = pid_of(&row(&list, "real")["shell_pid"]);
    check_unknown(&fixture, &line).await;
    let list = json_of(&terminal(&fixture, 0, &["list", "--json"]).await);
    assert_eq!(
        row(&list, "real")["shell_pid"],
        shell,
        "the session runs on"
    );
    assert!(alive(shell), "no command reached the shell");
}

/// The terminal commands keep to the terminal sessions.
///
/// The Target runs the terminal session `t1` and the Agent session `a1`.
/// `terminal list` and its JSON show `t1` alone. `terminal show a1`,
/// `terminal attach a1`, `terminal exec --session a1`, and `terminal stop
/// a1` give `session_not_found`. The Agent session still runs after them:
/// the fake agent lives, and its row reads `running`. `terminal new
/// --name a1` gives `name_in_use`: the two kinds share one name space.
///
/// Falsification: drop the `without_agent_rows` filter of the terminal
/// relay. The list then shows `a1`, and the case goes RED. Let the Agent
/// check of the relay skip `session_stop`. The stop then ends `a1`, and
/// the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_sessions_stay_out_of_the_terminal_commands() {
    use common::fake_agent::{AgentBench, FakeType, Hup};
    let bench = AgentBench::start().await;
    let prefix = bench.prefix();
    let first = bench
        .on_controller(&["terminal", "new", &prefix, "-d", "--name", "t1"])
        .await;
    assert_eq!(first.code, 0, "{}", first.stderr);
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    let work = bench.folder("work");
    bench.new_detached("codex-work", "a1", &work).await;
    assert!(
        bench
            .fakes
            .wait_ready("codex-work", 1, Duration::from_secs(20))
    );

    let table = bench.on_controller(&["terminal", "list", &prefix]).await;
    assert_eq!(table.code, 0, "{}", table.stderr);
    let names: Vec<String> = table
        .lines()
        .iter()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next().map(str::to_string))
        .collect();
    assert_eq!(names, ["t1"], "{}", table.stdout_text());
    let json = bench
        .on_controller(&["terminal", "list", &prefix, "--json"])
        .await;
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).expect("JSON");
    assert_eq!(json["sessions"].as_array().map(Vec::len), Some(1), "{json}");
    assert_eq!(json["sessions"][0]["name"], "t1");

    let not_found = squash(&english().get("error-session-not-found"));
    for args in [
        vec!["terminal", "show", prefix.as_str(), "a1"],
        vec![
            "terminal",
            "exec",
            prefix.as_str(),
            "--session",
            "a1",
            "--",
            "true",
        ],
        vec!["terminal", "stop", prefix.as_str(), "a1"],
    ] {
        let refused = bench.on_controller(&args).await;
        assert_eq!(refused.code, 1, "{args:?}: {}", refused.stderr);
        assert!(
            squash(&refused.stderr).contains(&not_found),
            "{args:?}: {}",
            refused.stderr
        );
    }
    let config = bench.config().display().to_string();
    let mut attach = PtyClient::spawn(
        bench.fixture.controllers[0].dir(),
        &["terminal", "attach", &prefix, "a1"],
        &[("LPTR_CONFIG_DIR", &config)],
        80,
        24,
    );
    let status = attach.wait_exit(PTY_BOUND).expect("the attach ends");
    assert_eq!(status.code(), Some(1));
    // The screen wraps the line, so the compare drops every space.
    let bare = |text: &str| text.split_whitespace().collect::<String>();
    assert!(
        bare(&attach.screen_text()).contains(&bare(&not_found)),
        "{}",
        attach.screen_text()
    );
    let pid = bench.fakes.pid("codex-work").expect("the PID");
    assert!(alive(pid), "the Agent session runs on");
    let row = bench.row("a1").await.expect("the Agent row");
    assert_eq!(row["state"], "running", "{row}");
    let taken = bench
        .on_controller(&["terminal", "new", &prefix, "-d", "--name", "a1"])
        .await;
    assert_eq!(taken.code, 1, "{}", taken.stderr);
    assert!(
        squash(&taken.stderr).contains(&squash(&english().get("error-name-in-use"))),
        "{}",
        taken.stderr
    );
}
