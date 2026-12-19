//! Command-line cases of the Agent sessions.
//!
//! One Target and one Controller run inside the test process. The test
//! starts the session holder of the Target itself, with a temporary
//! `HOME`, so no pane reads a profile of the host. Each Agent of a case
//! runs a fake agent script of `common::fake_agent`. Every command reads
//! an empty CLI config folder of the case.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use common::default_point::run_in;
use common::fake_agent::{
    AgentBench as Bench, ControlClient, FakeAgent, FakeType, HomeHolder, Hup, store_files,
};
use common::holders::{HolderGuard, PidFileGuard, send_signal};
use common::pty::{PTY_BOUND, PtyClient};

/// The bound of one wait of a case.
const WAIT_BOUND: Duration = Duration::from_secs(20);

/// The bound of the start of a session on a reachable Point.
const START_BOUND: Duration = Duration::from_secs(10);

/// The bound of a stop.
const STOP_BOUND: Duration = Duration::from_secs(5);

/// The detach key of the default sequence: `ctrl-\` then `d`.
const DETACH: &[u8] = b"\x1cd";

/// The variable of the CLI config folder.
const CONFIG_DIR_VAR: &str = "LPTR_CONFIG_DIR";

/// Wait until an async check passes, with a bound.
async fn eventually<F, Fut>(bound: Duration, mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if check().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

/// The native session ID of the one rollout below a Codex home.
///
/// The fake agent wrote the rollout. The ID is the part of the file name
/// after the time.
fn rollout_id(home: &Path) -> String {
    let files = store_files(home);
    assert_eq!(files.len(), 1, "one rollout: {files:?}");
    let name = files[0]
        .file_name()
        .and_then(|name| name.to_str())
        .expect("the rollout name");
    name["rollout-".len() + 20..name.len() - ".jsonl".len()].to_string()
}

/// The mode bits of a file.
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .expect("the file exists")
        .permissions()
        .mode()
        & 0o777
}

/// The fake agent of each type records its keys and ends on its stop
/// key.
///
/// Each script starts under a pty with the arguments and the variables
/// of its type. It prints `ready`, then the typed line, and then
/// `interrupted` after the interrupt key of its type. For OpenCode that
/// key is two lone Esc writes, and the first prints `esc again to
/// interrupt`. Its stop key ends it with code 0. `keys.txt` holds each
/// byte as hex, and `key-times.txt` adds the time of each read. The
/// script wrote the
/// store entry of its layout. Codex writes a rollout with a
/// `session_meta` line, and Claude Code a transcript with `cwd` on its
/// third line. Pi writes a file with the version 3 header, and OpenCode
/// answers its JSON list. The custom script
/// writes none, and its interrupt key is Ctrl+C.
///
/// Falsification: give the custom type the interrupt key `1b` in
/// `FakeType::interrupt_hex`. The custom script then prints no
/// `interrupted` line for Ctrl+C, and the case goes RED.
#[test]
fn the_fixture_records_keys_and_exits_on_its_stop_key() {
    let fakes = FakeAgent::new();
    let root = tempfile::TempDir::new().expect("the root");
    for kind in FakeType::ALL {
        let name = format!("self-{}", kind.word());
        let script = fakes.write(&name, kind, Hup::Default);
        let home = root.path().join(format!("{name}-home"));
        std::fs::create_dir_all(&home).expect("the home");
        let home_text = home.display().to_string();
        let session_id = "019a2b3c-0000-4000-8000-000000000001";
        let (args, env): (Vec<&str>, Vec<(&str, &str)>) = match kind {
            FakeType::Codex => (vec!["--profile", "work"], vec![("CODEX_HOME", &home_text)]),
            FakeType::Claude => (
                vec!["--session-id", session_id],
                vec![("CLAUDE_CONFIG_DIR", &home_text)],
            ),
            FakeType::Pi => (vec!["--session-dir", &home_text], Vec::new()),
            FakeType::Opencode | FakeType::Custom => (Vec::new(), Vec::new()),
        };
        let mut client = PtyClient::spawn_program(&script, &args, &env, 80, 24);
        assert!(client.wait_text("ready", PTY_BOUND), "{name}: ready");
        client.type_bytes(b"hello\r");
        assert!(client.wait_text("hello", PTY_BOUND), "{name}: the line");
        // The read of the byte after an Esc waits 0.2 s first. OpenCode
        // takes the second of two lone Esc writes as the interrupt.
        for write in 0..kind.interrupt_writes() {
            if write > 0 {
                assert!(
                    client.wait_text("esc again to interrupt", PTY_BOUND),
                    "{name}: the first Esc: {}",
                    client.screen_text()
                );
                std::thread::sleep(Duration::from_millis(300));
            }
            client.type_bytes(kind.interrupt_key());
        }
        assert!(
            client.wait_text("interrupted", PTY_BOUND),
            "{name}: the interrupt: {}",
            client.screen_text()
        );
        assert!(
            fakes
                .printed(&name)
                .iter()
                .any(|line| line == "interrupted"),
            "{name}: {:?}",
            fakes.printed(&name)
        );
        std::thread::sleep(Duration::from_millis(300));
        client.type_bytes(kind.stop_key());
        let status = client
            .wait_exit(PTY_BOUND)
            .expect("the stop key ends the script");
        assert_eq!(status.code(), Some(0), "{name}: the stop key exits 0");
        let keys = fakes.keys(&name);
        assert_eq!(
            &keys[..6],
            ["68", "65", "6c", "6c", "6f", "0d"],
            "{name}: the keys of the line"
        );
        assert!(
            keys.contains(&kind.interrupt_hex().to_string()),
            "{name}: {keys:?}"
        );
        let times = fakes.key_times(&name);
        assert_eq!(
            times.iter().map(|(hex, _)| hex.clone()).collect::<Vec<_>>(),
            keys,
            "{name}: one time line per key"
        );
        assert!(
            times.iter().all(|(_, time)| time.is_some()),
            "{name}: bash 5 gives each key its time: {times:?}"
        );
        assert_eq!(fakes.last(&name, "TERM").as_deref(), Some("xterm-256color"));
        let stored = store_files(&home);
        match kind {
            FakeType::Codex => {
                assert_eq!(stored.len(), 1, "{name}: {stored:?}");
                let file = stored[0]
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or("");
                assert!(
                    file.starts_with("rollout-") && file.ends_with(".jsonl"),
                    "{file}"
                );
                let first = std::fs::read_to_string(&stored[0]).expect("the rollout");
                let meta: serde_json::Value =
                    serde_json::from_str(first.lines().next().unwrap_or("")).expect("JSON");
                assert_eq!(meta["type"], "session_meta");
                assert!(meta["payload"]["cwd"].is_string());
            }
            FakeType::Claude => {
                assert_eq!(stored.len(), 1, "{name}: {stored:?}");
                assert!(stored[0].ends_with(format!("{session_id}.jsonl")));
                let text = std::fs::read_to_string(&stored[0]).expect("the transcript");
                let third: serde_json::Value =
                    serde_json::from_str(text.lines().nth(2).unwrap_or("")).expect("JSON");
                assert!(third["cwd"].is_string(), "{text}");
            }
            FakeType::Pi => {
                assert_eq!(stored.len(), 1, "{name}: {stored:?}");
                let text = std::fs::read_to_string(&stored[0]).expect("the session file");
                let header: serde_json::Value =
                    serde_json::from_str(text.lines().next().unwrap_or("")).expect("JSON");
                assert_eq!(header["type"], "session");
                assert_eq!(header["version"], 3);
            }
            FakeType::Opencode => {
                let listed = Command::new(&script)
                    .args(["session", "list", "--format", "json"])
                    .output()
                    .expect("the list runs");
                let json: serde_json::Value =
                    serde_json::from_slice(&listed.stdout).expect("the answer is JSON");
                assert!(json[0]["id"].is_string(), "{json}");
            }
            FakeType::Custom => assert!(stored.is_empty()),
        }
        let version = Command::new(&script)
            .arg("--version")
            .output()
            .expect("the version runs");
        assert!(String::from_utf8_lossy(&version.stdout).starts_with("fake "));
    }
}

/// `new -d` starts the program of each type, and `list` shows the row.
///
/// The Controller starts `task-1` with the Codex fixture. `new` prints
/// the name and exits 0 within the start bound. The record of the
/// fixture holds the executable path, `--profile work`, `CODEX_HOME`,
/// the marker variable, and `TERM`. The list row and the JSON carry the
/// keys of the spec. The row holds the native ID of the rollout that the
/// fixture wrote. The record file has mode 0600 with one running
/// record and its process. The other four types start too, each with its
/// mapped flags and variables. A second `new --name task-1` gives
/// `name_in_use`, and a relative `--cwd` exits 2 before any IPC call.
///
/// Falsification: drop the `--profile` flag of the Codex table in
/// `launch.rs`. The record of the fixture then lacks it, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_detached_starts_the_program_and_lists_it() {
    let bench = Bench::start().await;
    let work = bench.folder("work");
    let script = bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    let started_at = Instant::now();
    let started = bench.new_detached("codex-work", "task-1", &work).await;
    assert!(
        started_at.elapsed() < START_BOUND,
        "{:?}",
        started_at.elapsed()
    );
    assert_eq!(started.stdout_text().trim(), "task-1");
    assert!(
        bench.fakes.wait_ready("codex-work", 1, WAIT_BOUND),
        "the fixture starts"
    );
    let home = bench.folder("codex-work-codex-home").display().to_string();
    assert_eq!(
        bench.fakes.last("codex-work", "argv0").as_deref(),
        Some(script.display().to_string().as_str())
    );
    assert_eq!(
        bench.fakes.last_args("codex-work"),
        ["--disable", "daemon_auto_start", "--profile", "work"],
        "the Codex launch keeps its turns in its own process"
    );
    assert_eq!(
        bench.fakes.last("codex-work", "CODEX_HOME").as_deref(),
        Some(home.as_str())
    );
    assert_eq!(
        bench.fakes.last("codex-work", "LPTR_FAKE_MARK").as_deref(),
        Some("m")
    );
    assert_eq!(
        bench.fakes.last("codex-work", "TERM").as_deref(),
        Some("xterm-256color")
    );
    assert_eq!(
        bench.fakes.last("codex-work", "PWD").as_deref(),
        Some(work.display().to_string().as_str())
    );

    let prefix = bench.prefix();
    let table = bench
        .on_controller(&["agent", "session", "list", &prefix])
        .await;
    assert_eq!(table.code, 0, "{}", table.stderr);
    let lines = table.lines();
    assert!(lines[0].starts_with("NAME"), "{}", lines[0]);
    for header in ["AGENT", "DIRECTORY", "BRANCH", "STATE", "NATIVE"] {
        assert!(lines[0].contains(header), "{}", lines[0]);
    }
    let row = lines
        .iter()
        .find(|line| line.starts_with("task-1"))
        .expect("the row");
    assert!(row.contains("codex-work"), "{row}");
    assert!(row.contains(&work.display().to_string()), "{row}");
    assert!(row.contains("running"), "{row}");

    let json = bench.list_json().await;
    assert_eq!(json["holder"], "running");
    assert_eq!(json["saved"], serde_json::json!([]));
    assert_eq!(json["warnings"], serde_json::json!([]));
    let row = &json["sessions"][0];
    for key in [
        "id",
        "name",
        "agent",
        "agent_name",
        "type",
        "directory",
        "created",
        "creator_short_id",
        "creator_name",
        "state",
        "session",
        "pid",
        "started",
        "attached",
    ] {
        assert!(row.get(key).is_some(), "the row holds {key}: {row}");
    }
    assert_eq!(row["name"], "task-1");
    assert_eq!(row["agent"], "codex-work");
    assert_eq!(row["type"], "codex");
    assert_eq!(row["state"], "running");
    assert_eq!(row["directory"], work.display().to_string());
    assert_eq!(
        row["native_id"],
        rollout_id(&bench.folder("codex-work-codex-home")),
        "the list reads the native ID from the store: {row}"
    );
    assert_eq!(
        row["pid"].as_i64(),
        bench.fakes.pid("codex-work").map(i64::from),
        "the PID is the one of the fixture"
    );

    let records_path = bench.fixture.target.dir().join("agent-sessions.json");
    assert_eq!(mode_of(&records_path), 0o600);
    let records = bench.records();
    assert_eq!(records["sessions"].as_array().map(Vec::len), Some(1));
    assert_eq!(records["sessions"][0]["state"], "running");
    assert_eq!(records["sessions"][0]["process"]["session"], row["session"]);

    let types = [
        ("claude-1", FakeType::Claude, "task-2"),
        ("pi-1", FakeType::Pi, "task-3"),
        ("opencode-1", FakeType::Opencode, "task-4"),
        ("my-1", FakeType::Custom, "task-5"),
    ];
    for (agent, kind, name) in types {
        bench.add(agent, kind, Hup::Default).await;
        let started = bench.new_detached(agent, name, &work).await;
        assert_eq!(started.stdout_text().trim(), name);
        assert!(
            bench.fakes.wait_ready(agent, 1, WAIT_BOUND),
            "{agent} starts"
        );
    }
    let claude_args = bench.fakes.last_args("claude-1");
    assert_eq!(
        claude_args[..3],
        ["--permission-mode", "plan", "--session-id"]
    );
    let uuid = claude_args[3].clone();
    assert_eq!(
        bench.fakes.last("claude-1", "CLAUDE_CONFIG_DIR").as_deref(),
        Some(
            bench
                .folder("claude-1-claude")
                .display()
                .to_string()
                .as_str()
        )
    );
    let claude_row = bench.row("task-2").await.expect("the claude row");
    assert_eq!(
        claude_row["native_id"], uuid,
        "Claude Code knows its ID at once"
    );
    assert_eq!(
        bench.fakes.last_args("pi-1"),
        [
            "--session-dir",
            &bench.folder("pi-1-pi-sessions").display().to_string(),
            "--provider",
            "anthropic",
            "--model",
            "claude-sonnet",
            "--thinking",
            "low"
        ]
    );
    assert_eq!(
        bench.fakes.last("pi-1", "PI_CODING_AGENT_DIR").as_deref(),
        Some(bench.folder("pi-1-pi").display().to_string().as_str())
    );
    assert!(bench.fakes.last_args("opencode-1").is_empty());
    assert_eq!(
        bench.fakes.last("opencode-1", "OPENCODE_CONFIG").as_deref(),
        Some(
            bench
                .folder("opencode-1-opencode.json")
                .display()
                .to_string()
                .as_str()
        )
    );
    assert!(bench.fakes.last_args("my-1").is_empty());
    assert_eq!(
        bench.records()["sessions"].as_array().map(Vec::len),
        Some(5)
    );

    let cwd = work.display().to_string();
    let again = bench
        .on_controller(&[
            "agent",
            "session",
            "new",
            &prefix,
            "--agent",
            "codex-work",
            "--cwd",
            &cwd,
            "--name",
            "task-1",
            "-d",
        ])
        .await;
    assert_eq!(again.code, 1, "{}", again.stderr);
    assert!(
        again.stderr.contains("share one name space"),
        "{}",
        again.stderr
    );

    let socket = common::agents::RecordingSocket::listen(&bench.folder("no-service"));
    let relative = run_in(
        &bench.folder("no-service"),
        &bench.config(),
        &[],
        &[
            "agent",
            "session",
            "new",
            &prefix,
            "--agent",
            "codex-work",
            "--cwd",
            "work",
            "-d",
        ],
    )
    .await;
    assert_eq!(relative.code, 2, "{}", relative.stderr);
    assert_eq!(socket.connections(), 0, "no IPC call");
    assert_eq!(
        bench.records()["sessions"].as_array().map(Vec::len),
        Some(5)
    );
}

/// `attach` shows the screen of the agent, and a detach leaves the
/// session.
///
/// The Controller attaches to `task-1` under a pty. The replica shows
/// `ready` within 10 s, and a typed line comes back from the fixture. The
/// detach returns within 1 s with code 0. The row still reads `running`
/// with ATTACHED 0. A second attach shows the same screen, and the row
/// reads ATTACHED 1 while it runs. A control client prints `attached`,
/// then `snapshot` before any output line, and its end detaches. On the
/// Target, an attach without a Point reaches the session of the own
/// Point.
///
/// Each line of the attach names the Agent session, not a terminal
/// session. They are the hint with the detach key, the detach line, and
/// the end line. The last attach types the stop key of the agent. The
/// client then ends with code 0 and the line of an agent that exited
/// with code 0.
///
/// Falsification: let the attach flow of `ipc_server.rs` skip the
/// `resumed` update. The client then reads the update as the attach
/// answer and fails, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attach_shows_the_screen_and_detach_keeps_it() {
    let bench = Bench::start().await;
    let work = bench.folder("work");
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    bench.new_detached("codex-work", "task-1", &work).await;
    assert!(bench.fakes.wait_ready("codex-work", 1, WAIT_BOUND));
    let prefix = bench.prefix();

    let attached_at = Instant::now();
    let mut client = bench.pty(&["agent", "session", "attach", &prefix, "task-1"]);
    assert!(
        client.wait_text("ready", START_BOUND),
        "the screen shows ready: {}",
        client.screen_text()
    );
    assert!(attached_at.elapsed() < START_BOUND);
    client.type_bytes(b"first line\r");
    assert!(
        client.wait_text("first line", PTY_BOUND),
        "{}",
        client.screen_text()
    );
    let detached_at = Instant::now();
    client.type_bytes(DETACH);
    let status = client.wait_exit(PTY_BOUND).expect("the client ends");
    assert!(
        detached_at.elapsed() < Duration::from_secs(1),
        "{:?}",
        detached_at.elapsed()
    );
    assert_eq!(status.code(), Some(0), "a detach exits 0");
    let english = lptr::i18n::Catalog::load(&["en".parse().expect("a tag")]);
    let raw = client.raw_text();
    let hint = english.get2(
        "msg-agent-attach-hint",
        "name",
        "task-1",
        "keys",
        "ctrl-\\,d",
    );
    assert_eq!(
        hint,
        "attached to the Agent session task-1. Press ctrl-\\,d to detach."
    );
    assert!(raw.contains(&hint), "the hint of an Agent session: {raw}");
    let detached = english.get1("msg-agent-session-detached", "name", "task-1");
    assert_eq!(detached, "detached from the Agent session task-1");
    assert!(raw.contains(&detached), "the detach line: {raw}");
    assert!(
        !raw.contains("terminal session"),
        "no line names a terminal session: {raw}"
    );
    assert!(
        eventually(WAIT_BOUND, || async {
            bench
                .row("task-1")
                .await
                .is_some_and(|row| row["attached"] == 0)
        })
        .await,
        "the row reads ATTACHED 0"
    );
    let row = bench.row("task-1").await.expect("the row");
    assert_eq!(row["state"], "running");

    let mut second = bench.pty(&["agent", "session", "attach", &prefix, "task-1"]);
    assert!(
        second.wait_text("first line", START_BOUND),
        "the second attach shows the same screen: {}",
        second.screen_text()
    );
    assert!(
        eventually(WAIT_BOUND, || async {
            bench
                .row("task-1")
                .await
                .is_some_and(|row| row["attached"] == 1)
        })
        .await,
        "the row reads ATTACHED 1 while the client runs"
    );
    second.type_bytes(DETACH);
    assert_eq!(
        second.wait_exit(PTY_BOUND).and_then(|status| status.code()),
        Some(0)
    );

    let control = ControlClient::spawn(&bench, "task-1");
    assert_eq!(control.next_type().as_deref(), Some("attached"));
    assert_eq!(control.next_type().as_deref(), Some("snapshot"));
    assert_eq!(control.detach(), Some(0), "the end of the input detaches");

    let config = bench.config().display().to_string();
    let mut own = PtyClient::spawn(
        bench.fixture.target.dir(),
        &["agent", "session", "attach", "task-1"],
        &[(CONFIG_DIR_VAR, &config)],
        80,
        24,
    );
    assert!(
        own.wait_text("first line", START_BOUND),
        "the own Point attach: {}",
        own.screen_text()
    );
    own.type_bytes(DETACH);
    let code = own.wait_exit(PTY_BOUND).and_then(|status| status.code());
    assert_eq!(code, Some(0), "the own Point detach: {}", own.screen_text());

    // The stop key of the type ends the agent under an attached client.
    let mut last = bench.pty(&["agent", "session", "attach", &prefix, "task-1"]);
    assert!(
        last.wait_text("first line", START_BOUND),
        "the last attach: {}",
        last.screen_text()
    );
    last.type_bytes(b"/quit\r");
    assert_eq!(
        last.wait_exit(WAIT_BOUND).and_then(|status| status.code()),
        Some(0),
        "the end of the agent ends the client with code 0"
    );
    let ended = english.getn1("msg-agent-session-ended-code", "code", 0);
    assert_eq!(
        ended,
        "the Agent session ended: its agent exited with code 0"
    );
    let raw = last.raw_text();
    assert!(raw.contains(&ended), "the end line: {raw}");
    assert!(!raw.contains("terminal session"), "{raw}");
}

/// `show` prints the fields of the record and of the process.
///
/// One control client stays attached. The text form names the session,
/// its ID, the Agent ID and its display name, and the type. It names the
/// directory, the branch `-` of a plain folder, the creator, and the
/// creation time. A duration, `running`, the holder session ID, and the
/// PID follow. The native ID is the ID of the rollout of the fixture. One
/// client line has the kind `control`. The JSON carries the
/// same fields with English keys. A `$<id>` selector gives the same JSON.
///
/// Falsification: let `entry_row` of `agent_session.rs` give no `pid`.
/// The PID line then reads `-`, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn show_prints_the_fields_and_json() {
    let bench = Bench::start().await;
    let work = bench.folder("work");
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    bench.new_detached("codex-work", "task-1", &work).await;
    assert!(bench.fakes.wait_ready("codex-work", 1, WAIT_BOUND));
    let control = ControlClient::spawn(&bench, "task-1");
    assert_eq!(control.next_type().as_deref(), Some("attached"));
    let prefix = bench.prefix();
    let shown = bench
        .on_controller(&["agent", "session", "show", &prefix, "task-1"])
        .await;
    assert_eq!(shown.code, 0, "{}", shown.stderr);
    let text = shown.stdout_text();
    let field = |label: &str| -> String {
        text.lines()
            .find_map(|line| line.strip_prefix(&format!("{label}:")))
            .map(|value| value.trim().to_string())
            .unwrap_or_else(|| panic!("the line {label}: {text}"))
    };
    let json = bench
        .on_controller(&["agent", "session", "show", &prefix, "task-1", "--json"])
        .await;
    assert_eq!(json.code, 0, "{}", json.stderr);
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).expect("JSON");
    let id = json["id"].as_str().expect("the ID").to_string();
    let pid = bench.fakes.pid("codex-work").expect("the PID");
    assert_eq!(field("Name"), "task-1");
    assert_eq!(field("Session ID"), id);
    assert!(field("Agent").starts_with("codex-work"), "{text}");
    assert_eq!(field("Type"), "codex");
    assert_eq!(field("Directory"), work.display().to_string());
    assert_eq!(field("Branch"), "-");
    assert!(!field("Creator").is_empty());
    assert!(field("Created").contains("UTC"), "{text}");
    assert!(field("Duration").ends_with('s'), "{text}");
    assert_eq!(field("State"), "running");
    assert_eq!(
        field("Holder session"),
        json["session"].as_str().unwrap_or("")
    );
    assert_eq!(field("PID"), pid.to_string());
    assert_eq!(
        field("Native ID"),
        rollout_id(&bench.folder("codex-work-codex-home"))
    );
    assert_eq!(json["native_id"], field("Native ID").as_str());
    let clients: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("Client:"))
        .collect();
    assert_eq!(clients.len(), 1, "{text}");
    assert!(clients[0].ends_with("control"), "{}", clients[0]);

    for key in [
        "id",
        "name",
        "agent",
        "agent_name",
        "type",
        "directory",
        "created",
        "creator_short_id",
        "creator_name",
        "state",
        "session",
        "pid",
        "started",
        "attached",
        "clients",
    ] {
        assert!(json.get(key).is_some(), "the JSON holds {key}: {json}");
    }
    assert_eq!(json["agent_name"], "codex-work");
    assert_eq!(json["clients"][0]["kind"], "control");
    assert_eq!(json["pid"].as_i64(), Some(i64::from(pid)));
    let by_id = bench
        .on_controller(&[
            "agent",
            "session",
            "show",
            &prefix,
            &format!("${id}"),
            "--json",
        ])
        .await;
    assert_eq!(by_id.code, 0, "{}", by_id.stderr);
    let by_id: serde_json::Value = serde_json::from_slice(&by_id.stdout).expect("JSON");
    assert_eq!(by_id["id"], json["id"]);
    assert_eq!(by_id["session"], json["session"]);
    assert_eq!(control.detach(), Some(0));
}

/// The registry rows of the Agent sessions, and `stop` with the three
/// results.
///
/// Three sessions run: one fixture ends on SIGHUP, one exits 7 on it,
/// and one ignores it. `process list --type agent` on the Target shows
/// the rows with the kind `agent`. Each row holds the command text of the
/// fixture, the directory, and the PID. `--type terminal` omits them.
/// The busy check of the registry names the sessions of each Agent.
/// Each stop returns within its bound and prints its result. The results
/// are signal 1, code 7, and the PID of the process that still runs. Each record is
/// gone after its stop. `process stop` of a fourth session ends it, and
/// its record then reads `ended` with no process.
///
/// Falsification: in `stop` of `agent_session.rs`, keep the record of a
/// stopped session. The record count after the stops then reads 3, and
/// the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stop_gives_the_three_results() {
    let bench = Bench::start().await;
    let work = bench.folder("work");
    let _deaf = PidFileGuard(vec![bench.fakes.pid_file("deaf-1")]);
    let cases = [
        ("plain-1", Hup::Default, "s-plain"),
        ("coded-1", Hup::Exit(7), "s-coded"),
        ("deaf-1", Hup::Ignore, "s-deaf"),
        ("fourth-1", Hup::Default, "s-fourth"),
    ];
    for (agent, hup, name) in cases {
        let script = bench.add(agent, FakeType::Codex, hup).await;
        bench.new_detached(agent, name, &work).await;
        assert!(bench.fakes.wait_ready(agent, 1, WAIT_BOUND), "{agent}");
        let _ = script;
    }
    let listed = bench
        .on_target(&["process", "list", "--type", "agent", "--json"])
        .await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("JSON");
    let rows = listed["processes"].as_array().cloned().unwrap_or_default();
    assert_eq!(rows.len(), 4, "{listed}");
    for row in &rows {
        assert_eq!(row["kind"], "agent", "{row}");
        assert_eq!(row["cwd"], work.display().to_string());
        assert!(
            row["command"]
                .as_str()
                .is_some_and(|command| command.ends_with("--profile work")),
            "{row}"
        );
    }
    let plain_pid = bench.fakes.pid("plain-1").expect("the PID");
    assert!(
        rows.iter()
            .any(|row| row["pid"].as_i64() == Some(i64::from(plain_pid))),
        "{listed}"
    );
    let terminal = bench
        .on_target(&["process", "list", "--type", "terminal", "--json"])
        .await;
    let terminal: serde_json::Value = serde_json::from_slice(&terminal.stdout).expect("JSON");
    assert_eq!(terminal["processes"], serde_json::json!([]), "{terminal}");
    let processes = bench.fixture.target.daemon().processes();
    assert_eq!(processes.agent_sessions("plain-1"), ["s-plain"]);
    assert_eq!(processes.agent_sessions("coded-1"), ["s-coded"]);
    let shown = bench
        .on_target(&["process", "show", rows[0]["id"].as_str().unwrap_or("")])
        .await;
    assert_eq!(shown.code, 0, "{}", shown.stderr);
    assert!(
        shown.stdout_text().contains("agent"),
        "{}",
        shown.stdout_text()
    );

    let prefix = bench.prefix();
    let deaf_pid = bench.fakes.pid("deaf-1").expect("the PID");
    let expected = [
        (
            "s-plain",
            "the agent ended by signal 1".to_string(),
            STOP_BOUND,
        ),
        (
            "s-coded",
            "the agent ended by itself with code 7".to_string(),
            STOP_BOUND,
        ),
        (
            "s-deaf",
            format!("the session closed, and the agent still runs as process {deaf_pid}"),
            STOP_BOUND + Duration::from_secs(2),
        ),
    ];
    for (name, line, bound) in expected {
        let stopping = Instant::now();
        let stopped = bench
            .on_controller(&["agent", "session", "stop", &prefix, name])
            .await;
        assert!(
            stopping.elapsed() < bound,
            "{name}: {:?}",
            stopping.elapsed()
        );
        assert_eq!(stopped.code, 0, "{name}: {}", stopped.stderr);
        assert_eq!(stopped.stdout_text().trim(), line, "{name}");
        assert!(bench.row(name).await.is_none(), "{name}: the row is gone");
    }
    assert!(
        common::holders::alive(deaf_pid),
        "the deaf agent still runs"
    );
    assert_eq!(
        bench.records()["sessions"].as_array().map(Vec::len),
        Some(1)
    );

    let fourth = bench
        .on_target(&["process", "list", "--type", "agent", "--json"])
        .await;
    let fourth: serde_json::Value = serde_json::from_slice(&fourth.stdout).expect("JSON");
    let fourth_id = fourth["processes"][0]["id"]
        .as_str()
        .expect("the row")
        .to_string();
    let ended = bench.on_target(&["process", "stop", &fourth_id]).await;
    assert_eq!(ended.code, 0, "{}", ended.stderr);
    let row = bench.row("s-fourth").await.expect("the record stays");
    assert_eq!(row["state"], "ended");
    assert!(row.get("session").is_none(), "{row}");
    assert!(bench.records()["sessions"][0].get("process").is_none());
    assert_eq!(bench.records()["sessions"][0]["state"], "ended");
}

/// `new` with an unavailable executable or a bad directory starts
/// nothing.
///
/// The executable of `gone-1` does not exist. `new` exits 1 with the
/// `agent_unavailable` line and the probed path. No row, no record, and
/// no registry entry exist after it.
///
/// Falsification: let `available_path` of `agent_session.rs` answer the
/// configured path without the probe. The start then runs, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_with_an_unavailable_executable_starts_nothing() {
    let bench = Bench::start().await;
    let work = bench.folder("work");
    let added = bench
        .on_target(&[
            "agent",
            "add",
            "gone-1",
            "--type",
            "codex",
            "--name",
            "Gone",
            "--exec",
            "/nonexistent/fake/codex",
        ])
        .await;
    assert_eq!(added.code, 0, "{}", added.stderr);
    let prefix = bench.prefix();
    let cwd = work.display().to_string();
    let started = bench
        .on_controller(&[
            "agent", "session", "new", &prefix, "--agent", "gone-1", "--cwd", &cwd, "-d",
        ])
        .await;
    assert_eq!(started.code, 1, "{}", started.stderr);
    assert!(
        started.stderr.contains("does not run")
            && started.stderr.contains("/nonexistent/fake/codex"),
        "{}",
        started.stderr
    );
    assert_eq!(bench.list_json().await["sessions"], serde_json::json!([]));
    assert!(
        !bench
            .fixture
            .target
            .dir()
            .join("agent-sessions.json")
            .exists()
    );
    assert!(
        bench
            .fixture
            .target
            .daemon()
            .processes()
            .rows(None)
            .is_empty()
    );
}

/// `new --cwd` with a file starts nothing.
///
/// The fixture Agent exists, and the directory is a file. `new` exits 1
/// with `cwd_missing` or `cwd_unreadable`. No row, no record, no registry
/// entry, and no record file of the fixture exist after it.
///
/// Falsification: map the refusal of `checked_cwd` to `invalid_params`.
/// The line then names neither directory code, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_with_a_missing_directory_starts_nothing() {
    let bench = Bench::start().await;
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    let file = bench.folder("work").join("a-file");
    std::fs::write(&file, b"not a folder").expect("the file");
    let prefix = bench.prefix();
    let cwd = file.display().to_string();
    let started = bench
        .on_controller(&[
            "agent",
            "session",
            "new",
            &prefix,
            "--agent",
            "codex-work",
            "--cwd",
            &cwd,
            "-d",
        ])
        .await;
    assert_eq!(started.code, 1, "{}", started.stderr);
    let english = lptr::i18n::Catalog::load(&["en".parse().expect("a tag")]);
    let missing = english.get("error-cwd-missing");
    let unreadable = english.get("error-cwd-unreadable");
    assert!(
        started.stderr.contains(&missing) || started.stderr.contains(&unreadable),
        "{}",
        started.stderr
    );
    assert_eq!(bench.list_json().await["sessions"], serde_json::json!([]));
    assert!(
        !bench
            .fixture
            .target
            .dir()
            .join("agent-sessions.json")
            .exists()
    );
    assert!(
        bench
            .fixture
            .target
            .daemon()
            .processes()
            .rows(None)
            .is_empty()
    );
    assert!(
        bench.fakes.starts("codex-work").is_empty(),
        "the fixture never ran"
    );
}

/// A holder of the range 1 to 2 refuses the start form, and the terminal
/// sessions go on.
///
/// The holder of the Target offers 1 to 2, so the ranges meet at 2. One
/// terminal session runs. `agent session new -d` exits 1 with the
/// `holder_version` line, which names the restart of the holder. `terminal
/// list` reads the holder as running and lists the terminal session.
/// `terminal new -d` still works. No record is written.
///
/// Falsification: let `start_on` answer `holder_unavailable` for a holder
/// that serves no program. The line then names no restart, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_old_holder_refuses_the_start_form() {
    let bench = Bench::start_with_range(Some("1-2")).await;
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    let prefix = bench.prefix();
    let first = bench
        .on_controller(&["terminal", "new", &prefix, "-d", "--name", "t1"])
        .await;
    assert_eq!(first.code, 0, "{}", first.stderr);
    let cwd = bench.folder("work").display().to_string();
    let started = bench
        .on_controller(&[
            "agent",
            "session",
            "new",
            &prefix,
            "--agent",
            "codex-work",
            "--cwd",
            &cwd,
            "-d",
        ])
        .await;
    assert_eq!(started.code, 1, "{}", started.stderr);
    let line = lptr::i18n::Catalog::load(&["en".parse().expect("a tag")])
        .get("error-agent-holder-version");
    assert!(line.contains("lptr holder restart"), "{line}");
    assert!(line.contains("Agent session"), "{line}");
    assert!(
        started.stderr.contains(&line),
        "the holder line of an Agent session: {}",
        started.stderr
    );
    assert!(
        !started.stderr.contains("terminal session"),
        "{}",
        started.stderr
    );
    let listed = bench
        .on_controller(&["terminal", "list", &prefix, "--json"])
        .await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("JSON");
    assert_eq!(listed["holder"], "running");
    assert_eq!(listed["sessions"][0]["name"], "t1");
    let second = bench
        .on_controller(&["terminal", "new", &prefix, "-d", "--name", "t2"])
        .await;
    assert_eq!(second.code, 0, "{}", second.stderr);
    assert!(
        !bench
            .fixture
            .target
            .dir()
            .join("agent-sessions.json")
            .exists()
    );
    assert!(bench.fakes.starts("codex-work").is_empty());
}

/// An attach that resumes an ended session prints the resume line.
///
/// The Claude Code fixture of `task-1` exits on its stop key, and the row
/// reads `ended`. A control attach then starts the resume form: the
/// fixture starts again with `--resume` and its session ID. The error
/// output of the client holds the resume line, and the JSON lines start
/// with `attached`. A second attach of the running session prints no
/// resume line.
///
/// Falsification: let `attach/control.rs` drop the `resumed` answer. The
/// resume line then stays out, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attach_that_resumes_prints_the_resume_line() {
    let bench = Bench::start().await;
    let work = bench.folder("work");
    bench.add("claude-1", FakeType::Claude, Hup::Default).await;
    bench.new_detached("claude-1", "task-1", &work).await;
    assert!(bench.fakes.wait_ready("claude-1", 1, WAIT_BOUND));
    let native = bench.row("task-1").await.expect("the row")["native_id"].clone();
    let prefix = bench.prefix();
    let stop = bench
        .on_controller(&["agent", "session", "send", &prefix, "task-1", "\u{4}\u{4}"])
        .await;
    assert_eq!(stop.code, 0, "{}", stop.stderr);
    assert!(
        eventually(WAIT_BOUND, || async {
            bench
                .row("task-1")
                .await
                .is_some_and(|row| row["state"] == "ended")
        })
        .await,
        "the row reads ended"
    );

    let errors = bench.folder("errors");
    let line = "the session task-1 started again with the resume form of its type";
    let first = errors.join("first.txt");
    let control = ControlClient::spawn_logged(&bench, "task-1", &first);
    assert_eq!(control.next_type().as_deref(), Some("attached"));
    assert!(
        bench.fakes.wait_ready("claude-1", 2, WAIT_BOUND),
        "the resume starts"
    );
    let args = bench.fakes.last_args("claude-1");
    assert_eq!(
        args[..2],
        [
            "--resume".to_string(),
            native.as_str().unwrap_or("").to_string()
        ]
    );
    assert_eq!(control.detach(), Some(0));
    let text = std::fs::read_to_string(&first).expect("the error output");
    assert!(text.contains(line), "{text}");

    let second = errors.join("second.txt");
    let control = ControlClient::spawn_logged(&bench, "task-1", &second);
    assert_eq!(control.next_type().as_deref(), Some("attached"));
    assert_eq!(control.detach(), Some(0));
    let text = std::fs::read_to_string(&second).expect("the error output");
    assert!(
        !text.contains(line),
        "a running session has no resume: {text}"
    );
    assert_eq!(bench.fakes.starts("claude-1").len(), 2, "no third start");
}

/// The end of the holder sets the record to `ended`, and an attach
/// resumes the session on a new holder.
///
/// The Claude Code session `task-1` runs with one attached control
/// client. SIGTERM ends the holder of the Target, as a reboot ends it.
/// The client returns. The record file then reads `ended` with no
/// process, before any command reads it. `list` reads `ended` with
/// the holder `absent`. A new holder starts on the same data folder. An
/// attach under a pty shows the screen of the agent again. The script
/// started a second time with `--resume` and the native ID. The row
/// reads `running` with the same LoopTier ID and a new holder session.
///
/// SIGKILL then ends the new holder. A holder that dies this way sends
/// no end of its sessions. The Service finds the closed feed and reads
/// the holder as absent. The record file reads `ended` again, with no
/// command.
///
/// Falsification: let `end_gone` of `agent_session.rs` skip a holder
/// that is absent. After the SIGKILL the record file then keeps
/// `running` until a command reads it, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_holder_end_sets_the_record_ended() {
    let mut bench = Bench::start().await;
    let work = bench.folder("work");
    bench.add("claude-1", FakeType::Claude, Hup::Default).await;
    bench.new_detached("claude-1", "task-1", &work).await;
    assert!(bench.fakes.wait_ready("claude-1", 1, WAIT_BOUND));
    let before = bench.row("task-1").await.expect("the row");
    let native = before["native_id"]
        .as_str()
        .expect("the native ID")
        .to_string();
    let control = ControlClient::spawn(&bench, "task-1");
    assert_eq!(control.next_type().as_deref(), Some("attached"));
    assert!(
        eventually(WAIT_BOUND, || async {
            bench
                .row("task-1")
                .await
                .is_some_and(|row| row["attached"] == 1)
        })
        .await,
        "one client is attached"
    );

    // The drop of the holder sends SIGTERM and waits for its end.
    drop(bench.holder.take());
    let ended = common::holders::wait_until(WAIT_BOUND, || {
        let record = &bench.records()["sessions"][0];
        record["state"] == "ended" && record.get("process").is_none()
    });
    assert!(
        ended,
        "the record reads ended with no command: {}",
        bench.records()
    );
    let listed = bench.list_json().await;
    assert_eq!(listed["holder"], "absent", "{listed}");
    assert_eq!(listed["sessions"][0]["state"], "ended", "{listed}");
    assert_eq!(listed["sessions"][0]["attached"], 0, "{listed}");
    assert!(
        control.detach().is_some(),
        "the attached client returns after the holder end"
    );

    let home = bench.root.path().join("home");
    bench.holder = Some(HomeHolder::start(bench.fixture.target.dir(), &home, None));
    let prefix = bench.prefix();
    let mut client = bench.pty(&["agent", "session", "attach", &prefix, "task-1"]);
    assert!(
        client.wait_text("ready", START_BOUND),
        "the resumed agent shows its screen: {}",
        client.screen_text()
    );
    assert!(
        bench.fakes.wait_ready("claude-1", 2, WAIT_BOUND),
        "the script starts again"
    );
    assert_eq!(
        bench.fakes.last_args("claude-1")[..2],
        ["--resume".to_string(), native.clone()]
    );
    client.type_bytes(DETACH);
    assert_eq!(
        client.wait_exit(PTY_BOUND).and_then(|status| status.code()),
        Some(0)
    );
    let after = bench.row("task-1").await.expect("the row");
    assert_eq!(after["state"], "running", "{after}");
    assert_eq!(after["id"], before["id"], "the LoopTier ID stays");
    assert_ne!(after["session"], before["session"], "a new holder session");
    assert_eq!(bench.list_json().await["holder"], "running");

    // A holder that dies at once sends no end of its sessions.
    let holders = common::holders::holder_pids(bench.fixture.target.dir());
    assert_eq!(holders.len(), 1, "one holder: {holders:?}");
    send_signal(holders[0], libc::SIGKILL);
    let ended = common::holders::wait_until(WAIT_BOUND, || {
        let record = &bench.records()["sessions"][0];
        record["state"] == "ended" && record.get("process").is_none()
    });
    assert!(
        ended,
        "the record reads ended after the holder died: {}",
        bench.records()
    );
}

/// A lost holder ends the attach of an Agent session with the line of
/// an Agent session.
///
/// The Controller attaches to `task-1` under a pty. SIGKILL then ends
/// the holder of the Target. The client exits with code 1. Its line says
/// that the Agent sessions of the holder ended with it. The line names
/// the attach that starts an ended session again. No line names a
/// terminal session.
///
/// Falsification: let the attach of an Agent session in `ipc_server.rs`
/// map its errors with `terminal_error`. The client then prints the line
/// of the terminal sessions, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_holder_ends_the_attach_with_the_agent_line() {
    let bench = Bench::start().await;
    let work = bench.folder("work");
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    bench.new_detached("codex-work", "task-1", &work).await;
    assert!(bench.fakes.wait_ready("codex-work", 1, WAIT_BOUND));
    let prefix = bench.prefix();
    let mut client = bench.pty(&["agent", "session", "attach", &prefix, "task-1"]);
    assert!(
        client.wait_text("ready", START_BOUND),
        "the screen shows ready: {}",
        client.screen_text()
    );

    let holders = common::holders::holder_pids(bench.fixture.target.dir());
    assert_eq!(holders.len(), 1, "one holder: {holders:?}");
    send_signal(holders[0], libc::SIGKILL);
    let status = client.wait_exit(WAIT_BOUND).expect("the client ends");
    assert_eq!(status.code(), Some(1), "a lost holder exits 1");
    let line =
        lptr::i18n::Catalog::load(&["en".parse().expect("a tag")]).get("error-agent-holder-lost");
    assert_eq!(
        line,
        "the session holder of the target point ended, and its Agent sessions ended with it; \
         start an ended session again with: lptr agent session attach"
    );
    let raw = client.raw_text();
    assert!(raw.contains(&line), "the line of a lost holder: {raw}");
    assert!(
        !raw.contains("terminal session"),
        "no line names a terminal session: {raw}"
    );
}

/// Start the session `name` of the Agent `agent` under a pty, and let
/// its agent end before the client joins. Answer the name and the output
/// of the run.
///
/// The case arms the hold of the attach of `name` in the holder of the
/// Target. The holder holds that attach before it looks the session up.
/// The case waits until the record of the session reads `ended`, and then
/// frees the attach. The lookup thus fails in each run. The run must exit
/// with code 0. Its output must hold the line of an early end. It must
/// hold no error prefix and no line of a terminal session.
async fn new_until_an_early_end(bench: &Bench, agent: &str, name: &str) -> (String, String) {
    let prefix = bench.prefix();
    let cwd = bench.folder("work").display().to_string();
    let hold = bench.arm_attach_hold(name);
    let mut client = bench.pty(&[
        "agent", "session", "new", &prefix, "--agent", agent, "--cwd", &cwd, "--name", name,
    ]);
    let held = eventually(WAIT_BOUND, || async {
        std::fs::read(&hold).is_ok_and(|text| text == b"held")
    })
    .await;
    assert!(
        held,
        "the holder did not hold the attach of {name}: {}",
        client.raw_text()
    );
    assert!(
        eventually(WAIT_BOUND, || async {
            bench
                .row(name)
                .await
                .is_some_and(|row| row["state"] == "ended")
        })
        .await,
        "the agent of {name} did not end while its attach waited: {}",
        client.raw_text()
    );
    std::fs::remove_file(&hold).expect("the hold file goes");
    let status = client.wait_exit(WAIT_BOUND).expect("the client ends");
    let raw = client.raw_text();
    assert_eq!(
        status.code(),
        Some(0),
        "the end of the agent exits 0: {raw}"
    );
    assert!(!raw.contains("error:"), "no error prefix: {raw}");
    assert!(
        !raw.contains("terminal session"),
        "no line names a terminal session: {raw}"
    );
    assert!(
        raw.contains("ended before the attach"),
        "the run ended before the join: {raw}"
    );
    (name.to_string(), raw)
}

/// The record of the session `name` reads `ended` with no process.
async fn assert_ended_record(bench: &Bench, name: &str) {
    assert!(
        eventually(WAIT_BOUND, || async {
            bench
                .row(name)
                .await
                .is_some_and(|row| row["state"] == "ended")
        })
        .await,
        "the row of {name} reads ended"
    );
    let records = bench.records();
    let record = records["sessions"]
        .as_array()
        .and_then(|sessions| sessions.iter().find(|record| record["name"] == name))
        .unwrap_or_else(|| panic!("a record of {name}: {records}"));
    assert!(record.get("process").is_none(), "{record}");
}

/// `agent session new` of a custom agent that ends at once exits 0 and
/// names `show` alone.
///
/// The custom Agent `ends-1` runs `/usr/bin/true`. The Controller starts its
/// session on the Target under a pty, without `-d`. The holder holds the
/// attach until the agent ended (see [`new_until_an_early_end`]). The run exits
/// with code 0. Its line names the session and `agent session show` with
/// the Point of the command line, for the exit status. A custom Agent has
/// no resume form, so no line names `agent session attach`. The record
/// then reads `ended` with no process.
///
/// Falsification: let `early_end_line` of `attach/mod.rs` name `attach`
/// for each type. The custom line then names `attach`, and the case goes
/// RED. A `has_resume_form` that answers true is not enough: a custom
/// record holds no native ID, so the line keeps its form.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_of_an_agent_that_ends_at_once_exits_0() {
    let bench = Bench::start().await;
    let added = bench
        .on_target(&[
            "agent",
            "add",
            "ends-1",
            "--type",
            "custom",
            "--name",
            "Ends at once",
            "--exec",
            "/usr/bin/true",
        ])
        .await;
    assert_eq!(added.code, 0, "{}", added.stderr);
    let (name, raw) = new_until_an_early_end(&bench, "ends-1", "e").await;
    let prefix = bench.prefix();
    let line = format!(
        "the agent of the session {name} ended before the attach; \
         read its exit status with: lptr agent session show {prefix} {name}"
    );
    assert!(raw.contains(&line), "the line of an early end: {raw}");
    assert!(
        !raw.contains("lptr agent session attach"),
        "no line names attach for a custom Agent: {raw}"
    );
    assert_ended_record(&bench, &name).await;
}

/// `agent session new` of a Codex agent that ends before its store entry
/// names `show` alone.
///
/// The Codex Agent `ends-2` runs `/usr/bin/true`, which takes the Codex
/// flags and ends. It writes no store entry, so the record holds no
/// native session ID, and `attach` would answer `native_id_unknown`. The
/// run of an early end exits with code 0. Its line names the session and
/// `agent session show` with the Point, and no line names `attach`. The
/// record then reads `ended` with no process.
///
/// Falsification: let the line name `attach` for a resume form without
/// a native ID. The Codex line then names `attach`, and the case goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_of_a_codex_agent_that_ends_before_its_store_entry_names_show_alone() {
    let bench = Bench::start().await;
    let added = bench
        .on_target(&[
            "agent",
            "add",
            "ends-2",
            "--type",
            "codex",
            "--name",
            "Codex ends at once",
            "--exec",
            "/usr/bin/true",
        ])
        .await;
    assert_eq!(added.code, 0, "{}", added.stderr);
    let (name, raw) = new_until_an_early_end(&bench, "ends-2", "c").await;
    let prefix = bench.prefix();
    let line = format!(
        "the agent of the session {name} ended before the attach; \
         read its exit status with: lptr agent session show {prefix} {name}"
    );
    assert!(raw.contains(&line), "the line of an early end: {raw}");
    assert!(
        !raw.contains("lptr agent session attach"),
        "no line names attach without a native ID: {raw}"
    );
    assert_ended_record(&bench, &name).await;
}

/// `agent session new` of a Claude Code agent that ends at once names
/// `show` and `attach`, both with the Point.
///
/// The Claude Code Agent `ends-3` runs `/usr/bin/true`. The Target gives
/// each Claude Code session a fresh native session ID at the launch. The
/// record thus holds one before the agent ends. The Controller starts the
/// session on the Target with the Point on the command line. The run of
/// an early end exits with code 0. Its line names `agent session show`
/// and `agent session attach`, each with that Point and the name. The
/// record then reads `ended` with no process.
///
/// Falsification: let both commands of the line drop the Point. The
/// line then names the session alone, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_of_a_remote_claude_agent_that_ends_at_once_names_the_point_twice() {
    let bench = Bench::start().await;
    let added = bench
        .on_target(&[
            "agent",
            "add",
            "ends-3",
            "--type",
            "claude",
            "--name",
            "Claude ends at once",
            "--exec",
            "/usr/bin/true",
        ])
        .await;
    assert_eq!(added.code, 0, "{}", added.stderr);
    let (name, raw) = new_until_an_early_end(&bench, "ends-3", "r").await;
    let prefix = bench.prefix();
    let line = format!(
        "the agent of the session {name} ended before the attach; \
         read its exit status with: lptr agent session show {prefix} {name}; \
         start it again with: lptr agent session attach {prefix} {name}"
    );
    assert!(raw.contains(&line), "the line of an early end: {raw}");
    assert_ended_record(&bench, &name).await;
}

/// An attach under a holder of another version prints the line of the
/// Agent sessions.
///
/// `task-1` runs, and its row reads `running`. A second holder with the
/// range 5 to 5 then takes the path of the holder socket. The first
/// holder runs on, and the Service keeps its feed. Each new connect meets
/// the second holder. `agent session attach` under a pty exits 1. Its
/// line says that the holder runs a version without Agent sessions, and
/// it names the restart of the holder. `agent session send` prints the
/// same line. No line names a terminal session. The row still reads
/// `running`, and the agent runs.
///
/// Falsification: let `agent_attach_error` of `ipc_server.rs` map each
/// code but `holder_lost` with `terminal_error`. The attach then prints
/// the line of the terminal sessions, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attach_under_a_holder_of_another_version_gives_the_agent_line() {
    use lptr_cap_terminal::holder::socket::socket_path;
    let bench = Bench::start().await;
    let work = bench.folder("work");
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    bench.new_detached("codex-work", "task-1", &work).await;
    assert!(bench.fakes.wait_ready("codex-work", 1, WAIT_BOUND));
    let pid = bench.fakes.pid("codex-work").expect("the PID of the agent");

    let side = bench.folder("side");
    let home = bench.root.path().join("home");
    let _second = HomeHolder::start(&side, &home, Some("5-5"));
    std::fs::rename(socket_path(&side), socket_path(bench.fixture.target.dir()))
        .expect("the second holder takes the socket path");
    let row = bench.row("task-1").await.expect("the row");
    assert_eq!(row["state"], "running", "{row}");

    let prefix = bench.prefix();
    let mut client = bench.pty(&["agent", "session", "attach", &prefix, "task-1"]);
    let status = client.wait_exit(WAIT_BOUND).expect("the client ends");
    let raw = client.raw_text();
    assert_eq!(status.code(), Some(1), "a holder of another version: {raw}");
    let line = lptr::i18n::Catalog::load(&["en".parse().expect("a tag")])
        .get("error-agent-holder-version");
    assert_eq!(
        line,
        "the session holder of the target point runs a version without Agent sessions. \
         To start an Agent session, run: lptr holder restart <point>"
    );
    assert!(raw.contains(&line), "the line of the Agent sessions: {raw}");
    assert!(
        !raw.contains("terminal session"),
        "no line names a terminal session: {raw}"
    );
    let sent = bench
        .on_controller(&["agent", "session", "send", &prefix, "task-1", "x"])
        .await;
    assert_eq!(sent.code, 1, "{}", sent.stderr);
    assert!(
        sent.stderr.contains(&line),
        "a command prints the same line: {}",
        sent.stderr
    );

    let row = bench.row("task-1").await.expect("the row");
    assert_eq!(row["state"], "running", "{row}");
    assert!(common::holders::alive(pid), "the agent runs");
}

/// A holder that does not start gives a line that is true for an Agent
/// session.
///
/// The holder of the bench ends. The Target then starts `/usr/bin/false`
/// in place of the holder binary, so no holder answers. `agent session
/// new -d` exits 1 with the `holder_unavailable` line. The line names the
/// session holder and the log of the Service. It names no terminal
/// session. No record is written, and the fixture never ran.
///
/// Falsification: let `holder_refusal` of `agent_session.rs` answer
/// `holder_lost` for a holder that did not start. The command then
/// prints another line, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_holder_that_does_not_start_names_no_terminal_session() {
    let mut bench = Bench::start().await;
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    drop(bench.holder.take());
    bench
        .fixture
        .target
        .daemon()
        .terminal()
        .set_holder_exe(PathBuf::from("/usr/bin/false"));
    let prefix = bench.prefix();
    let cwd = bench.folder("work").display().to_string();
    let started = bench
        .on_controller(&[
            "agent",
            "session",
            "new",
            &prefix,
            "--agent",
            "codex-work",
            "--cwd",
            &cwd,
            "-d",
        ])
        .await;
    assert_eq!(started.code, 1, "{}", started.stderr);
    assert!(started.stdout.is_empty(), "the command prints no name");
    let line =
        lptr::i18n::Catalog::load(&["en".parse().expect("a tag")]).get("error-holder-unavailable");
    assert_eq!(
        line,
        "the session holder of the target point did not start. \
         The log of the Service on the target point names the cause."
    );
    assert!(
        started.stderr.contains(&line),
        "the line of a holder that did not start: {}",
        started.stderr
    );
    assert!(
        !started.stderr.contains("terminal session"),
        "{}",
        started.stderr
    );
    assert!(
        !bench
            .fixture
            .target
            .dir()
            .join("agent-sessions.json")
            .exists()
    );
    assert!(bench.fakes.starts("codex-work").is_empty());
}

/// A holder of another protocol range gives the restart line of the
/// Agent sessions.
///
/// The holder of the Target offers the range 5 to 5, so the ranges do
/// not meet. `agent session list` of the Controller exits 0 and prints
/// one line. The line says that the session holder of the target point
/// runs another version. It names the restart of the holder and Agent
/// sessions. The watch form on the Target prints the same line for this
/// Point. No line names a terminal session.
///
/// Falsification: let `list_table` of `agent_session.rs` take the key of
/// the terminal list. The line then names terminal sessions, and the
/// case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_holder_of_another_range_gives_the_agent_restart_line() {
    let bench = Bench::start_with_range(Some("5-5")).await;
    let english = lptr::i18n::Catalog::load(&["en".parse().expect("a tag")]);
    let prefix = bench.prefix();
    let listed = bench
        .on_controller(&["agent", "session", "list", &prefix])
        .await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let line = english.get("msg-agent-holder-needs-restart");
    assert_eq!(
        line,
        "the session holder of the target point runs another version. \
         To use Agent sessions, run: lptr holder restart <point>"
    );
    assert_eq!(listed.stdout_text().trim(), line);

    let mut watch = common::watch::WatchChild::spawn(
        bench.fixture.target.dir(),
        &["agent", "session", "list", "--watch"],
        "C",
    );
    let (_, first) = watch.next(WAIT_BOUND);
    let here = english.get("msg-agent-holder-needs-restart-here");
    assert_eq!(
        here,
        "the session holder of this point runs another version. \
         To use Agent sessions, run: lptr holder restart"
    );
    assert_eq!(first.trim(), here);
}

/// One Controller in the test process and one Target as its own
/// `lptr service run` process, with the holder of the case.
///
/// The Target holds the Agent `codex-work` of the Codex fixture, and the
/// Controller started its session `task-1` with `-d`.
struct ProcessBench {
    /// The fake agent scripts.
    fakes: FakeAgent,
    /// The Target Service process.
    target: common::ServiceProcess,
    /// The holder of the Target. It ends before the data folder.
    holder: Option<HomeHolder>,
    /// The Controller.
    controller: common::services::Service,
    /// The prefix of the Target.
    prefix: String,
    /// The empty CLI config folder.
    config: PathBuf,
    /// The end of every holder of the Target data folder.
    _guard: HolderGuard,
    /// The parent of the config folder.
    _configs: tempfile::TempDir,
    /// The home, the work folder, and the Codex home.
    _root: tempfile::TempDir,
    /// The data folder of the Target.
    target_dir: tempfile::TempDir,
}

impl ProcessBench {
    /// Start the two Services and the holder, add the Agent, and start
    /// `task-1`.
    async fn start() -> Self {
        use common::seeded::{Markers, write_trust};
        let mut controller = common::services::Service::start();
        controller.serve_ipc();
        let target_dir = tempfile::TempDir::new().expect("the data folder");
        let guard = HolderGuard {
            data_dir: target_dir.path().to_path_buf(),
        };
        common::write_identity(target_dir.path());
        write_trust(
            target_dir.path(),
            &[(
                controller.dir(),
                Markers {
                    grant: Some(1_789_000_000),
                    link: None,
                },
            )],
        );
        let root = tempfile::TempDir::new().expect("the root");
        let home = root.path().join("home");
        let work = root.path().join("work");
        let codex_home = root.path().join("codex-home");
        for folder in [&home, &work, &codex_home] {
            std::fs::create_dir_all(folder).expect("the folder");
        }
        let holder = HomeHolder::start(target_dir.path(), &home, None);
        let target = common::ServiceProcess::builder(target_dir.path())
            .without_local_discovery()
            .start();
        controller.seed_peer_process(target_dir.path(), "target", target.port);
        let (target_id, _) = common::seeded::identity_id(target_dir.path());
        let prefix = target_id[..12].to_string();
        let configs = tempfile::TempDir::new().expect("the configs");
        let config = configs.path().join("empty");
        let fakes = FakeAgent::new();
        let script = fakes.write("codex-work", FakeType::Codex, Hup::Default);
        let script_text = script.display().to_string();
        let home_text = codex_home.display().to_string();
        let added = run_in(
            target_dir.path(),
            &config,
            &[],
            &[
                "agent",
                "add",
                "codex-work",
                "--type",
                "codex",
                "--name",
                "Codex",
                "--exec",
                &script_text,
                "--codex-home",
                &home_text,
            ],
        )
        .await;
        assert_eq!(added.code, 0, "{}", added.stderr);
        let cwd = work.display().to_string();
        let bench = Self {
            fakes,
            target,
            holder: Some(holder),
            controller,
            prefix,
            config,
            _guard: guard,
            _configs: configs,
            _root: root,
            target_dir,
        };
        let started = bench
            .run(&[
                "agent",
                "session",
                "new",
                &bench.prefix,
                "--agent",
                "codex-work",
                "--cwd",
                &cwd,
                "--name",
                "task-1",
                "-d",
            ])
            .await;
        assert_eq!(started.code, 0, "{}", started.stderr);
        assert!(bench.fakes.wait_ready("codex-work", 1, WAIT_BOUND));
        bench
    }

    /// Run one command on the Controller.
    async fn run(&self, args: &[&str]) -> common::services::Output {
        run_in(self.controller.dir(), &self.config, &[], args).await
    }

    /// The first row of the JSON session list, or nothing when the list
    /// fails.
    async fn first_row(&self) -> Option<serde_json::Value> {
        let listed = self
            .run(&["agent", "session", "list", &self.prefix, "--json"])
            .await;
        if listed.code != 0 {
            return None;
        }
        let json: serde_json::Value = serde_json::from_slice(&listed.stdout).ok()?;
        json["sessions"].as_array()?.first().cloned()
    }

    /// Stop the Target with SIGINT and start it again on the same data
    /// folder. The holder and its panes run on.
    fn restart(&mut self) {
        send_signal(self.target.pid(), libc::SIGINT);
        assert!(self.target.wait(WAIT_BOUND).is_some(), "the Service stops");
        self.target = common::ServiceProcess::builder(self.target_dir.path())
            .without_local_discovery()
            .start();
        self.controller
            .seed_peer_process(self.target_dir.path(), "target", self.target.port);
    }
}

impl Drop for ProcessBench {
    fn drop(&mut self) {
        // The holder ends first: its panes close, and each fake agent
        // gets its hang-up.
        drop(self.holder.take());
    }
}

/// A false `absent` state of the holder ends no record.
///
/// One session runs in the holder of the case. The registry of the
/// Target then reads the holder as absent, with an empty mirror. A feed
/// that met a close leaves that state. The holder still runs. The follower
/// confirms the state with one connect, and the holder answers. After
/// one second the record still reads `running` with its process, and
/// the agent runs. A holder that truly ends still sets the record to
/// `ended`: the case of the holder end covers that side.
///
/// Falsification: let the follower trust the `absent` state with no
/// connect. The record then reads `ended` at once, and the case goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_false_absent_ends_no_record() {
    use lptr_cap_terminal::session_msg::HolderState;
    let bench = Bench::start().await;
    let work = bench.folder("work");
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    bench.new_detached("codex-work", "task-1", &work).await;
    assert!(bench.fakes.wait_ready("codex-work", 1, WAIT_BOUND));
    let pid = bench.fakes.pid("codex-work").expect("the PID of the agent");
    let before = bench.records()["sessions"][0].clone();
    assert_eq!(before["state"], "running", "{before}");

    let processes = bench.fixture.target.daemon().processes();
    processes.set_holder_state(HolderState::Absent);
    processes.mirror_clear();
    tokio::time::sleep(Duration::from_secs(1)).await;

    let after = bench.records()["sessions"][0].clone();
    assert_eq!(after, before, "the record keeps its state and its process");
    assert!(common::holders::alive(pid), "the agent runs");
}

/// A connect that meets the listener of a dying holder decides nothing,
/// and the record still reads `ended`.
///
/// One session runs. A listener of the test takes the path of the holder
/// socket. It stands for the listener that a dying holder has not closed
/// yet. A lock of the test takes the path of the holder lock in the same
/// way. That lock stays held after the holder ends. SIGKILL then ends
/// the holder. The Service reads the close of its feed and runs the
/// absent check. The check finds the held lock and connects, and the
/// connect waits in the queue of the stand-in. The test closes the
/// stand-in, and the kernel resets the connection. Then the test gives
/// the lock back. The next connect of the check finds no holder. The
/// record file then reads `ended` with no process, and no command ran.
///
/// Falsification: let `holder_is_absent` of `agent_session.rs` answer
/// after its first connect. The record then keeps `running`, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connect_to_a_dying_holder_still_ends_the_record() {
    use lptr_cap_terminal::holder::socket::{lock_path, socket_path, take_lock};
    let bench = Bench::start().await;
    let work = bench.folder("work");
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    bench.new_detached("codex-work", "task-1", &work).await;
    assert!(bench.fakes.wait_ready("codex-work", 1, WAIT_BOUND));
    let before = bench.records()["sessions"][0].clone();
    assert_eq!(before["state"], "running", "{before}");

    let data_dir = bench.fixture.target.dir().to_path_buf();
    let side = data_dir.join("stand-in.sock");
    let stand_in = std::os::unix::net::UnixListener::bind(&side).expect("the stand-in binds");
    stand_in
        .set_nonblocking(true)
        .expect("the stand-in takes the mode");
    let stand_in = tokio::io::unix::AsyncFd::new(stand_in).expect("the stand-in registers");
    std::fs::rename(&side, socket_path(&data_dir)).expect("the stand-in takes the socket path");
    let side_dir = data_dir.join("stand-in");
    std::fs::create_dir(&side_dir).expect("the folder of the stand-in lock");
    let lock = take_lock(&side_dir)
        .expect("the lock test runs")
        .expect("the stand-in lock is free");
    std::fs::rename(lock_path(&side_dir), lock_path(&data_dir))
        .expect("the stand-in lock takes the lock path");

    let holders = common::holders::holder_pids(&data_dir);
    assert_eq!(holders.len(), 1, "one holder: {holders:?}");
    send_signal(holders[0], libc::SIGKILL);

    let arrived = tokio::time::timeout(WAIT_BOUND, stand_in.readable())
        .await
        .map(|ready| ready.is_ok());
    assert!(
        matches!(arrived, Ok(true)),
        "the absent check connects to the stand-in: {arrived:?}"
    );
    // The close of a listener resets each connection in its queue.
    drop(stand_in);
    drop(lock);

    let ended = common::holders::wait_until(WAIT_BOUND, || {
        let record = &bench.records()["sessions"][0];
        record["state"] == "ended" && record.get("process").is_none()
    });
    assert!(
        ended,
        "the record reads ended after the holder died: {}",
        bench.records()
    );
}

/// A connect that meets a close each time ends no record.
///
/// One session runs. A listener of the test takes the path of the holder
/// socket. It accepts each connection and closes it at once. The holder
/// still runs. The registry of the Target then reads the holder as
/// absent, with an empty mirror. Each connect of the absent check meets
/// the close, so none finds "no holder". The check connects 50 times and
/// then stops. It waits 100 ms after each close. So at least 4.9 s pass
/// from the first connect to the last one. The record still reads
/// `running` with its process, and the agent runs.
///
/// Falsification: let `holder_is_absent` of `agent_session.rs` take
/// every failed connect as an absent holder. The record then reads
/// `ended` after the first connect, and the case goes RED. So does a
/// check without its pause: the 50 connects then take less than 4.9 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connect_that_meets_a_close_each_time_ends_no_record() {
    use lptr_cap_terminal::session_msg::HolderState;
    use std::sync::{Arc, Mutex, PoisonError};
    const CONNECTS: usize = 50;
    // The 49 pauses between the 50 connects, of 100 ms each.
    const PAUSES: Duration = Duration::from_millis(4_900);
    let bench = Bench::start().await;
    let work = bench.folder("work");
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    bench.new_detached("codex-work", "task-1", &work).await;
    assert!(bench.fakes.wait_ready("codex-work", 1, WAIT_BOUND));
    let pid = bench.fakes.pid("codex-work").expect("the PID of the agent");
    let before = bench.records()["sessions"][0].clone();
    assert_eq!(before["state"], "running", "{before}");

    let data_dir = bench.fixture.target.dir().to_path_buf();
    let socket = lptr_cap_terminal::holder::socket::socket_path(&data_dir);
    let side = data_dir.join("stand-in.sock");
    let stand_in = tokio::net::UnixListener::bind(&side).expect("the stand-in binds");
    std::fs::rename(&side, &socket).expect("the stand-in takes the socket path");
    // The time of each accept. The stand-in closes a connection after
    // its accept, so two accepts are at least one pause apart.
    let accepts: Arc<Mutex<Vec<Instant>>> = Arc::default();
    let counted = Arc::clone(&accepts);
    let closer = tokio::spawn(async move {
        while let Ok((connection, _)) = stand_in.accept().await {
            counted
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(Instant::now());
            drop(connection);
        }
    });
    let times = || {
        accepts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    };

    let processes = bench.fixture.target.daemon().processes();
    processes.set_holder_state(HolderState::Absent);
    processes.mirror_clear();
    assert!(
        common::holders::wait_until(WAIT_BOUND, || times().len() >= CONNECTS),
        "the absent check connects again: {} connects",
        times().len()
    );
    tokio::time::sleep(Duration::from_secs(1)).await;
    let connects = times();
    assert_eq!(
        connects.len(),
        CONNECTS,
        "the absent check stops after its last connect"
    );
    let taken = connects[CONNECTS - 1].duration_since(connects[0]);
    assert!(
        taken >= PAUSES,
        "the check waits after each close: the connects took {taken:?}"
    );
    closer.abort();

    let after = bench.records()["sessions"][0].clone();
    assert_eq!(after, before, "the record keeps its state and its process");
    assert!(common::holders::alive(pid), "the agent runs");
}

/// The exit codes of the session commands.
///
/// Four usage errors exit 2 with their line, and none starts a session.
/// They are `new` with a bad name, `send` with a prompt and `--stdin`,
/// `attach @x` without `--agent`, and `list --watch --all`. `send` to a
/// session that does not exist exits 1 with the `session_not_found` line
/// of an Agent session.
///
/// Falsification: let `send` take a prompt with `--stdin`. The second
/// command then reaches the Target and exits 1, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exit_codes_of_the_session_commands() {
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    let english = lptr::i18n::Catalog::load(&["en".parse().expect("a tag")]);
    let work = bench.folder("work").display().to_string();

    let bad_name = bench
        .on_controller(&[
            "agent",
            "session",
            "new",
            &prefix,
            "--agent",
            "codex-work",
            "--cwd",
            &work,
            "--name",
            "a:b",
            "-d",
        ])
        .await;
    assert_eq!(bad_name.code, 2, "{}", bad_name.stderr);
    assert!(bad_name.stderr.contains("--name"), "{}", bad_name.stderr);

    let both = bench
        .on_controller(&[
            "agent", "session", "send", &prefix, "task-1", "x", "--stdin",
        ])
        .await;
    assert_eq!(both.code, 2, "{}", both.stderr);
    let line = english.get("usage-agent-session-prompt-both");
    assert!(both.stderr.contains(&line), "{}", both.stderr);

    let native = bench
        .on_controller(&["agent", "session", "attach", &prefix, "@x"])
        .await;
    assert_eq!(native.code, 2, "{}", native.stderr);
    let line = english.get("usage-agent-session-native-agent");
    assert!(native.stderr.contains(&line), "{}", native.stderr);

    let watch_all = bench
        .on_target(&["agent", "session", "list", "--watch", "--all"])
        .await;
    assert_eq!(watch_all.code, 2, "{}", watch_all.stderr);
    let line = english.get("usage-agent-session-watch-all");
    assert!(watch_all.stderr.contains(&line), "{}", watch_all.stderr);

    let unknown = bench
        .on_controller(&["agent", "session", "send", &prefix, "no-such", "x"])
        .await;
    assert_eq!(unknown.code, 1, "{}", unknown.stderr);
    let line = english.get("error-agent-session-not-found");
    assert!(unknown.stderr.contains(&line), "{}", unknown.stderr);

    for output in [&bad_name, &both, &native, &watch_all, &unknown] {
        assert!(output.stdout.is_empty(), "no output: {:?}", output.stdout);
    }
    assert_eq!(bench.list_json().await["sessions"], serde_json::json!([]));
    assert!(
        !bench
            .fixture
            .target
            .dir()
            .join("agent-sessions.json")
            .exists(),
        "no command wrote a record"
    );
}

/// A revoke closes the attachment of its Controller and keeps the
/// session.
///
/// Controller 0 starts `rv-1` and attaches one client. A second
/// Controller holds a grant too. Controller 0 also runs one command that
/// keeps SIGTERM. The revoke waits about five seconds for that command,
/// and the Session of Controller 0 lives that long. The Target revokes
/// the grant of Controller 0.
///
/// The client of Controller 0 ends within two seconds, well before the
/// revoke ends. It exits with code 1 and prints the line of the lost
/// connection. The agent process runs on. The list of the second
/// Controller reads `rv-1` as `running` with no attached client and the
/// same process. The second Controller can attach to it. Controller 0
/// gets no list any more.
///
/// Falsification: enter the flow of an agent stream under another Device
/// ID in the stream gate of `lib.rs`. The revoke then closes no flow of
/// the Controller. The client ends only with the Session, after the wait
/// for the command, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_closes_the_attachment_and_keeps_the_session() {
    let bench = Bench::start_with_controllers(2).await;
    let prefix = bench.prefix();
    let work = bench.folder("work");
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    bench.new_detached("codex-work", "rv-1", &work).await;
    assert!(bench.fakes.wait_ready("codex-work", 1, WAIT_BOUND));
    let pid = bench.fakes.pid("codex-work").expect("the PID of the agent");
    let errors = bench.folder("errors").join("rv-1.txt");
    let control = ControlClient::spawn_logged(&bench, "rv-1", &errors);
    assert_eq!(control.next_type().as_deref(), Some("attached"));
    let attached = bench.row("rv-1").await.expect("the row");
    assert_eq!(attached["attached"], 1, "{attached}");

    // One command of Controller 0 keeps SIGTERM. Its end takes the end
    // bound of a process, and the Session waits for it.
    let pid_file = bench.folder("pids").join("trapped.pid");
    let _pids = PidFileGuard(vec![pid_file.clone()]);
    let command = format!(
        "trap '' TERM; echo $$ > {}; exec sleep 600",
        pid_file.display()
    );
    let trapped = bench.fixture.start_exec(0, &["--", &command]);
    assert!(
        common::holders::wait_until(WAIT_BOUND, || {
            std::fs::read_to_string(&pid_file).is_ok_and(|text| text.trim().parse::<i32>().is_ok())
        }),
        "the command writes its PID"
    );

    let revoked_id = bench.fixture.controllers[0].device_id().full()[..12].to_string();
    let asked = Instant::now();
    let mut revoke = common::services::Fixture::command(bench.fixture.target.dir(), "C");
    revoke.args(["grant", "revoke", &revoked_id]);
    let revoke = common::services::Guard::new(revoke.spawn().expect("the lptr binary starts"));
    let code = tokio::task::block_in_place(|| control.wait_exit(STOP_BOUND));
    let attachment_took = asked.elapsed();
    assert_eq!(code, Some(1), "the client ends with exit 1");
    assert!(
        attachment_took < Duration::from_secs(2),
        "the attachment ends at the revoke: {attachment_took:?}"
    );
    let revoked = common::services::wait_for_output(revoke).await;
    let revoke_took = asked.elapsed();
    assert_eq!(revoked.code, 0, "{}", revoked.stderr);
    assert!(
        revoke_took >= Duration::from_secs(4),
        "the revoke waits for the command that keeps SIGTERM: {revoke_took:?}"
    );
    drop(trapped);
    let text = std::fs::read_to_string(&errors).expect("the error output");
    let lost = lptr::i18n::Catalog::load(&["en".parse().expect("a tag")]).get("error-session-lost");
    assert!(text.contains(&lost), "{text}");

    assert!(common::holders::alive(pid), "the agent runs on");
    let listed = bench
        .on_controller_at(1, &["agent", "session", "list", &prefix, "--json"])
        .await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("JSON");
    let rows = listed["sessions"].as_array().expect("the rows");
    assert_eq!(rows.len(), 1, "{listed}");
    assert_eq!(rows[0]["name"], "rv-1");
    assert_eq!(rows[0]["state"], "running", "{listed}");
    assert_eq!(rows[0]["attached"], 0, "the attachment is closed: {listed}");
    assert_eq!(rows[0]["pid"].as_i64(), Some(i64::from(pid)));
    assert_eq!(rows[0]["id"], attached["id"]);
    assert_eq!(bench.records()["sessions"][0]["state"], "running");
    assert_eq!(bench.fakes.starts("codex-work").len(), 1, "one start");

    let config = bench.config().display().to_string();
    let mut second = PtyClient::spawn(
        bench.fixture.controllers[1].dir(),
        &["agent", "session", "attach", &prefix, "rv-1"],
        &[(CONFIG_DIR_VAR, &config)],
        80,
        24,
    );
    assert!(
        second.wait_text("ready", START_BOUND),
        "the second Controller sees the screen: {}",
        second.screen_text()
    );
    second.type_bytes(DETACH);
    assert_eq!(
        second.wait_exit(PTY_BOUND).and_then(|status| status.code()),
        Some(0)
    );

    let refused = bench
        .on_controller(&["agent", "session", "list", &prefix, "--json"])
        .await;
    assert_eq!(
        refused.code, 1,
        "the revoked Controller: {}",
        refused.stderr
    );
}

/// A record file with one record that reads `running` and holds no
/// process. No start writes such a record.
const RUNNING_RECORD_WITHOUT_A_PROCESS: &str = r#"{
  "v": 1,
  "sessions": [
    {
      "id": "0a1b2c3d",
      "name": "task-1",
      "agent": "a-1",
      "type": "codex",
      "directory": "/work",
      "created": 1794000000000,
      "creator": { "id": "c", "short_id": "cccccccc", "name": "desk" },
      "state": "running"
    }
  ]
}
"#;

/// A record that reads `running` with no process is shown as `ended`.
///
/// The record file of the Target gets such a record by hand. The list
/// shows the session with the state `ended`, with no holder session and
/// no process ID. The record file then holds the state `ended`, and it
/// keeps the other values of the record.
///
/// Falsification: let the reconcile step keep a `running` record that
/// holds no process. The list then shows `running`, and the case goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_running_record_without_a_process_reads_ended() {
    let bench = Bench::start().await;
    let records_path = bench.fixture.target.dir().join("agent-sessions.json");
    std::fs::write(&records_path, RUNNING_RECORD_WITHOUT_A_PROCESS)
        .expect("the record file writes");
    assert_eq!(bench.records()["sessions"][0]["state"], "running");

    let row = bench.row("task-1").await.expect("the row of task-1");
    assert_eq!(row["state"], "ended", "{row}");
    assert_eq!(row["session"], serde_json::Value::Null, "{row}");
    assert_eq!(row["pid"], serde_json::Value::Null, "{row}");
    assert_eq!(row["attached"], 0, "{row}");

    let records = bench.records();
    let record = &records["sessions"][0];
    assert_eq!(record["state"], "ended", "{record}");
    assert_eq!(record["id"], "0a1b2c3d", "{record}");
    assert_eq!(record["name"], "task-1", "{record}");
    assert_eq!(record["process"], serde_json::Value::Null, "{record}");
}

/// `agent remove` is refused while a session of the Agent runs.
///
/// The session `busy-1` of the Agent runs. The removal on the Target
/// exits 1 with the `agent_busy` line, and the line names `busy-1`. The
/// Agent stays in the registry, and the session runs on. After `agent
/// session stop` the removal exits 0, and the registry holds no Agent.
///
/// A record that reads `ended` does not block a removal. The session of
/// a second Agent ends on its stop key. Its record reads `ended`, and
/// the removal of that Agent exits 0.
///
/// Falsification: give the removal a busy check that names no session.
/// The first removal then exits 0, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn agent_remove_is_refused_while_a_session_runs() {
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    let english = lptr::i18n::Catalog::load(&["en".parse().expect("a tag")]);
    let work = bench.folder("work");
    bench.add("codex-work", FakeType::Codex, Hup::Default).await;
    bench.new_detached("codex-work", "busy-1", &work).await;
    assert!(bench.fakes.wait_ready("codex-work", 1, WAIT_BOUND));
    let pid = bench.fakes.pid("codex-work").expect("the PID of the agent");

    let refused = bench.on_target(&["agent", "remove", "codex-work"]).await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    let line = english.get2("error-agent-busy", "id", "codex-work", "sessions", "busy-1");
    assert!(refused.stderr.contains(&line), "{}", refused.stderr);
    let remote = bench
        .on_controller(&["agent", "remove", &prefix, "codex-work"])
        .await;
    assert_eq!(remote.code, 1, "{}", remote.stderr);
    assert!(remote.stderr.contains(&line), "{}", remote.stderr);
    let shown = bench.on_target(&["agent", "show", "codex-work"]).await;
    assert_eq!(shown.code, 0, "the Agent stays: {}", shown.stderr);
    assert!(common::holders::alive(pid), "the session runs on");
    let row = bench.row("busy-1").await.expect("the row");
    assert_eq!(row["state"], "running", "{row}");

    let stopped = bench
        .on_controller(&["agent", "session", "stop", &prefix, "busy-1"])
        .await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
    let removed = bench.on_target(&["agent", "remove", "codex-work"]).await;
    assert_eq!(removed.code, 0, "{}", removed.stderr);
    let gone = bench.on_target(&["agent", "show", "codex-work"]).await;
    assert_eq!(gone.code, 1, "the Agent is gone: {}", gone.stdout_text());

    // An ended record holds no process, so it blocks no removal.
    bench.add("codex-two", FakeType::Codex, Hup::Default).await;
    bench.new_detached("codex-two", "ended-1", &work).await;
    assert!(bench.fakes.wait_ready("codex-two", 1, WAIT_BOUND));
    let sent = bench
        .on_controller(&["agent", "session", "send", &prefix, "ended-1", "/quit"])
        .await;
    assert_eq!(sent.code, 0, "{}", sent.stderr);
    let ended = common::holders::wait_until(WAIT_BOUND, || {
        bench.records()["sessions"]
            .as_array()
            .is_some_and(|records| {
                records
                    .iter()
                    .any(|record| record["name"] == "ended-1" && record["state"] == "ended")
            })
    });
    assert!(ended, "the record reads ended: {}", bench.records());
    let removed = bench.on_target(&["agent", "remove", "codex-two"]).await;
    assert_eq!(removed.code, 0, "{}", removed.stderr);
}

/// A removal right after a Service restart still finds the running
/// session.
///
/// The Target runs as its own process, and `task-1` runs in the holder.
/// After each restart the removal is the first command of the Target. No
/// earlier command filled the mirror of the holder. The removal from the
/// Controller exits 1 with the `agent_busy` line that names `task-1`. So
/// does the removal on the Target itself, after a second restart. The
/// Agent stays, and the session runs on. The Service tries the default
/// port first, so the case carries the `lan_` prefix.
///
/// Falsification: drop the mirror refresh of a removal in `agent.rs`.
/// The first removal then reads an empty mirror and exits 0, and the
/// case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_agent_remove_after_a_restart_is_refused() {
    let mut bench = ProcessBench::start().await;
    let pid = bench.fakes.pid("codex-work").expect("the PID");
    let line = lptr::i18n::Catalog::load(&["en".parse().expect("a tag")]).get2(
        "error-agent-busy",
        "id",
        "codex-work",
        "sessions",
        "task-1",
    );

    bench.restart();
    let remote = bench
        .run(&["agent", "remove", &bench.prefix, "codex-work"])
        .await;
    assert_eq!(
        remote.code,
        1,
        "the first command after the restart: {}{}",
        remote.stdout_text(),
        remote.stderr
    );
    assert!(remote.stderr.contains(&line), "{}", remote.stderr);

    bench.restart();
    let local = run_in(
        bench.target_dir.path(),
        &bench.config,
        &[],
        &["agent", "remove", "codex-work"],
    )
    .await;
    assert_eq!(
        local.code,
        1,
        "the first command after the second restart: {}{}",
        local.stdout_text(),
        local.stderr
    );
    assert!(local.stderr.contains(&line), "{}", local.stderr);

    assert!(common::holders::alive(pid), "the session runs on");
    let row = bench.first_row().await.expect("the row");
    assert_eq!(row["state"], "running", "{row}");
    assert_eq!(row["agent"], "codex-work");
}

/// A Service restart keeps the Agent session listed and attachable.
///
/// The Target runs as its own `lptr service run` process, with the
/// holder of the case. The Controller starts `task-1` with the Codex
/// fixture. SIGINT stops the Target, and a new start serves the same
/// data folder. A list within 10 s reads `running` with the same
/// LoopTier ID and the same holder session ID. An attach shows the screen
/// within 5 s of the attach start and within 10 s of the Service start.
/// The fixture never started again: its PID in `show` is the first one.
/// The Service tries the default port first, so the case carries the
/// `lan_` prefix.
///
/// Falsification: let `reconcile` of `agent_session.rs` end every record
/// at the first read after a start. The row then reads `ended`, and the
/// case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_a_service_restart_keeps_the_session() {
    let mut bench = ProcessBench::start().await;
    let first_pid = bench.fakes.pid("codex-work").expect("the PID");
    let before = bench.first_row().await.expect("the row");

    bench.restart();
    let back = Instant::now();
    let mut after = None;
    while back.elapsed() < Duration::from_secs(10) {
        if let Some(row) = bench.first_row().await {
            after = Some(row);
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let after = after.expect("the list answers within 10 s");
    assert_eq!(after["state"], "running", "{after}");
    assert_eq!(after["id"], before["id"]);
    assert_eq!(after["session"], before["session"]);
    let config_text = bench.config.display().to_string();
    let mut client = PtyClient::spawn(
        bench.controller.dir(),
        &["agent", "session", "attach", &bench.prefix, "task-1"],
        &[(CONFIG_DIR_VAR, &config_text)],
        80,
        24,
    );
    assert!(
        client.wait_text("ready", Duration::from_secs(5)),
        "{}",
        client.screen_text()
    );
    assert!(back.elapsed() < Duration::from_secs(10));
    client.type_bytes(DETACH);
    assert_eq!(
        client.wait_exit(PTY_BOUND).and_then(|status| status.code()),
        Some(0)
    );
    let shown = bench
        .run(&[
            "agent",
            "session",
            "show",
            &bench.prefix,
            "task-1",
            "--json",
        ])
        .await;
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("JSON");
    assert_eq!(
        shown["pid"].as_i64(),
        Some(i64::from(first_pid)),
        "the same process"
    );
    assert_eq!(bench.fakes.starts("codex-work").len(), 1, "no second start");
}

/// A terminal command right after a Service restart misses the Agent
/// session.
///
/// `terminal show task-1` gives `session_not_found` before the restart.
/// After the restart it is the first command of the Target, before any
/// mirror feed. It still gives `session_not_found`, and so does a
/// `terminal stop task-1` after it. The fixture process runs on, and the
/// row reads `running`. The Service tries the default port first, so the
/// case carries the `lan_` prefix.
///
/// Falsification: drop the mirror wait of the terminal relay in
/// `process/terminal.rs`. The first `show` then finds no Agent row, the
/// holder answers it, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_a_terminal_command_after_a_restart_misses_the_agent_session() {
    let mut bench = ProcessBench::start().await;
    let pid = bench.fakes.pid("codex-work").expect("the PID");
    let not_found = "no terminal session of that name or ID runs on the target point";
    let before = bench
        .run(&["terminal", "show", &bench.prefix, "task-1"])
        .await;
    assert_eq!(before.code, 1, "before the restart: {}", before.stderr);
    assert!(before.stderr.contains(not_found), "{}", before.stderr);

    bench.restart();
    let first = bench
        .run(&["terminal", "show", &bench.prefix, "task-1"])
        .await;
    assert_eq!(
        first.code,
        1,
        "the first command after the restart: {}{}",
        first.stdout_text(),
        first.stderr
    );
    assert!(first.stderr.contains(not_found), "{}", first.stderr);
    let stop = bench
        .run(&["terminal", "stop", &bench.prefix, "task-1"])
        .await;
    assert_eq!(stop.code, 1, "{}", stop.stderr);
    assert!(stop.stderr.contains(not_found), "{}", stop.stderr);
    assert!(common::holders::alive(pid), "the Agent session runs on");
    let row = bench.first_row().await.expect("the row");
    assert_eq!(row["state"], "running", "{row}");
}
