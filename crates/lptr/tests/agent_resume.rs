//! Command-line cases of the resume of an Agent session and of the saved
//! sessions of the agent stores.
//!
//! One Target and one Controller run inside the test process, with the
//! session holder of the case. Each Agent runs a fake agent script of
//! `common::fake_agent`. The script writes one store entry of its type
//! at each new start. A case plants the other store entries itself.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use common::fake_agent::{AgentBench as Bench, ControlClient, FakeType, Hup, store_files};
use common::log_sink::LogSink;
use common::pty::PTY_BOUND;

/// The bound of one wait of a case.
const WAIT_BOUND: Duration = Duration::from_secs(20);

/// The bound of the start of a session on a reachable Point.
const START_BOUND: Duration = Duration::from_secs(10);

/// The detach key of the default sequence: `ctrl-\` then `d`.
const DETACH: &[u8] = b"\x1cd";

/// The filter of the captured log: the debug lines of the Service.
const LOG_FILTER: &str = "info,lptr_daemon=debug";

/// The four types with a store, in the order of the type list.
const STORE_TYPES: [FakeType; 4] = [
    FakeType::Codex,
    FakeType::Claude,
    FakeType::Pi,
    FakeType::Opencode,
];

/// The time of every planted store entry: 2026-11-01T10:00:00.000Z.
const PLANTED_TIME: &str = "2026-11-01T10:00:00.000Z";

/// [`PLANTED_TIME`] in milliseconds since the Unix epoch.
const PLANTED_MILLIS: u64 = 1_793_527_200_000;

/// The resume line of an attach that started an ended session again.
const RESUME_LINE: &str = "started again with the resume form of its type";

/// The ID of the Agent of one type.
fn agent_of(kind: FakeType) -> String {
    format!("{}-1", kind.word())
}

/// The session name of the Agent of one type.
fn session_of(kind: FakeType) -> String {
    format!("task-{}", kind.word())
}

/// The work folder of the Agent of one type.
fn work_of(bench: &Bench, kind: FakeType) -> PathBuf {
    bench.folder(&format!("{}-work", agent_of(kind)))
}

/// The folder of one typed field of an Agent, as `AgentBench::add` names
/// it.
fn field_folder(bench: &Bench, agent: &str, name: &str) -> PathBuf {
    bench.folder(&format!("{agent}-{name}"))
}

/// Add the Agent of one type, start its session with `-d`, and wait
/// until its fake agent is ready.
async fn start(bench: &Bench, kind: FakeType) {
    add(bench, kind).await;
    start_added(bench, kind).await;
}

/// Add the Agent of one type.
async fn add(bench: &Bench, kind: FakeType) {
    bench.add(&agent_of(kind), kind, Hup::Default).await;
}

/// Start the session of an added Agent of one type with `-d`, and wait
/// until its fake agent is ready.
async fn start_added(bench: &Bench, kind: FakeType) {
    let agent = agent_of(kind);
    bench
        .new_detached(&agent, &session_of(kind), &work_of(bench, kind))
        .await;
    assert!(
        bench.fakes.wait_ready(&agent, 1, WAIT_BOUND),
        "{agent} starts"
    );
}

/// The JSON of `agent session show` of one session.
async fn shown(bench: &Bench, session: &str) -> serde_json::Value {
    let prefix = bench.prefix();
    let output = bench
        .on_controller(&["agent", "session", "show", &prefix, session, "--json"])
        .await;
    assert_eq!(output.code, 0, "show {session}: {}", output.stderr);
    serde_json::from_slice(&output.stdout).expect("the show is JSON")
}

/// The record of one session name in the record file of the Target.
fn record_of(bench: &Bench, name: &str) -> Option<serde_json::Value> {
    bench.records()["sessions"].as_array().and_then(|records| {
        records
            .iter()
            .find(|record| record["name"] == name)
            .cloned()
    })
}

/// The native session ID that the fake agent of one type gave its own
/// store entry.
///
/// Claude Code got the ID in `--session-id`. The Codex ID is the part of
/// the rollout file name after the time. The Pi ID is the `id` of the
/// header line. The OpenCode ID is the `id` of its list entry.
fn own_native_id(bench: &Bench, kind: FakeType) -> String {
    let agent = agent_of(kind);
    match kind {
        FakeType::Claude => {
            let args = bench.fakes.last_args(&agent);
            let flag = args
                .iter()
                .position(|arg| arg == "--session-id")
                .expect("the session ID flag");
            args[flag + 1].clone()
        }
        FakeType::Codex => {
            let files = store_files(&field_folder(bench, &agent, "codex-home"));
            let name = files[0]
                .file_name()
                .and_then(|name| name.to_str())
                .expect("the rollout name")
                .to_string();
            name["rollout-".len() + 20..name.len() - ".jsonl".len()].to_string()
        }
        FakeType::Pi => {
            let files = store_files(&field_folder(bench, &agent, "pi-sessions"));
            let text = std::fs::read_to_string(&files[0]).expect("the session file");
            let header: serde_json::Value =
                serde_json::from_str(text.lines().next().unwrap_or("")).expect("the header");
            header["id"].as_str().expect("the header ID").to_string()
        }
        FakeType::Opencode => {
            let text = std::fs::read_to_string(
                bench.fakes.state_of(&agent).join("opencode-sessions.jsonl"),
            )
            .expect("the list file");
            let entry: serde_json::Value =
                serde_json::from_str(text.lines().next().unwrap_or("")).expect("the entry");
            entry["id"].as_str().expect("the entry ID").to_string()
        }
        FakeType::Custom => unreachable!("a custom Agent has no store"),
    }
}

/// Plant one saved session in the store of the Agent of one type.
///
/// `time` is an RFC 3339 text, and `millis` is the same time in
/// milliseconds. The Codex rollout goes to a date folder of the Codex
/// home. The Claude Code transcript goes to a project folder, with the
/// time as its modification time. The Pi file goes directly to the
/// session folder. The OpenCode entry goes to the list file of the fake
/// agent.
fn plant(bench: &Bench, kind: FakeType, id: &str, directory: &str, time: &str, millis: u64) {
    let agent = agent_of(kind);
    match kind {
        FakeType::Codex => {
            let folder = field_folder(bench, &agent, "codex-home").join("sessions/2026/11/01");
            std::fs::create_dir_all(&folder).expect("the date folder");
            std::fs::write(
                folder.join(format!("rollout-2026-11-01T02-00-00-{id}.jsonl")),
                format!(
                    "{{\"type\":\"session_meta\",\"payload\":{{\"cwd\":\"{directory}\",\"timestamp\":\"{time}\"}}}}\n"
                ),
            )
            .expect("the rollout writes");
        }
        FakeType::Claude => {
            let folder = field_folder(bench, &agent, "claude").join("projects/-planted");
            std::fs::create_dir_all(&folder).expect("the project folder");
            let path = folder.join(format!("{id}.jsonl"));
            std::fs::write(
                &path,
                format!(
                    "{{\"type\":\"summary\"}}\n{{\"type\":\"user\",\"cwd\":\"{directory}\"}}\n"
                ),
            )
            .expect("the transcript writes");
            std::fs::File::options()
                .write(true)
                .open(&path)
                .expect("the transcript opens")
                .set_modified(UNIX_EPOCH + Duration::from_millis(millis))
                .expect("the time sets");
        }
        FakeType::Pi => {
            plant_pi(
                &field_folder(bench, &agent, "pi-sessions"),
                id,
                directory,
                time,
            );
        }
        FakeType::Opencode => {
            use std::io::Write;
            let mut list = std::fs::File::options()
                .create(true)
                .append(true)
                .open(bench.fakes.state_of(&agent).join("opencode-sessions.jsonl"))
                .expect("the list file opens");
            writeln!(
                list,
                "{{\"id\":\"{id}\",\"title\":\"planted\",\"updated\":{millis},\"created\":{millis},\"projectId\":\"global\",\"directory\":\"{directory}\"}}"
            )
            .expect("the entry writes");
        }
        FakeType::Custom => unreachable!("a custom Agent has no store"),
    }
}

/// Plant one Pi session file with a version 3 header in a folder.
fn plant_pi(folder: &Path, id: &str, directory: &str, time: &str) {
    std::fs::create_dir_all(folder).expect("the session folder");
    std::fs::write(
        folder.join(format!("2026-11-01T10-00-00-000Z_{id}.jsonl")),
        format!(
            "{{\"type\":\"session\",\"version\":3,\"id\":\"{id}\",\"timestamp\":\"{time}\",\"cwd\":\"{directory}\"}}\n"
        ),
    )
    .expect("the session file writes");
}

/// Send the stop key of its type to one session. Then wait until the
/// record file reads `ended` with no process.
///
/// The wait reads the record file alone. No command runs in it, so the
/// state comes from the end of the process itself.
async fn end_by_stop_key(bench: &Bench, kind: FakeType, session: &str) {
    let prefix = bench.prefix();
    // `send` adds the Enter key. The Codex stop key is `/quit` and Enter.
    let keys = match kind {
        FakeType::Codex | FakeType::Custom => "/quit",
        FakeType::Claude => "\u{4}\u{4}",
        FakeType::Pi | FakeType::Opencode => "\u{4}",
    };
    let sent = bench
        .on_controller(&["agent", "session", "send", &prefix, session, keys])
        .await;
    assert_eq!(sent.code, 0, "the stop key of {session}: {}", sent.stderr);
    let ended = common::holders::wait_until(WAIT_BOUND, || {
        record_of(bench, session)
            .is_some_and(|record| record["state"] == "ended" && record.get("process").is_none())
    });
    assert!(
        ended,
        "the record of {session} reads ended with no command: {}",
        bench.records()
    );
}

/// The native session ID is stored per type.
///
/// One session of each of the four types with a store runs, and one
/// custom session. Each fake agent wrote its store entry with the session
/// directory. The case then plants a newer entry of another directory in
/// each store. `show` within 3 s of the start gives the ID of the own
/// entry. Claude Code shows the UUID of `--session-id`. Codex shows the
/// ID of the rollout file name. Pi shows the `id` of the header line.
/// OpenCode shows the `id` of its list answer. The planted entry of the other
/// directory is not taken. The record file holds each `native_id`. The
/// text form of `show` prints the ID, and the custom session shows `-`.
/// The read of the OpenCode ID ran one list call, in the session
/// directory. A second OpenCode session starts in another directory.
/// Its read is one more call, in that directory alone. The first session
/// holds its ID.
///
/// Falsification: drop the directory match of `pick_native_id` in
/// `agent_session.rs`. Each record then takes the newer planted entry,
/// and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_type_stores_its_native_id() {
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    let later = "2099-01-01T00:00:00.000Z";
    let later_millis = 4_070_908_800_000;
    for kind in STORE_TYPES {
        // The 3 s count from the start of the session, not from the add.
        add(&bench, kind).await;
        let started_at = Instant::now();
        start_added(&bench, kind).await;
        let session = session_of(kind);
        let own = own_native_id(&bench, kind);
        plant(
            &bench,
            kind,
            "planted-other",
            "/planted/other",
            later,
            later_millis,
        );
        let json = shown(&bench, &session).await;
        assert!(
            started_at.elapsed() < Duration::from_secs(3),
            "{session}: the show comes within 3 s of the start: {:?}",
            started_at.elapsed()
        );
        assert_eq!(json["native_id"], own, "{session}: {json}");
        let record = record_of(&bench, &session).expect("the record");
        assert_eq!(record["native_id"], own, "{session}: {record}");
        assert_eq!(record["state"], "running");
        let text = bench
            .on_controller(&["agent", "session", "show", &prefix, &session])
            .await;
        assert_eq!(text.code, 0, "{}", text.stderr);
        assert!(
            text.stdout_text()
                .lines()
                .any(|line| line.starts_with("Native ID:") && line.ends_with(&own)),
            "{session}: {}",
            text.stdout_text()
        );
    }

    let opencode_work = work_of(&bench, FakeType::Opencode)
        .canonicalize()
        .expect("the work folder resolves")
        .display()
        .to_string();
    assert_eq!(
        list_calls(&bench, &agent_of(FakeType::Opencode)),
        vec![(
            opencode_work,
            "session list --format json -n 10000".to_string()
        )],
        "the native ID read is one list call in the session directory"
    );
    let opencode = agent_of(FakeType::Opencode);
    let second_work = bench.folder("opencode-second");
    bench
        .new_detached(&opencode, "task-opencode-2", &second_work)
        .await;
    assert!(bench.fakes.wait_ready(&opencode, 2, WAIT_BOUND));
    // The Agent gets one read per second, and its last read is recent.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let second = shown(&bench, "task-opencode-2").await;
    assert!(second["native_id"].is_string(), "{second}");
    assert_ne!(
        second["native_id"],
        shown(&bench, &session_of(FakeType::Opencode)).await["native_id"],
        "each session holds its own ID"
    );
    let calls = list_calls(&bench, &opencode);
    assert_eq!(calls.len(), 2, "one more list call: {calls:?}");
    assert_eq!(
        calls[1].0,
        second_work
            .canonicalize()
            .expect("the second folder resolves")
            .display()
            .to_string(),
        "the call runs in the directory of the session that misses its ID"
    );

    bench.add("my-1", FakeType::Custom, Hup::Default).await;
    bench
        .new_detached("my-1", "task-custom", &bench.folder("my-work"))
        .await;
    assert!(bench.fakes.wait_ready("my-1", 1, WAIT_BOUND));
    let json = shown(&bench, "task-custom").await;
    assert!(json.get("native_id").is_none(), "{json}");
    let text = bench
        .on_controller(&["agent", "session", "show", &prefix, "task-custom"])
        .await;
    assert!(
        text.stdout_text()
            .lines()
            .any(|line| line.starts_with("Native ID:") && line.trim_end().ends_with('-')),
        "{}",
        text.stdout_text()
    );
    let record = record_of(&bench, "task-custom").expect("the custom record");
    assert!(record.get("native_id").is_none(), "{record}");
}

/// The list calls of the OpenCode fake agent: the working folder and the
/// arguments of each.
fn list_calls(bench: &Bench, agent: &str) -> Vec<(String, String)> {
    std::fs::read_to_string(bench.fakes.state_of(agent).join("opencode-list-calls.txt"))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.split_once('|'))
        .map(|(folder, args)| (folder.to_string(), args.to_string()))
        .collect()
}

/// The native ID read of one Agent runs at most once per second.
///
/// The OpenCode fake agent of `task-opencode` wrote no store entry, so
/// its record never gets a native ID. Each `show` needs the ID. One read
/// of the store is one list call, in the session directory. No call runs
/// in a folder of the data folder. Each call has the arguments `session
/// list --format json -n 10000`. Five `show` commands in a row give at
/// most one read per started second. After a wait of more than one
/// second, the next `show` reads the store again.
///
/// Falsification: set `NATIVE_READ_GAP` of `agent_session.rs` to zero.
/// Each `show` then reads the store, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_native_id_read_runs_at_most_once_per_second() {
    let bench = Bench::start().await;
    let kind = FakeType::Opencode;
    let agent = agent_of(kind);
    let session = session_of(kind);
    bench.add(&agent, kind, Hup::Default).await;
    std::fs::write(bench.fakes.state_of(&agent).join("no-store"), "").expect("the mark");
    let work = work_of(&bench, kind);
    bench.new_detached(&agent, &session, &work).await;
    assert!(bench.fakes.wait_ready(&agent, 1, WAIT_BOUND));
    assert!(
        list_calls(&bench, &agent).is_empty(),
        "a start reads no store"
    );

    let started = Instant::now();
    for _ in 0..5 {
        let json = shown(&bench, &session).await;
        assert!(json.get("native_id").is_none(), "{json}");
    }
    let elapsed = started.elapsed();
    let calls = list_calls(&bench, &agent);
    let reads = calls.len();
    assert!(reads >= 1, "the first show reads the store");
    assert!(
        u64::try_from(reads).unwrap_or(u64::MAX) <= 1 + elapsed.as_secs(),
        "{reads} reads in {elapsed:?}: at most one per second"
    );
    let work_text = work
        .canonicalize()
        .expect("the work folder resolves")
        .display()
        .to_string();
    for (folder, args) in &calls {
        assert_eq!(
            *folder, work_text,
            "each call runs in the session directory"
        );
        assert_eq!(args, "session list --format json -n 10000");
    }

    tokio::time::sleep(Duration::from_millis(1_100)).await;
    shown(&bench, &session).await;
    assert_eq!(
        list_calls(&bench, &agent).len(),
        calls.len() + 1,
        "a show after the gap reads the store once more"
    );
}

/// The arguments of the resume form of one type, for one native ID.
fn resume_args(bench: &Bench, kind: FakeType, native: &str) -> Vec<String> {
    let agent = agent_of(kind);
    let words: Vec<String> = match kind {
        FakeType::Codex => vec![
            "resume".into(),
            "--disable".into(),
            "daemon_auto_start".into(),
            "--profile".into(),
            "work".into(),
            native.into(),
        ],
        FakeType::Claude => vec![
            "--resume".into(),
            native.into(),
            "--permission-mode".into(),
            "plan".into(),
        ],
        FakeType::Pi => vec![
            "--session".into(),
            native.into(),
            "--session-dir".into(),
            field_folder(bench, &agent, "pi-sessions")
                .display()
                .to_string(),
            "--provider".into(),
            "anthropic".into(),
            "--model".into(),
            "claude-sonnet".into(),
            "--thinking".into(),
            "low".into(),
        ],
        FakeType::Opencode => vec!["--session".into(), native.into()],
        FakeType::Custom => unreachable!("a custom Agent has no resume form"),
    };
    words
}

/// The mapped variable of one type and the folder that it names.
fn mapped_variable(bench: &Bench, kind: FakeType) -> (&'static str, PathBuf) {
    let agent = agent_of(kind);
    match kind {
        FakeType::Codex => ("CODEX_HOME", field_folder(bench, &agent, "codex-home")),
        FakeType::Claude => ("CLAUDE_CONFIG_DIR", field_folder(bench, &agent, "claude")),
        FakeType::Pi => ("PI_CODING_AGENT_DIR", field_folder(bench, &agent, "pi")),
        FakeType::Opencode => (
            "OPENCODE_CONFIG",
            field_folder(bench, &agent, "opencode.json"),
        ),
        FakeType::Custom => unreachable!("a custom Agent maps no variable"),
    }
}

/// The first update of a raw `agent_session_attach` call on the
/// Controller, as its IPC body.
async fn first_attach_update(bench: &Bench, session: &str) -> lptr_ipc::AgentSessionResumed {
    let params = lptr_ipc::AgentSessionAttachParams {
        point: Some(bench.prefix()),
        session: session.to_string(),
        agent: None,
        cols: None,
        rows: None,
        control: true,
        network: None,
    };
    let body = lptr_ipc::encode_body(&params).expect("the params encode");
    let (mut reader, mut writer) =
        lptr::client::open_connection(bench.fixture.controllers[0].dir())
            .await
            .expect("the IPC connection");
    lptr::client::send_request(&mut writer, lptr_ipc::CMD_AGENT_SESSION_ATTACH, &body)
        .await
        .expect("the request");
    let first = tokio::time::timeout(WAIT_BOUND, lptr::client::read_first_server_msg(&mut reader))
        .await
        .expect("the first message comes within the bound")
        .expect("the first message");
    match first {
        lptr_ipc::ServerMsg::Update { body } => {
            lptr_ipc::decode_body(&body).expect("the update is the resumed answer")
        }
        other => panic!("the first message is no update: {other:?}"),
    }
    // The drop of the connection detaches the client.
}

/// `attach` after the end of the process runs the resume form of the
/// type.
///
/// One session of each of the four types runs and holds its native ID.
/// The fake agent of each exits on its stop key. The record file then
/// reads `ended` with no process, before any command reads it. `list`
/// reads `ended` with ATTACHED 0.
///
/// The attach of each type starts the fake agent again, in the session
/// directory. The start has the mapped variable and the marker variable. The
/// arguments are the resume form of the type. They are `resume --disable
/// daemon_auto_start --profile work <id>`, `--resume <id>` and the typed
/// flag, and `--session <id>` and the typed flags. The first two types
/// attach under a pty: the resume line prints before the screen shows
/// `ready`. The third type attaches through a raw IPC call. Its first
/// update is `resumed` with `resumed: true`. The update holds the
/// LoopTier ID and the new holder session. The fourth type attaches with `--control`, which
/// prints the resume line on its error output.
///
/// `show` then reads `running`, the same LoopTier ID and name, the same
/// native ID, and a new holder session ID. A second attach of the
/// running record shows the screen, prints no resume line, and starts no
/// further process.
///
/// Falsification: let `resume_form` of `launch.rs` put the ID of a
/// resume flag after the launch flags. The arguments of the second type
/// then start with the typed flag, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attach_after_the_end_runs_the_resume_form() {
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    let errors = bench.folder("errors");
    for kind in STORE_TYPES {
        let agent = agent_of(kind);
        let session = session_of(kind);
        start(&bench, kind).await;
        let before = shown(&bench, &session).await;
        let native = before["native_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{session} holds its native ID: {before}"))
            .to_string();
        end_by_stop_key(&bench, kind, &session).await;
        let row = bench.row(&session).await.expect("the row");
        assert_eq!(row["state"], "ended", "{row}");
        assert_eq!(row["attached"], 0, "{row}");
        assert!(row.get("session").is_none(), "{row}");

        // The attach that resumes: one form per type.
        match kind {
            FakeType::Codex | FakeType::Claude => {
                let mut client = bench.pty(&["agent", "session", "attach", &prefix, &session]);
                assert!(
                    client.wait_text("ready", START_BOUND),
                    "{session}: the screen of the resumed agent: {}",
                    client.screen_text()
                );
                assert!(
                    client.raw_text().contains(RESUME_LINE),
                    "{session}: the interactive attach prints the resume line: {}",
                    client.raw_text()
                );
                client.type_bytes(DETACH);
                assert_eq!(
                    client.wait_exit(PTY_BOUND).and_then(|status| status.code()),
                    Some(0),
                    "{session}: the detach"
                );
            }
            FakeType::Pi => {
                let update = first_attach_update(&bench, &session).await;
                assert!(update.resumed, "{session}: the first update: {update:?}");
                assert_eq!(update.id, before["id"].as_str().unwrap_or(""));
                assert_ne!(update.session, before["session"].as_str().unwrap_or(""));
            }
            _ => {
                let file = errors.join(format!("{session}.txt"));
                let control = ControlClient::spawn_logged(&bench, &session, &file);
                assert_eq!(control.next_type().as_deref(), Some("attached"));
                assert_eq!(control.detach(), Some(0));
                let text = std::fs::read_to_string(&file).expect("the error output");
                assert!(text.contains(RESUME_LINE), "{session}: {text}");
            }
        }
        assert!(
            bench.fakes.wait_ready(&agent, 2, WAIT_BOUND),
            "{agent} starts again"
        );
        assert_eq!(
            bench.fakes.last_args(&agent),
            resume_args(&bench, kind, &native),
            "{agent}: the resume form"
        );
        assert_eq!(
            bench.fakes.last(&agent, "resume").as_deref(),
            Some(native.as_str())
        );
        assert_eq!(
            bench.fakes.last(&agent, "PWD").as_deref(),
            Some(work_of(&bench, kind).display().to_string().as_str()),
            "{agent}: the session directory"
        );
        let (variable, folder) = mapped_variable(&bench, kind);
        assert_eq!(
            bench.fakes.last(&agent, variable).as_deref(),
            Some(folder.display().to_string().as_str()),
            "{agent}: the mapped variable"
        );
        assert_eq!(
            bench.fakes.last(&agent, "LPTR_FAKE_MARK").as_deref(),
            Some("m")
        );

        let after = shown(&bench, &session).await;
        assert_eq!(after["state"], "running", "{after}");
        assert_eq!(after["id"], before["id"], "the LoopTier ID stays");
        assert_eq!(after["name"], before["name"], "the name stays");
        assert_eq!(after["native_id"], before["native_id"]);
        assert!(after["session"].is_string(), "{after}");
        assert_ne!(
            after["session"], before["session"],
            "the holder session is new"
        );
        assert_eq!(
            after["pid"].as_i64(),
            bench.fakes.pid(&agent).map(i64::from),
            "the PID is the one of the resumed agent"
        );

        // A running record attaches with no further process.
        let mut again = bench.pty(&["agent", "session", "attach", &prefix, &session]);
        assert!(
            again.wait_text("ready", START_BOUND),
            "{session}: the screen of the running agent: {}",
            again.screen_text()
        );
        assert!(
            !again.raw_text().contains(RESUME_LINE),
            "{session}: a running record has no resume line: {}",
            again.raw_text()
        );
        again.type_bytes(DETACH);
        assert_eq!(
            again.wait_exit(PTY_BOUND).and_then(|status| status.code()),
            Some(0)
        );
        assert_eq!(bench.fakes.starts(&agent).len(), 2, "{agent}: two starts");
        assert_eq!(
            shown(&bench, &session).await["session"],
            after["session"],
            "the second attach keeps the holder session"
        );
    }
}

/// Run `attach --control` of one session as a plain command, and answer
/// its output. A refused attach ends at once.
async fn refused_attach(bench: &Bench, session: &str) -> common::services::Output {
    let prefix = bench.prefix();
    bench
        .on_controller(&["agent", "session", "attach", "--control", &prefix, session])
        .await
}

/// Check that no Agent process runs on the Target.
async fn assert_no_agent_process(bench: &Bench) {
    let listed = bench
        .on_target(&["process", "list", "--type", "agent", "--json"])
        .await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("JSON");
    assert_eq!(
        listed["processes"].as_array().map(Vec::len),
        Some(0),
        "{listed}"
    );
}

/// A custom Agent has no resume form.
///
/// The custom session `task-custom` ends on its stop key, and `list`
/// reads `ended`. `attach` exits 1 with the `no_resume_form` line. The
/// record stays `ended` with no process, the script started once, and no
/// Agent process runs.
///
/// Falsification: drop the custom check of `resume` in
/// `agent_session.rs`. The attach then answers `native_id_unknown`, and
/// the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_custom_session_refuses_the_resume() {
    let bench = Bench::start().await;
    bench.add("my-1", FakeType::Custom, Hup::Default).await;
    bench
        .new_detached("my-1", "task-custom", &bench.folder("my-work"))
        .await;
    assert!(bench.fakes.wait_ready("my-1", 1, WAIT_BOUND));
    end_by_stop_key(&bench, FakeType::Custom, "task-custom").await;
    assert_eq!(
        bench.row("task-custom").await.expect("the row")["state"],
        "ended"
    );

    let refused = refused_attach(&bench, "task-custom").await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert!(
        refused
            .stderr
            .contains("a custom Agent has no resume form, so its session cannot start again"),
        "{}",
        refused.stderr
    );
    let row = bench.row("task-custom").await.expect("the row");
    assert_eq!(row["state"], "ended", "{row}");
    let record = record_of(&bench, "task-custom").expect("the record");
    assert_eq!(record["state"], "ended");
    assert!(record.get("process").is_none(), "{record}");
    assert_eq!(bench.fakes.starts("my-1").len(), 1, "no second start");
    assert_no_agent_process(&bench).await;
}

/// A record without a native ID refuses the resume.
///
/// The Codex fake agent of `task-1` writes no store entry, so the store
/// folder of its home never exists. Its session ends on its stop key.
/// `attach` exits 1 with the `native_id_unknown` line. The record stays
/// `ended` with no native ID, the script started once, and no Agent
/// process runs. The log holds a debug line of the failed store read. It
/// names the Agent and the code, and no path.
///
/// Falsification: let `resume` of `agent_session.rs` start the launch
/// form when the record holds no native ID. The script then starts
/// again, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_without_a_native_id_refuses_the_resume() {
    let sink = LogSink::install_with(LOG_FILTER);
    let bench = Bench::start().await;
    let agent = agent_of(FakeType::Codex);
    bench.add(&agent, FakeType::Codex, Hup::Default).await;
    std::fs::write(bench.fakes.state_of(&agent).join("no-store"), "").expect("the mark");
    let work = work_of(&bench, FakeType::Codex);
    bench.new_detached(&agent, "task-1", &work).await;
    assert!(bench.fakes.wait_ready(&agent, 1, WAIT_BOUND));
    end_by_stop_key(&bench, FakeType::Codex, "task-1").await;
    assert_eq!(
        bench.row("task-1").await.expect("the row")["state"],
        "ended"
    );

    let refused = refused_attach(&bench, "task-1").await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert!(
        refused
            .stderr
            .contains("the native session ID of this session is unknown"),
        "{}",
        refused.stderr
    );
    let record = record_of(&bench, "task-1").expect("the record");
    assert_eq!(record["state"], "ended");
    assert!(record.get("process").is_none(), "{record}");
    assert!(record.get("native_id").is_none(), "{record}");
    assert_eq!(bench.fakes.starts(&agent).len(), 1, "no second start");
    assert_no_agent_process(&bench).await;

    let failures = sink.lines_with("agent store read failed");
    assert!(!failures.is_empty(), "the failed read gives a debug line");
    let home = field_folder(&bench, &agent, "codex-home")
        .display()
        .to_string();
    for line in &failures {
        assert!(line.contains(&agent), "{line}");
        assert!(line.contains("store_unreadable"), "{line}");
        assert!(!line.contains(&home), "no path of the home: {line}");
    }
}

/// The saved rows of a `list --all` JSON document.
fn saved_rows(json: &serde_json::Value) -> Vec<serde_json::Value> {
    json["saved"].as_array().cloned().unwrap_or_default()
}

/// `list --all` adds the saved sessions of each store layout.
///
/// Five Agents stand for the five layouts. They are Codex, Claude Code,
/// Pi with a session folder, Pi with the default store, and OpenCode. Each store
/// holds two entries. The fake agent of a running session wrote one, and
/// its record holds that native ID. The case planted the other one.
///
/// The table of `list --all` shows one saved row per store. The row
/// holds the Agent ID, the planted native ID, its directory, its time,
/// and the state `saved`. The entry that a record holds shows in its
/// session row alone. `--all --json` carries each saved row with
/// `agent`, `type`, `native_id`, `directory`, and `created`, and no
/// warning. `--all --agent` keeps the rows and the store of one Agent. A
/// list without `--all` has no saved row.
///
/// Falsification: drop the held filter of `records_and_saved` in
/// `agent_session.rs`. The entry of each record then shows as a saved row
/// too, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_all_adds_the_saved_sessions_of_each_layout() {
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    // (the Agent ID, the type word, the planted ID, the planted directory)
    let mut planted: Vec<(String, &str, String, String)> = Vec::new();
    for kind in STORE_TYPES {
        start(&bench, kind).await;
        let id = format!("planted-{}", kind.word());
        let directory = format!("/planted/{}", kind.word());
        plant(&bench, kind, &id, &directory, PLANTED_TIME, PLANTED_MILLIS);
        planted.push((agent_of(kind), kind.word(), id, directory));
    }
    // The fifth layout: a Pi Agent with an agent folder and no session
    // folder. Its store is `sessions/--<path>--/` of the agent folder.
    let script = bench.fakes.write("pi-2", FakeType::Pi, Hup::Default);
    let agent_dir = bench.folder("pi-2-agent");
    let added = bench
        .on_target(&[
            "agent",
            "add",
            "pi-2",
            "--type",
            "pi",
            "--name",
            "pi-2",
            "--exec",
            &script.display().to_string(),
            "--agent-dir",
            &agent_dir.display().to_string(),
        ])
        .await;
    assert_eq!(added.code, 0, "{}", added.stderr);
    let pi_work = bench.folder("pi-2-work");
    bench.new_detached("pi-2", "task-pi-2", &pi_work).await;
    assert!(bench.fakes.wait_ready("pi-2", 1, WAIT_BOUND));
    let own_files = store_files(&agent_dir.join("sessions"));
    assert_eq!(own_files.len(), 1, "{own_files:?}");
    let own_folder = own_files[0]
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .unwrap_or("");
    assert!(
        own_folder.starts_with("--") && own_folder.ends_with("--"),
        "the default store has a path folder: {own_folder}"
    );
    plant_pi(
        &agent_dir.join("sessions/--planted-pi-2--"),
        "planted-pi-2",
        "/planted/pi-2",
        PLANTED_TIME,
    );
    planted.push((
        "pi-2".to_string(),
        "pi",
        "planted-pi-2".to_string(),
        "/planted/pi-2".to_string(),
    ));

    let json = bench
        .on_controller(&["agent", "session", "list", &prefix, "--all", "--json"])
        .await;
    assert_eq!(json.code, 0, "{}", json.stderr);
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).expect("JSON");
    assert_eq!(json["warnings"], serde_json::json!([]), "{json}");
    let sessions = json["sessions"].as_array().expect("the session rows");
    assert_eq!(sessions.len(), 5, "{json}");
    let saved = saved_rows(&json);
    assert_eq!(saved.len(), 5, "one saved row per store: {json}");
    for (agent, word, id, directory) in &planted {
        let row = saved
            .iter()
            .find(|row| row["agent"] == agent.as_str())
            .unwrap_or_else(|| panic!("the saved row of {agent}: {json}"));
        assert_eq!(row["type"], *word, "{row}");
        assert_eq!(row["native_id"], id.as_str(), "{row}");
        assert_eq!(row["directory"], directory.as_str(), "{row}");
        assert_eq!(row["created"].as_u64(), Some(PLANTED_MILLIS), "{row}");
        // The entry of the record shows in the session row alone.
        let held = sessions
            .iter()
            .find(|session| session["agent"] == agent.as_str())
            .and_then(|session| session["native_id"].as_str())
            .unwrap_or_else(|| panic!("the record of {agent} holds its native ID: {json}"));
        assert_ne!(held, id.as_str());
        assert!(
            saved.iter().all(|row| row["native_id"] != held),
            "the held entry of {agent} is not repeated: {json}"
        );
    }

    let table = bench
        .on_controller(&["agent", "session", "list", &prefix, "--all"])
        .await;
    assert_eq!(table.code, 0, "{}", table.stderr);
    assert!(table.stderr.is_empty(), "no warning: {}", table.stderr);
    let lines = table.lines();
    let time = lptr_daemon::format_unix_time(PLANTED_MILLIS / 1000);
    for (agent, _, id, directory) in &planted {
        let row = lines
            .iter()
            .find(|line| line.trim_end().ends_with(id.as_str()))
            .unwrap_or_else(|| panic!("the saved row of {id}: {}", table.stdout_text()));
        for cell in [agent.as_str(), directory.as_str(), time.as_str(), "saved"] {
            assert!(row.contains(cell), "the cell {cell}: {row}");
        }
    }
    assert_eq!(
        lines.iter().filter(|line| line.contains("saved")).count(),
        5,
        "{}",
        table.stdout_text()
    );
    assert_eq!(
        lines.iter().filter(|line| line.contains("running")).count(),
        5,
        "{}",
        table.stdout_text()
    );

    let codex = agent_of(FakeType::Codex);
    let one = bench
        .on_controller(&[
            "agent", "session", "list", &prefix, "--all", "--agent", &codex, "--json",
        ])
        .await;
    assert_eq!(one.code, 0, "{}", one.stderr);
    let one: serde_json::Value = serde_json::from_slice(&one.stdout).expect("JSON");
    let saved = saved_rows(&one);
    assert_eq!(saved.len(), 1, "{one}");
    assert_eq!(saved[0]["agent"], codex.as_str());
    assert_eq!(saved[0]["native_id"], "planted-codex");
    assert_eq!(one["sessions"].as_array().map(Vec::len), Some(1), "{one}");

    let plain = bench.list_json().await;
    assert_eq!(plain["saved"], serde_json::json!([]));
    assert_eq!(plain["sessions"].as_array().map(Vec::len), Some(5));
}

/// `attach @<native-id> --agent` starts a new session from a saved one.
///
/// The Codex store holds one planted session of the folder `saved-work`.
/// No record exists. The attach under a pty shows the screen of the fake
/// agent. The script started with the resume form in that folder. `list`
/// shows one `running` session with a generated name and that native ID.
/// `--all` shows no saved row for it. A second attach of the same
/// form enters that session and starts no further process. An ID that
/// the store does not hold exits 1 with the `session_not_found` line and
/// starts nothing. The form without `--agent` exits 2 before any start.
/// The attach of the saved session prints no resume line: no record that
/// read `ended` started again.
///
/// The store also holds a rollout whose name gives an ID with a leading
/// `-`. It is no saved row, and an attach with that ID exits 1 with the
/// `session_not_found` line. A second Agent has no store folder. An
/// attach of the `@` form for it exits 1 with the `store_unreadable`
/// line. That line names the Agent and the path.
///
/// Falsification: let `start_saved` of `agent_session.rs` take the
/// home in place of the directory of the saved entry. The script then starts in another folder, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attach_at_native_id_starts_a_new_session() {
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    let agent = agent_of(FakeType::Codex);
    bench.add(&agent, FakeType::Codex, Hup::Default).await;
    let saved_work = bench.folder("saved-work");
    let native = "0a1b2c3d-0000-7000-8000-00000000beef";
    plant(
        &bench,
        FakeType::Codex,
        native,
        &saved_work.display().to_string(),
        PLANTED_TIME,
        PLANTED_MILLIS,
    );
    let selector = format!("@{native}");
    let english = lptr::i18n::Catalog::load(&["en".parse().expect("a tag")]);
    let not_found = english.get("error-agent-session-not-found");

    // An ID that reads as an option is no entry of the store.
    let option_id = "--dangerously-bypass-approvals-and-sandbox";
    plant(
        &bench,
        FakeType::Codex,
        option_id,
        &saved_work.display().to_string(),
        PLANTED_TIME,
        PLANTED_MILLIS,
    );
    let listed = bench
        .on_controller(&["agent", "session", "list", &prefix, "--all", "--json"])
        .await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("JSON");
    let saved_ids: Vec<&str> = listed["saved"]
        .as_array()
        .expect("the saved rows")
        .iter()
        .filter_map(|row| row["native_id"].as_str())
        .collect();
    assert_eq!(saved_ids, [native], "the option-like ID is no row");
    let option = bench
        .on_controller(&[
            "agent",
            "session",
            "attach",
            "--control",
            &prefix,
            &format!("@{option_id}"),
            "--agent",
            &agent,
        ])
        .await;
    assert_eq!(option.code, 1, "{}", option.stderr);
    assert!(option.stderr.contains(&not_found), "{}", option.stderr);

    // An Agent whose store does not read.
    let other = "codex-2";
    bench.add(other, FakeType::Codex, Hup::Default).await;
    let unreadable = bench
        .on_controller(&[
            "agent",
            "session",
            "attach",
            "--control",
            &prefix,
            &selector,
            "--agent",
            other,
        ])
        .await;
    assert_eq!(unreadable.code, 1, "{}", unreadable.stderr);
    let store = field_folder(&bench, other, "codex-home").join("sessions");
    let line = english.get2(
        "msg-agent-store-warning",
        "agent",
        other,
        "detail",
        &store.display().to_string(),
    );
    assert!(unreadable.stderr.contains(&line), "{}", unreadable.stderr);
    assert!(bench.fakes.starts(other).is_empty(), "nothing started");

    let without = bench
        .on_controller(&["agent", "session", "attach", &prefix, &selector])
        .await;
    assert_eq!(without.code, 2, "{}", without.stderr);
    assert!(
        without.stderr.contains("needs --agent"),
        "{}",
        without.stderr
    );
    let unknown = bench
        .on_controller(&[
            "agent",
            "session",
            "attach",
            "--control",
            &prefix,
            "@no-such-id",
            "--agent",
            &agent,
        ])
        .await;
    assert_eq!(unknown.code, 1, "{}", unknown.stderr);
    assert!(unknown.stderr.contains(&not_found), "{}", unknown.stderr);
    assert!(bench.fakes.starts(&agent).is_empty(), "nothing started yet");
    assert!(
        bench.records()["sessions"]
            .as_array()
            .is_none_or(Vec::is_empty)
    );

    let mut client = bench.pty(&[
        "agent", "session", "attach", &prefix, &selector, "--agent", &agent,
    ]);
    assert!(
        client.wait_text("ready", START_BOUND),
        "the screen of the saved session: {}",
        client.screen_text()
    );
    client.type_bytes(DETACH);
    assert_eq!(
        client.wait_exit(PTY_BOUND).and_then(|status| status.code()),
        Some(0)
    );
    assert!(
        !client.raw_text().contains(RESUME_LINE),
        "a saved session is a new session, with no resume line: {}",
        client.raw_text()
    );
    assert_eq!(
        bench.fakes.last_args(&agent),
        [
            "resume",
            "--disable",
            "daemon_auto_start",
            "--profile",
            "work",
            native
        ],
        "the resume form"
    );
    assert_eq!(
        bench.fakes.last(&agent, "PWD").as_deref(),
        Some(saved_work.display().to_string().as_str()),
        "the directory of the saved entry"
    );

    let listed = bench
        .on_controller(&["agent", "session", "list", &prefix, "--all", "--json"])
        .await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("JSON");
    let sessions = listed["sessions"].as_array().expect("the rows");
    assert_eq!(sessions.len(), 1, "{listed}");
    let row = &sessions[0];
    assert_eq!(row["state"], "running", "{row}");
    assert_eq!(row["native_id"], native, "{row}");
    assert_eq!(row["agent"], agent.as_str());
    assert_eq!(row["directory"], saved_work.display().to_string());
    assert_eq!(row["name"], "0", "a generated name: {row}");
    assert!(
        saved_rows(&listed).is_empty(),
        "the record holds the saved entry now: {listed}"
    );

    let mut again = bench.pty(&[
        "agent", "session", "attach", &prefix, &selector, "--agent", &agent,
    ]);
    assert!(
        again.wait_text("ready", START_BOUND),
        "the second attach enters the session: {}",
        again.screen_text()
    );
    again.type_bytes(DETACH);
    assert_eq!(
        again.wait_exit(PTY_BOUND).and_then(|status| status.code()),
        Some(0)
    );
    assert_eq!(bench.fakes.starts(&agent).len(), 1, "one start");
    assert_eq!(
        bench.records()["sessions"].as_array().map(Vec::len),
        Some(1)
    );
}

/// `list --all` shows the 200 newest saved sessions of an Agent, and
/// `attach @<native-id>` finds an older one.
///
/// The Codex store holds 203 saved sessions, each with its own time. The
/// Pi store holds two. `list --all --json` carries 200 saved rows of the
/// Codex Agent: the 200 newest, newest first. One warning of that Agent
/// has the code `saved_left_out` and the count 3. The Pi Agent keeps its
/// two rows and has no warning. The table form exits 0 and prints the
/// count line of the Codex Agent on its error output. `--agent` of the Pi
/// Agent gives no warning line.
///
/// The oldest Codex session is not in the list. The attach with its
/// native ID still starts it. The fake agent runs the resume form with
/// that ID, in the directory of the saved session.
///
/// Falsification: drop the truncation of `records_and_saved` in
/// `agent_session.rs`. The list then carries 203 rows, and the case goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_all_keeps_the_newest_saved_sessions_of_an_agent() {
    const PLANTED: usize = 203;
    const SHOWN: usize = 200;
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    let codex = agent_of(FakeType::Codex);
    let pi = agent_of(FakeType::Pi);
    bench.add(&codex, FakeType::Codex, Hup::Default).await;
    bench.add(&pi, FakeType::Pi, Hup::Default).await;
    let saved_work = bench.folder("saved-work").display().to_string();
    // The session of the index 0 is the oldest one.
    for index in 0..PLANTED {
        let offset = u64::try_from(index).expect("a small index");
        plant(
            &bench,
            FakeType::Codex,
            &format!("planted-{index:03}"),
            &saved_work,
            &format!("2026-11-01T10:{:02}:{:02}.000Z", offset / 60, offset % 60),
            PLANTED_MILLIS + offset * 1_000,
        );
    }
    for id in ["pi-one", "pi-two"] {
        plant(
            &bench,
            FakeType::Pi,
            id,
            &saved_work,
            PLANTED_TIME,
            PLANTED_MILLIS,
        );
    }

    let listed = bench
        .on_controller(&["agent", "session", "list", &prefix, "--all", "--json"])
        .await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let json: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("JSON");
    let saved = saved_rows(&json);
    let of_codex: Vec<&str> = saved
        .iter()
        .filter(|row| row["agent"] == codex.as_str())
        .filter_map(|row| row["native_id"].as_str())
        .collect();
    let newest: Vec<String> = (PLANTED - SHOWN..PLANTED)
        .rev()
        .map(|index| format!("planted-{index:03}"))
        .collect();
    assert_eq!(of_codex.len(), SHOWN, "the saved rows of the Agent");
    assert_eq!(of_codex, newest, "the 200 newest sessions, newest first");
    assert_eq!(
        saved
            .iter()
            .filter(|row| row["agent"] == pi.as_str())
            .count(),
        2,
        "another Agent keeps its rows"
    );
    assert_eq!(
        json["warnings"],
        serde_json::json!([{ "agent": codex, "code": "saved_left_out", "detail": "3" }]),
        "one warning of the Agent names the count"
    );

    let table = bench
        .on_controller(&["agent", "session", "list", &prefix, "--all"])
        .await;
    assert_eq!(table.code, 0, "{}", table.stderr);
    let line = lptr::i18n::Catalog::english().get_count1(
        "msg-agent-saved-left-out",
        "count",
        3,
        "agent",
        &codex,
    );
    assert!(line.contains("3 older saved sessions"), "{line}");
    assert_eq!(
        table.stderr.lines().filter(|found| **found == line).count(),
        1,
        "one count line: {}",
        table.stderr
    );
    assert!(
        !table.stdout_text().contains("planted-002"),
        "an older session is no row"
    );
    assert!(table.stdout_text().contains("planted-003"));
    let of_pi = bench
        .on_controller(&["agent", "session", "list", &prefix, "--all", "--agent", &pi])
        .await;
    assert_eq!(of_pi.code, 0, "{}", of_pi.stderr);
    assert_eq!(of_pi.stderr, "", "no warning for an Agent under the bound");

    // The oldest session is left out of the list, and the attach finds it.
    let oldest = "planted-000";
    assert!(!of_codex.contains(&oldest));
    let mut client = bench.pty(&[
        "agent",
        "session",
        "attach",
        &prefix,
        &format!("@{oldest}"),
        "--agent",
        &codex,
    ]);
    assert!(
        client.wait_text("ready", START_BOUND),
        "the screen of the saved session: {}",
        client.screen_text()
    );
    client.type_bytes(DETACH);
    assert_eq!(
        client.wait_exit(PTY_BOUND).and_then(|status| status.code()),
        Some(0)
    );
    assert_eq!(
        bench.fakes.last_args(&codex).last().map(String::as_str),
        Some(oldest),
        "the resume form takes the native ID"
    );
    assert_eq!(
        bench.fakes.last(&codex, "PWD").as_deref(),
        Some(saved_work.as_str())
    );
    let row = bench.row("0").await.expect("the new session");
    assert_eq!(row["state"], "running", "{row}");
    assert_eq!(row["native_id"], oldest, "{row}");
}

/// The rollouts of a Codex home, oldest first: the native ID and the
/// path of each.
///
/// The fake agent wrote each rollout with its start time in the first
/// line. The ID is the part of the file name after the time.
fn rollouts_by_time(home: &Path) -> Vec<(String, PathBuf)> {
    let mut found: Vec<(String, String, PathBuf)> = store_files(home)
        .into_iter()
        .map(|path| {
            let text = std::fs::read_to_string(&path).expect("the rollout");
            let meta: serde_json::Value =
                serde_json::from_str(text.lines().next().unwrap_or("")).expect("the first line");
            let time = meta["payload"]["timestamp"]
                .as_str()
                .expect("the time of the rollout")
                .to_string();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .expect("the rollout name")
                .to_string();
            let id = name["rollout-".len() + 20..name.len() - ".jsonl".len()].to_string();
            (time, id, path)
        })
        .collect();
    found.sort();
    found.into_iter().map(|(_, id, path)| (id, path)).collect()
}

/// Two sessions of one Agent in one directory each get their own native
/// ID.
///
/// The session `first` starts, and then the session `second`, in the
/// same directory. No command runs between the two starts. The store
/// then holds one entry of each. The first list reads the store once.
/// `first` holds the ID of the older entry, and `second` holds the ID of
/// the newer one.
///
/// Falsification: let `learn_native_ids` walk the records oldest first.
/// `first` then takes the newer entry, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_sessions_of_one_directory_get_their_own_ids() {
    let bench = Bench::start().await;
    let agent = agent_of(FakeType::Codex);
    bench.add(&agent, FakeType::Codex, Hup::Default).await;
    let work = bench.folder("shared-work");
    bench.new_detached(&agent, "first", &work).await;
    assert!(bench.fakes.wait_ready(&agent, 1, WAIT_BOUND));
    bench.new_detached(&agent, "second", &work).await;
    assert!(bench.fakes.wait_ready(&agent, 2, WAIT_BOUND));
    let rollouts = rollouts_by_time(&field_folder(&bench, &agent, "codex-home"));
    assert_eq!(rollouts.len(), 2, "one entry per session: {rollouts:?}");

    let first = bench.row("first").await.expect("the first row");
    let second = bench.row("second").await.expect("the second row");
    assert_eq!(first["native_id"], rollouts[0].0.as_str(), "{first}");
    assert_eq!(second["native_id"], rollouts[1].0.as_str(), "{second}");
    assert_eq!(
        record_of(&bench, "first").expect("the record")["native_id"],
        rollouts[0].0.as_str()
    );
}

/// A native ID that one record holds is left to that record.
///
/// The session `keeper` holds the ID of its store entry. The case then
/// sets the time of that entry far ahead. The session `later` starts in
/// the same directory, and its fake agent writes no store entry. The
/// entry of `keeper` is now the newest one of the directory. Its time is
/// after the start of `later`. `later` still gets no native ID, and
/// `keeper` keeps its own.
///
/// Falsification: let `learn_native_ids` take an ID that another record
/// holds. `later` then shows the ID of `keeper`, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_native_id_is_left_to_its_record() {
    let bench = Bench::start().await;
    let agent = agent_of(FakeType::Codex);
    bench.add(&agent, FakeType::Codex, Hup::Default).await;
    let work = bench.folder("shared-work");
    bench.new_detached(&agent, "keeper", &work).await;
    assert!(bench.fakes.wait_ready(&agent, 1, WAIT_BOUND));
    let held = shown(&bench, "keeper").await["native_id"]
        .as_str()
        .expect("keeper holds its native ID")
        .to_string();
    let rollouts = rollouts_by_time(&field_folder(&bench, &agent, "codex-home"));
    assert_eq!(rollouts.len(), 1);
    assert_eq!(rollouts[0].0, held);
    let directory = bench
        .fakes
        .last(&agent, "PWD")
        .expect("the session directory");
    std::fs::write(
        &rollouts[0].1,
        format!(
            "{{\"type\":\"session_meta\",\"payload\":{{\"cwd\":\"{directory}\",\"timestamp\":\"2099-01-01T00:00:00.000Z\"}}}}\n"
        ),
    )
    .expect("the entry gets its new time");

    std::fs::write(bench.fakes.state_of(&agent).join("no-store"), "").expect("the mark");
    bench.new_detached(&agent, "later", &work).await;
    assert!(bench.fakes.wait_ready(&agent, 2, WAIT_BOUND));
    // The Agent gets one read per second, and its last read is recent.
    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let later = shown(&bench, "later").await;
    assert!(later.get("native_id").is_none(), "{later}");
    assert_eq!(shown(&bench, "keeper").await["native_id"], held.as_str());
    let record = record_of(&bench, "later").expect("the record");
    assert!(record.get("native_id").is_none(), "{record}");
}

/// The bound of a reader reaches `list --all` as a warning.
///
/// The Pi session folder holds 10 001 session files. The reader stops at
/// 10 000 entries. `list --all --json` exits 0 with two warnings of the
/// Agent. The first has the code `store_unreadable`, and its detail is
/// the folder and `entry_bound`. The second names the 9 800 saved rows
/// that the list leaves out. The list holds 200 saved rows. The table
/// form prints the bound line on its error output.
///
/// Falsification: drop the bound warning of `records_and_saved` in
/// `agent_session.rs`. The first warning then stays out, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_all_names_the_reader_bound() {
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    let agent = agent_of(FakeType::Pi);
    bench.add(&agent, FakeType::Pi, Hup::Default).await;
    let folder = field_folder(&bench, &agent, "pi-sessions");
    std::fs::create_dir_all(&folder).expect("the session folder");
    for index in 0..10_001 {
        std::fs::write(
            folder.join(format!("{index:05}_s{index}.jsonl")),
            format!(
                "{{\"type\":\"session\",\"version\":3,\"id\":\"s{index}\",\"timestamp\":\"{PLANTED_TIME}\",\"cwd\":\"/w\"}}\n"
            ),
        )
        .expect("the session file writes");
    }

    let listed = bench
        .on_controller(&["agent", "session", "list", &prefix, "--all", "--json"])
        .await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let json: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("JSON");
    let bound = format!("{} (entry_bound)", folder.display());
    assert_eq!(
        json["warnings"],
        serde_json::json!([
            { "agent": agent, "code": "store_unreadable", "detail": bound },
            { "agent": agent, "code": "saved_left_out", "detail": "9800" },
        ])
    );
    assert_eq!(saved_rows(&json).len(), 200);

    let table = bench
        .on_controller(&["agent", "session", "list", &prefix, "--all"])
        .await;
    assert_eq!(table.code, 0, "{}", table.stderr);
    let line = lptr::i18n::Catalog::english().get2(
        "msg-agent-store-warning",
        "agent",
        &agent,
        "detail",
        &bound,
    );
    assert!(table.stderr.contains(&line), "{}", table.stderr);
}

/// The saved rows of one `list --all` answer stop at 512 KiB.
///
/// The Codex store holds 150 saved sessions, and the directory of each
/// has 4 000 bytes. All of them together pass 512 KiB. The list exits 0.
/// Its saved rows are the newest ones, newest first, and their IPC form
/// holds at most 512 KiB. One warning of the Agent names the count of
/// the other rows.
///
/// Falsification: give `fit_saved` of `agent_session.rs` no bound. The
/// list then holds 150 rows, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_all_stops_at_the_byte_bound() {
    let shown = saved_rows_at_the_byte_bound(150).await;
    assert!(shown < 150, "{shown} rows");
}

/// The warning counts the rows that both bounds leave out.
///
/// The Codex store holds 250 saved sessions, and the directory of each
/// has 4 000 bytes. The row bound leaves out 50 of them. The byte bound
/// then leaves out more of the 200 newest. One warning of the Agent
/// names the sum: 250 less the rows of the answer.
///
/// Falsification: let `records_and_saved` of `agent_session.rs` name
/// the larger of the two counts. The warning then names fewer rows, and
/// the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_warning_counts_the_rows_of_both_bounds() {
    let shown = saved_rows_at_the_byte_bound(250).await;
    assert!(
        shown < 200,
        "the byte bound cuts below the row bound: {shown}"
    );
}

/// Plant saved sessions with a long directory in the Codex store. Then
/// check the saved rows and the warning of `list --all`.
///
/// The saved rows hold at most 512 KiB, and the next row does not fit.
/// They are the newest ones, newest first. One warning of the Agent
/// names the count of every other planted session. The answer is the
/// number of the saved rows.
async fn saved_rows_at_the_byte_bound(planted: usize) -> usize {
    const BOUND: usize = 512 * 1024;
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    let agent = agent_of(FakeType::Codex);
    bench.add(&agent, FakeType::Codex, Hup::Default).await;
    let directory = format!("/{}", "d".repeat(3_999));
    for index in 0..planted {
        let offset = u64::try_from(index).expect("a small index");
        plant(
            &bench,
            FakeType::Codex,
            &format!("planted-{index:03}"),
            &directory,
            &format!("2026-11-01T10:{:02}:{:02}.000Z", offset / 60, offset % 60),
            PLANTED_MILLIS + offset * 1_000,
        );
    }

    let listed = bench
        .on_controller(&["agent", "session", "list", &prefix, "--all", "--json"])
        .await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let json: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("JSON");
    let rows: Vec<lptr_ipc::SavedSessionEntry> =
        serde_json::from_value(json["saved"].clone()).expect("the saved rows");
    let sizes: Vec<usize> = rows
        .iter()
        .map(|row| lptr_ipc::encode_body(row).expect("a row encodes").len())
        .collect();
    let total: usize = sizes.iter().sum();
    assert!(total <= BOUND, "{total} bytes of saved rows");
    assert!(
        total + sizes[0] > BOUND,
        "the next row does not fit: {total} bytes"
    );
    let ids: Vec<&str> = rows.iter().map(|row| row.native_id.as_str()).collect();
    let newest: Vec<String> = (planted - rows.len()..planted)
        .rev()
        .map(|index| format!("planted-{index:03}"))
        .collect();
    assert_eq!(ids, newest, "the newest rows, newest first");
    assert_eq!(
        json["warnings"],
        serde_json::json!([{
            "agent": agent,
            "code": "saved_left_out",
            "detail": (planted - rows.len()).to_string(),
        }])
    );
    rows.len()
}

/// The restore of the mode of a folder at the end of a case.
struct ModeGuard(PathBuf);

impl Drop for ModeGuard {
    fn drop(&mut self) {
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
    }
}

/// `list --all` with stores that do not read still lists the sessions.
///
/// Two custom sessions run. Three Agents have a store that fails. The
/// Codex home does not exist. The Pi session folder has mode 0000. The
/// OpenCode fake agent exits 1 on its list command. `list --all` exits 0
/// and prints the two session rows. Its error output holds one warning
/// line per failed Agent. The line names the Agent and the path of the
/// store, or the list command. `--all --json` exits 0 with the two rows,
/// no saved row, and three `warnings` entries of the code
/// `store_unreadable`. The log of the Service holds one debug line per
/// failed store of one list. Each line names the Agent and the code, and
/// none holds a path of the homes.
///
/// Falsification: let `records_and_saved` of `agent_session.rs` answer
/// the error of the first failed store. The list then exits 1, and the
/// case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn list_all_warns_on_an_unreadable_store() {
    let sink = LogSink::install_with(LOG_FILTER);
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    bench.add("my-1", FakeType::Custom, Hup::Default).await;
    let work = bench.folder("my-work");
    for name in ["task-1", "task-2"] {
        bench.new_detached("my-1", name, &work).await;
    }
    assert!(bench.fakes.wait_ready("my-1", 2, WAIT_BOUND));

    // The Codex home of this Agent does not exist.
    let codex_script = bench
        .fakes
        .write("codex-bad", FakeType::Codex, Hup::Default);
    let absent_home = bench.root.path().join("absent-codex-home");
    let added = bench
        .on_target(&[
            "agent",
            "add",
            "codex-bad",
            "--type",
            "codex",
            "--name",
            "codex-bad",
            "--exec",
            &codex_script.display().to_string(),
            "--codex-home",
            &absent_home.display().to_string(),
        ])
        .await;
    assert_eq!(added.code, 0, "{}", added.stderr);
    // The Pi session folder does not read.
    bench.add("pi-bad", FakeType::Pi, Hup::Default).await;
    let pi_sessions = field_folder(&bench, "pi-bad", "pi-sessions");
    std::fs::set_permissions(&pi_sessions, std::fs::Permissions::from_mode(0o000))
        .expect("the mode");
    let _mode = ModeGuard(pi_sessions.clone());
    // The OpenCode list command exits 1.
    let opencode_script = bench
        .add("opencode-bad", FakeType::Opencode, Hup::Default)
        .await;
    std::fs::write(
        bench
            .fakes
            .state_of("opencode-bad")
            .join("opencode-list.exit"),
        "1\n",
    )
    .expect("the exit file");
    let details = [
        (
            "codex-bad",
            absent_home.join("sessions").display().to_string(),
        ),
        (
            "pi-bad",
            pi_sessions
                .canonicalize()
                .expect("the folder resolves")
                .display()
                .to_string(),
        ),
        (
            "opencode-bad",
            format!(
                "{} session list --format json -n 10000",
                opencode_script.display()
            ),
        ),
    ];

    let logged_before = sink.lines_with("agent store read failed").len();
    let table = bench
        .on_controller(&["agent", "session", "list", &prefix, "--all"])
        .await;
    assert_eq!(table.code, 0, "{}", table.stderr);
    let failures: Vec<String> =
        sink.lines_with("agent store read failed")[logged_before..].to_vec();
    let lines = table.lines();
    for name in ["task-1", "task-2"] {
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with(name) && line.contains("running")),
            "the row of {name}: {}",
            table.stdout_text()
        );
    }
    let warnings: Vec<&str> = table
        .stderr
        .lines()
        .filter(|line| line.contains("did not read"))
        .collect();
    assert_eq!(warnings.len(), 3, "one line per Agent: {}", table.stderr);
    for (agent, detail) in &details {
        let line = format!("the saved sessions of the Agent {agent} did not read: {detail}");
        assert!(
            warnings.iter().any(|warning| warning.contains(&line)),
            "the warning of {agent}: {}",
            table.stderr
        );
    }

    assert_eq!(
        failures.len(),
        3,
        "one debug line per failure: {failures:?}"
    );
    for (agent, _) in &details {
        let line = failures
            .iter()
            .find(|line| line.contains(agent))
            .unwrap_or_else(|| panic!("the debug line of {agent}: {failures:?}"));
        assert!(line.contains("store_unreadable"), "{line}");
        assert!(line.contains("DEBUG"), "{line}");
    }
    let root = bench.root.path().display().to_string();
    assert!(
        failures.iter().all(|line| !line.contains(&root)),
        "no path of the homes: {failures:?}"
    );

    let json = bench
        .on_controller(&["agent", "session", "list", &prefix, "--all", "--json"])
        .await;
    assert_eq!(json.code, 0, "{}", json.stderr);
    assert!(
        !json.stderr.contains("did not read"),
        "the JSON form carries the warnings in its document: {}",
        json.stderr
    );
    let json: serde_json::Value = serde_json::from_slice(&json.stdout).expect("JSON");
    assert_eq!(json["sessions"].as_array().map(Vec::len), Some(2), "{json}");
    assert_eq!(json["saved"], serde_json::json!([]), "{json}");
    let warnings = json["warnings"].as_array().expect("the warnings");
    assert_eq!(warnings.len(), 3, "{json}");
    for (agent, detail) in &details {
        let warning = warnings
            .iter()
            .find(|warning| warning["agent"] == *agent)
            .unwrap_or_else(|| panic!("the warning of {agent}: {json}"));
        assert_eq!(warning["code"], "store_unreadable", "{warning}");
        assert_eq!(warning["detail"], detail.as_str(), "{warning}");
    }
}
