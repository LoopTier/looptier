//! Command-line cases of the watch form of `agent session list`.
//!
//! One Target and one Controller run inside the test process, with the
//! session holder of the case and the fake agents of
//! `common::fake_agent`. The watch is the real `lptr` binary on the
//! Target. A reader thread keeps the arrival time of each line, so a
//! case checks the one-second rule of a change line.

mod common;

use std::time::{Duration, Instant};

use common::fake_agent::{AgentBench as Bench, ControlClient, FakeType, Hup};
use common::watch::WatchChild;

/// The bound of a change line after its event.
const LINE_BOUND: Duration = Duration::from_secs(1);

/// The bound of a snapshot and of one command of a case.
const START_BOUND: Duration = Duration::from_secs(30);

/// The bound of a line that a case waits for after a slow step.
const STEP_BOUND: Duration = Duration::from_secs(10);

/// The bound of one wait of a case.
const WAIT_BOUND: Duration = Duration::from_secs(20);

/// The bound in which no further line may come.
const QUIET: Duration = Duration::from_millis(400);

/// The Agent whose native session ID is known at its start.
const AGENT: &str = "claude-1";

/// The Agent whose native session ID comes from a read of its store.
const STORE_AGENT: &str = "codex-1";

/// One line of a JSON watch as a value.
fn json(line: &str) -> serde_json::Value {
    serde_json::from_str(line).unwrap_or_else(|error| panic!("a JSON line: {line:?}: {error}"))
}

/// The kind word and the row of one row line, or a panic.
fn row_of(line: &str) -> (String, serde_json::Value) {
    let value = json(line);
    assert_eq!(value["event"], "change", "a change line: {line}");
    let kind = value["kind"]
        .as_str()
        .unwrap_or_else(|| panic!("a row line: {line}"))
        .to_string();
    (kind, value["row"].clone())
}

/// The sorted keys of one JSON object.
fn keys_of(value: &serde_json::Value) -> Vec<String> {
    let mut keys: Vec<String> = value
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default();
    keys.sort();
    keys
}

/// Check that a line came within the bound of an event.
///
/// The case takes the marker of an event before the command that causes
/// it. A line before its marker is an inverted time, and the check
/// fails.
fn in_time(at: Instant, event: Instant, what: &str) {
    let late = at
        .checked_duration_since(event)
        .unwrap_or_else(|| panic!("{what}: the line came before the marker of its event"));
    assert!(
        late <= LINE_BOUND,
        "{what}: the line came {late:?} after its event"
    );
}

/// Read the next row line of a watch, and check its time.
fn next_row(watch: &mut WatchChild, event: Instant, what: &str) -> (String, serde_json::Value) {
    let (at, line) = watch.next(STEP_BOUND);
    in_time(at, event, what);
    row_of(&line)
}

/// Wait until the Service of the Target holds a number of watches.
async fn wait_watches(bench: &Bench, count: usize) {
    let deadline = Instant::now() + START_BOUND;
    while bench.fixture.target.daemon().changes().open_watches() != count {
        assert!(Instant::now() < deadline, "{count} watches run");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// `agent session list --watch --json` prints the state and then each
/// change of the sessions of this Point.
///
/// The Target has no session, so the first line is the snapshot with no
/// row. Its keys are those of the one-shot `--json` form. Then each step
/// gives its line within one second:
///
/// 1. `new -d` gives `added`: the row reads `running` with no attached
///    client, and it holds the native ID of the start.
/// 2. An attach gives `updated` with `attached` 1, and its detach gives
///    `updated` with `attached` 0.
/// 3. The stop key of the agent gives `updated` with the state `ended`
///    and no holder session.
/// 4. The next attach starts the agent again. It gives `updated` with
///    the state `running` and a new holder session. The same LoopTier ID
///    stays. The attach and its detach then give `attached` 1 and 0.
/// 5. `stop` gives `removed` with the last values of the row.
///
/// A session of an Agent with a store starts with no native ID in its
/// row. The `show` that reads the store gives `updated` with the ID.
/// The watch with `--agent` of the other Agent printed none of the lines
/// of the first session.
///
/// At a stop the end of the process and the removal of the record run at
/// the same time. One `updated` line with the state `ended` can thus
/// come before `removed`. The case accepts that one line.
///
/// Falsification: publish no change at a write of the session records.
/// The `added` line never comes, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_list_watch_prints_each_change() {
    let bench = Bench::start().await;
    bench.add(AGENT, FakeType::Claude, Hup::Default).await;
    bench.add(STORE_AGENT, FakeType::Codex, Hup::Default).await;
    let target = bench.fixture.target.dir();
    let prefix = bench.prefix();
    let work = bench.folder("watch-work");

    let mut watch = WatchChild::spawn(
        target,
        &["agent", "session", "list", "--watch", "--json"],
        "C",
    );
    let mut of_store_agent = WatchChild::spawn(
        target,
        &[
            "agent",
            "session",
            "list",
            "--watch",
            "--json",
            "--agent",
            STORE_AGENT,
        ],
        "C",
    );
    let (_, line) = watch.next(START_BOUND);
    let first = json(&line);
    assert_eq!(first["event"], "snapshot", "the snapshot first: {line}");
    assert_eq!(first["sessions"], serde_json::json!([]), "no row: {line}");
    assert_eq!(first["holder"], "running", "the holder of the case: {line}");
    let one_shot = bench
        .on_target(&["agent", "session", "list", "--json"])
        .await;
    assert_eq!(one_shot.code, 0, "{}", one_shot.stderr);
    let one_shot: serde_json::Value =
        serde_json::from_slice(&one_shot.stdout).expect("the one-shot JSON");
    let mut snapshot_keys = keys_of(&first);
    snapshot_keys.retain(|key| key != "event");
    assert_eq!(snapshot_keys, keys_of(&one_shot), "the snapshot keys");
    let (_, line) = of_store_agent.next(START_BOUND);
    assert_eq!(json(&line)["event"], "snapshot", "{line}");
    wait_watches(&bench, 2).await;

    // 1. The start.
    let started = Instant::now();
    bench.new_detached(AGENT, "w1", &work).await;
    let (kind, added) = next_row(&mut watch, started, "the start");
    assert_eq!(kind, "added", "{added}");
    assert_eq!(added["name"], "w1");
    assert_eq!(added["agent"], AGENT);
    assert_eq!(added["state"], "running");
    assert_eq!(added["attached"], 0);
    assert!(added["native_id"].is_string(), "{added}");
    let id = added["id"].as_str().expect("the LoopTier ID").to_string();
    let first_session = added["session"]
        .as_str()
        .expect("the holder session")
        .to_string();
    assert!(
        bench.fakes.wait_ready(AGENT, 1, WAIT_BOUND),
        "the agent runs"
    );
    let listed = bench.row("w1").await.expect("the one-shot row");
    assert_eq!(added, listed, "the row of the line is the one-shot row");

    // 2. An attach and its detach.
    let attaching = Instant::now();
    let control = ControlClient::spawn(&bench, "w1");
    assert_eq!(control.next_type().as_deref(), Some("attached"));
    let (kind, row) = next_row(&mut watch, attaching, "the attach");
    assert_eq!(
        (kind.as_str(), row["id"].as_str(), &row["attached"]),
        ("updated", Some(id.as_str()), &serde_json::json!(1)),
        "{row}"
    );
    let detaching = Instant::now();
    assert_eq!(control.detach(), Some(0));
    let (kind, row) = next_row(&mut watch, detaching, "the detach");
    assert_eq!(
        (kind.as_str(), &row["attached"], &row["state"]),
        (
            "updated",
            &serde_json::json!(0),
            &serde_json::json!("running")
        ),
        "{row}"
    );

    // 3. The stop key of the type: Ctrl+D twice. `send` adds Enter.
    let ending = Instant::now();
    let sent = bench
        .on_controller(&["agent", "session", "send", &prefix, "w1", "\u{4}\u{4}"])
        .await;
    assert_eq!(sent.code, 0, "{}", sent.stderr);
    let (kind, row) = next_row(&mut watch, ending, "the end of the agent");
    assert_eq!(
        (kind.as_str(), row["id"].as_str(), &row["state"]),
        ("updated", Some(id.as_str()), &serde_json::json!("ended")),
        "{row}"
    );
    assert!(row.get("session").is_none(), "{row}");
    assert_eq!(row["attached"], 0);

    // 4. The attach that starts the agent again, and its detach.
    let resuming = Instant::now();
    let control = ControlClient::spawn(&bench, "w1");
    assert_eq!(control.next_type().as_deref(), Some("attached"));
    let (kind, row) = next_row(&mut watch, resuming, "the resume");
    assert_eq!(
        (kind.as_str(), row["id"].as_str(), &row["state"]),
        ("updated", Some(id.as_str()), &serde_json::json!("running")),
        "{row}"
    );
    let second_session = row["session"].as_str().expect("a new holder session");
    assert_ne!(second_session, first_session, "a new holder session");
    assert_eq!(row["attached"], 0, "the record comes before the client");
    assert_eq!(row["native_id"], added["native_id"]);
    let (kind, row) = next_row(&mut watch, resuming, "the attach of the resume");
    assert_eq!(
        (kind.as_str(), &row["attached"]),
        ("updated", &serde_json::json!(1)),
        "{row}"
    );
    let detaching = Instant::now();
    assert_eq!(control.detach(), Some(0));
    let (kind, row) = next_row(&mut watch, detaching, "the second detach");
    assert_eq!(
        (kind.as_str(), &row["attached"]),
        ("updated", &serde_json::json!(0)),
        "{row}"
    );
    assert!(
        bench.fakes.wait_ready(AGENT, 2, WAIT_BOUND),
        "it runs again"
    );

    // 5. The stop.
    let stopping = Instant::now();
    let stopped = bench
        .on_controller(&["agent", "session", "stop", &prefix, "w1"])
        .await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
    let (mut kind, mut row) = next_row(&mut watch, stopping, "the stop");
    if kind == "updated" {
        // The end of the process came first.
        assert_eq!(row["state"], "ended", "{row}");
        (kind, row) = next_row(&mut watch, stopping, "the removal");
    }
    assert_eq!(
        (kind.as_str(), row["id"].as_str(), row["name"].as_str()),
        ("removed", Some(id.as_str()), Some("w1")),
        "{row}"
    );
    assert!(
        watch.try_next(QUIET).is_none(),
        "no further line: {:?}",
        watch.seen
    );
    assert!(
        of_store_agent.try_next(QUIET).is_none(),
        "the watch of another Agent prints no line of the session: {:?}",
        of_store_agent.seen
    );

    // A native ID that a later read finds gives one `updated` line.
    let started = Instant::now();
    bench.new_detached(STORE_AGENT, "w2", &work).await;
    let (kind, added) = next_row(&mut watch, started, "the second start");
    assert_eq!((kind.as_str(), &added["name"]), ("added", &"w2".into()));
    assert!(added.get("native_id").is_none(), "{added}");
    let (kind, filtered) = next_row(&mut of_store_agent, started, "the filtered start");
    assert_eq!((kind.as_str(), &filtered["name"]), ("added", &"w2".into()));
    assert!(bench.fakes.wait_ready(STORE_AGENT, 1, WAIT_BOUND));
    let reading = Instant::now();
    let shown = bench
        .on_controller(&["agent", "session", "show", &prefix, "w2", "--json"])
        .await;
    assert_eq!(shown.code, 0, "{}", shown.stderr);
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("JSON");
    assert!(shown["native_id"].is_string(), "{shown}");
    let (kind, row) = next_row(&mut watch, reading, "the native ID");
    assert_eq!(kind, "updated", "{row}");
    assert_eq!(row["native_id"], shown["native_id"]);
    assert_eq!(row["id"], added["id"]);
}

/// `--watch` with a Point, with a network, or with `--all` is a usage
/// error.
///
/// The watch follows this Point alone, and it follows no agent store.
/// Each form exits 2 with its catalog line and prints no output. No
/// form opens a watch on a Service.
///
/// Falsification: let `--all --watch` run the watch. The Service then
/// answers bad params with exit 1, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn watch_with_a_remote_point_or_all_is_a_usage_error() {
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    let english = lptr::i18n::Catalog::load(&["en".parse().expect("a tag")]);
    let of_point = english.get("usage-agent-session-watch-point");
    let of_all = english.get("usage-agent-session-watch-all");

    let remote = bench
        .on_controller(&["agent", "session", "list", &prefix, "--watch"])
        .await;
    assert_eq!(remote.code, 2, "{}", remote.stderr);
    assert!(remote.stderr.contains(&of_point), "{}", remote.stderr);
    assert!(remote.stdout.is_empty());

    let network = bench
        .on_target(&["agent", "session", "list", "--watch", "--network", "local"])
        .await;
    assert_eq!(network.code, 2, "{}", network.stderr);
    assert!(network.stderr.contains(&of_point), "{}", network.stderr);

    let all = bench
        .on_target(&["agent", "session", "list", "--all", "--watch"])
        .await;
    assert_eq!(all.code, 2, "{}", all.stderr);
    assert!(all.stderr.contains(&of_all), "{}", all.stderr);
    assert!(all.stdout.is_empty());

    let json = bench
        .on_target(&["agent", "session", "list", "--all", "--watch", "--json"])
        .await;
    assert_eq!(json.code, 2, "{}", json.stderr);

    for service in [&bench.fixture.target, &bench.fixture.controllers[0]] {
        assert_eq!(
            service.daemon().changes().open_watches(),
            0,
            "no watch opened"
        );
    }
}
