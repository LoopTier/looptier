//! Command-line cases of `agent session send` and `agent session
//! interrupt`.
//!
//! One Target and one Controller run inside the test process. The test
//! starts the session holder of the Target with a temporary `HOME`. Each
//! Agent runs a fake agent script of `common::fake_agent`. The keys file
//! of a script gives the bytes that reached its pane, in order.

mod common;

use std::io::Write;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};

use common::fake_agent::{AgentBench as Bench, ControlClient, FakeType, Hup};
use common::log_sink::LogSink;
use common::services::{Fixture, Guard, Output, wait_for_output};

/// The bound of one wait of a case.
const WAIT_BOUND: Duration = Duration::from_secs(20);

/// The bound of `send` and `interrupt` on a reachable Point.
const COMMAND_BOUND: Duration = Duration::from_secs(5);

/// The variable of the CLI config folder.
const CONFIG_DIR_VAR: &str = "LPTR_CONFIG_DIR";

/// The hex digits of the paste start marker `ESC [ 200 ~`.
const PASTE_START: [&str; 6] = ["1b", "5b", "32", "30", "30", "7e"];

/// The hex digits of the paste end marker `ESC [ 201 ~`.
const PASTE_END: [&str; 6] = ["1b", "5b", "32", "30", "31", "7e"];

/// The hex digits of a run of bytes.
fn hex(bytes: &[u8]) -> Vec<String> {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The hex digits of a prompt in the paste form with the Enter key.
fn pasted(prompt: &[u8]) -> Vec<String> {
    let mut keys: Vec<String> = PASTE_START.iter().map(|key| key.to_string()).collect();
    keys.extend(hex(prompt));
    keys.extend(PASTE_END.iter().map(|key| key.to_string()));
    keys.push("0d".to_string());
    keys
}

/// Wait until a check passes, with a bound.
fn wait_until(bound: Duration, mut check: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if check() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    check()
}

/// Run one command on the Controller and measure its time.
async fn timed(bench: &Bench, args: &[&str]) -> (Output, Duration) {
    let started = Instant::now();
    let output = bench.on_controller(args).await;
    (output, started.elapsed())
}

/// Run one `lptr` command against a data directory with bytes on its
/// standard input, and measure its time.
async fn with_stdin(
    data_dir: &Path,
    config: &Path,
    args: &[&str],
    input: Vec<u8>,
) -> (Output, Duration) {
    let mut command = Fixture::command(data_dir, "C");
    command
        .env(CONFIG_DIR_VAR, config)
        .env_remove("LPTR_POINT")
        .stdin(Stdio::piped())
        .args(args);
    let started = Instant::now();
    let mut child = command.spawn().expect("the lptr binary must start");
    let mut stdin = child.stdin.take().expect("the input pipe");
    // A command that refuses early closes its end; the write then fails.
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let output = wait_for_output(Guard::new(child)).await;
    let elapsed = started.elapsed();
    let _ = writer.join();
    (output, elapsed)
}

/// Add one Agent of a type, start its session with `-d`, and wait until
/// its fake agent is ready.
async fn start(bench: &Bench, agent: &str, kind: FakeType, name: &str) {
    bench.add(agent, kind, Hup::Default).await;
    let work = bench.folder(&format!("{agent}-work"));
    bench.new_detached(agent, name, &work).await;
    assert!(
        bench.fakes.wait_ready(agent, 1, WAIT_BOUND),
        "{agent} starts"
    );
}

/// The ID of the Agent of one type in a case of every type.
fn agent_of(kind: FakeType) -> String {
    format!("{}-1", kind.word())
}

/// The session name of the Agent of one type in a case of every type.
fn session_of(kind: FakeType) -> String {
    format!("task-{}", kind.word())
}

/// One line reaches the agent as keys and Enter, with no attach.
///
/// A control client is attached to the Pi session `task-1`. Pi takes a
/// one-line prompt in the typed form.
/// `send <point> task-1 "run the tests"` exits 0 within 5 s and prints the
/// byte count 14. `keys.txt` holds the bytes of the text, then `0d`, and
/// nothing else. The control client gets the echoed line as `output`.
/// `show` reads one attached client: the send added none. An empty
/// prompt sends `0d` alone. So does an empty prompt from the standard
/// input: it has no paste markers.
///
/// Falsification: let `prompt_keys` of `launch.rs` leave out the Enter
/// key. `keys.txt` then ends without `0d`, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn send_one_line_reaches_the_agent() {
    let bench = Bench::start().await;
    start(&bench, "pi-1", FakeType::Pi, "task-1").await;
    let control = ControlClient::spawn(&bench, "task-1");
    assert_eq!(control.next_type().as_deref(), Some("attached"));
    let prefix = bench.prefix();

    let (sent, took) = timed(
        &bench,
        &[
            "agent",
            "session",
            "send",
            &prefix,
            "task-1",
            "run the tests",
        ],
    )
    .await;
    assert_eq!(sent.code, 0, "{}", sent.stderr);
    assert!(took < COMMAND_BOUND, "the send took {took:?}");
    assert_eq!(sent.stdout_text().trim(), "sent 14 bytes");
    let mut want = hex(b"run the tests");
    want.push("0d".to_string());
    assert!(
        wait_until(WAIT_BOUND, || bench.fakes.keys("pi-1") == want),
        "the keys: {:?}",
        bench.fakes.keys("pi-1")
    );
    assert!(
        control.wait_output("run the tests"),
        "the control client sees the echo"
    );
    let shown = bench
        .on_controller(&["agent", "session", "show", &prefix, "task-1", "--json"])
        .await;
    assert_eq!(shown.code, 0, "{}", shown.stderr);
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("JSON");
    assert_eq!(shown["attached"], 1, "the send added no client: {shown}");

    let (empty, _) = timed(&bench, &["agent", "session", "send", &prefix, "task-1", ""]).await;
    assert_eq!(empty.code, 0, "{}", empty.stderr);
    assert_eq!(empty.stdout_text().trim(), "sent 1 byte");
    want.push("0d".to_string());
    assert!(
        wait_until(WAIT_BOUND, || bench.fakes.keys("pi-1") == want),
        "the empty prompt sends Enter alone: {:?}",
        bench.fakes.keys("pi-1")
    );
    let (empty, _) = with_stdin(
        bench.fixture.controllers[0].dir(),
        &bench.config(),
        &["agent", "session", "send", &prefix, "task-1", "--stdin"],
        Vec::new(),
    )
    .await;
    assert_eq!(empty.code, 0, "{}", empty.stderr);
    assert_eq!(empty.stdout_text().trim(), "sent 1 byte");
    want.push("0d".to_string());
    assert!(
        wait_until(WAIT_BOUND, || bench.fakes.keys("pi-1") == want),
        "the empty prompt from the standard input sends Enter alone: {:?}",
        bench.fakes.keys("pi-1")
    );
    assert_eq!(control.detach(), Some(0));
}

/// A one-line prompt to Codex takes the paste form.
///
/// The steps and the checks are those of [`one_line_takes_the_paste_form`].
///
/// Falsification: set `paste_always` of the Codex key table in
/// `launch.rs` to false. `keys.txt` then holds no markers, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_codex_prompt_of_one_line_uses_the_paste_form() {
    one_line_takes_the_paste_form(FakeType::Codex).await;
}

/// A one-line prompt to Claude Code takes the paste form.
///
/// The steps and the checks are those of [`one_line_takes_the_paste_form`].
///
/// Falsification: set `paste_always` of the Claude Code key table in
/// `launch.rs` to false. `keys.txt` then holds no markers, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_claude_prompt_of_one_line_uses_the_paste_form() {
    one_line_takes_the_paste_form(FakeType::Claude).await;
}

/// Send a one-line prompt to a session of a type that takes every prompt
/// in the paste form.
///
/// `send <point> task-1 "run the tests"` exits 0 within 5 s and prints
/// the byte count 26. `keys.txt` holds the start marker, the bytes of
/// the text, the end marker, and `0d`, and nothing else. The fake agent
/// prints the line once. An empty prompt then sends `0d` alone, with no
/// paste markers.
async fn one_line_takes_the_paste_form(kind: FakeType) {
    let bench = Bench::start().await;
    let agent = agent_of(kind);
    start(&bench, &agent, kind, "task-1").await;
    let prefix = bench.prefix();

    let (sent, took) = timed(
        &bench,
        &[
            "agent",
            "session",
            "send",
            &prefix,
            "task-1",
            "run the tests",
        ],
    )
    .await;
    assert_eq!(sent.code, 0, "{agent}: {}", sent.stderr);
    assert!(took < COMMAND_BOUND, "{agent}: the send took {took:?}");
    assert_eq!(sent.stdout_text().trim(), "sent 26 bytes", "{agent}");
    let mut want = pasted(b"run the tests");
    assert!(
        wait_until(WAIT_BOUND, || bench.fakes.keys(&agent) == want),
        "{agent}: the keys: {:?}",
        bench.fakes.keys(&agent)
    );
    assert!(
        wait_until(WAIT_BOUND, || bench
            .fakes
            .printed(&agent)
            .contains(&"line run the tests".to_string())),
        "{agent}: the agent reads one prompt: {:?}",
        bench.fakes.printed(&agent)
    );

    let (empty, _) = timed(&bench, &["agent", "session", "send", &prefix, "task-1", ""]).await;
    assert_eq!(empty.code, 0, "{agent}: {}", empty.stderr);
    assert_eq!(empty.stdout_text().trim(), "sent 1 byte", "{agent}");
    want.push("0d".to_string());
    assert!(
        wait_until(WAIT_BOUND, || bench.fakes.keys(&agent) == want),
        "{agent}: the empty prompt sends Enter alone: {:?}",
        bench.fakes.keys(&agent)
    );
    let printed = bench.fakes.printed(&agent);
    assert_eq!(
        printed
            .iter()
            .filter(|line| *line == "line run the tests")
            .count(),
        1,
        "{agent}: the agent printed the line once: {printed:?}"
    );
}

/// A prompt from the standard input takes the paste form.
///
/// For each type, `send --stdin` with three lines gives the start marker,
/// the bytes, the end marker, and `0d`. The fake agent prints one prompt
/// of three lines. A one-line prompt from the standard input takes the
/// paste form too. A prompt with `--stdin` is a usage error, exit 2.
///
/// Falsification: let the command line send `paste: false` for a prompt
/// from the standard input. The one-line prompt then has no markers, and
/// the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stdin_prompt_uses_the_paste_form() {
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    let config = bench.config();
    let controller = bench.fixture.controllers[0].dir().to_path_buf();
    for kind in FakeType::ALL {
        let (agent, name) = (agent_of(kind), session_of(kind));
        start(&bench, &agent, kind, &name).await;
        let three = b"one\ntwo\nthree".to_vec();
        let (sent, took) = with_stdin(
            &controller,
            &config,
            &["agent", "session", "send", &prefix, &name, "--stdin"],
            three.clone(),
        )
        .await;
        assert_eq!(sent.code, 0, "{agent}: {}", sent.stderr);
        assert!(took < COMMAND_BOUND, "{agent}: {took:?}");
        let mut want = pasted(&three);
        assert!(
            wait_until(WAIT_BOUND, || bench.fakes.keys(&agent) == want),
            "{agent}: {:?}",
            bench.fakes.keys(&agent)
        );
        assert!(
            wait_until(WAIT_BOUND, || bench
                .fakes
                .printed(&agent)
                .contains(&"line one\\ntwo\\nthree".to_string())),
            "{agent}: one prompt of three lines: {:?}",
            bench.fakes.printed(&agent)
        );

        let (one, _) = with_stdin(
            &controller,
            &config,
            &["agent", "session", "send", &prefix, &name, "--stdin"],
            b"single".to_vec(),
        )
        .await;
        assert_eq!(one.code, 0, "{agent}: {}", one.stderr);
        want.extend(pasted(b"single"));
        assert!(
            wait_until(WAIT_BOUND, || bench.fakes.keys(&agent) == want),
            "{agent}: a one-line prompt of stdin: {:?}",
            bench.fakes.keys(&agent)
        );
    }
    let (both, _) = with_stdin(
        &controller,
        &config,
        &[
            "agent",
            "session",
            "send",
            &prefix,
            "task-codex",
            "x",
            "--stdin",
        ],
        Vec::new(),
    )
    .await;
    assert_eq!(both.code, 2, "{}", both.stderr);
    assert!(
        both.stderr
            .contains("give the prompt as an argument or with --stdin, not both"),
        "{}",
        both.stderr
    );
}

/// A prompt argument with a line feed takes the paste form.
///
/// For each type, `send "a\nb"` with a real line feed gives the start
/// marker, `61 0a 62`, the end marker, and `0d`. The fake agent prints
/// one prompt of two lines.
///
/// Falsification: let `prompt_keys` take the paste form only on the flag.
/// The prompt then reaches the agent as two submits, and the case goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_with_a_line_feed_uses_the_paste_form() {
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    for kind in FakeType::ALL {
        let (agent, name) = (agent_of(kind), session_of(kind));
        start(&bench, &agent, kind, &name).await;
        let (sent, took) = timed(
            &bench,
            &["agent", "session", "send", &prefix, &name, "a\nb"],
        )
        .await;
        assert_eq!(sent.code, 0, "{agent}: {}", sent.stderr);
        assert!(took < COMMAND_BOUND, "{agent}: {took:?}");
        let want = pasted(b"a\nb");
        assert!(
            wait_until(WAIT_BOUND, || bench.fakes.keys(&agent) == want),
            "{agent}: {:?}",
            bench.fakes.keys(&agent)
        );
        assert!(
            wait_until(WAIT_BOUND, || bench
                .fakes
                .printed(&agent)
                .contains(&"line a\\nb".to_string())),
            "{agent}: one prompt of two lines: {:?}",
            bench.fakes.printed(&agent)
        );
    }
}

/// A prompt over the event cap crosses the holder in blocks, in order.
///
/// A prompt of 69 999 bytes of three-byte characters goes in by
/// `send --stdin`. The fake agent gets every byte in order between the
/// two paste markers, then `0d`. The command exits 0 within 5 s. The debug log
/// of the Service holds one send line with three blocks of at most
/// 32 768 bytes each. No log line holds a character of the prompt.
///
/// Falsification: let `send` of `agent_session.rs` write the key bytes
/// as one block. The holder then refuses the input over its cap, and the
/// case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_large_prompt_is_split_on_a_character_edge() {
    let sink = LogSink::install_with("info,lptr_daemon=debug");
    let bench = Bench::start().await;
    start(&bench, "codex-1", FakeType::Codex, "task-1").await;
    let prompt = "あ".repeat(70_000 / 3).into_bytes();
    assert_eq!(prompt.len(), 69_999);
    let (sent, took) = with_stdin(
        bench.fixture.controllers[0].dir(),
        &bench.config(),
        &[
            "agent",
            "session",
            "send",
            &bench.prefix(),
            "task-1",
            "--stdin",
        ],
        prompt.clone(),
    )
    .await;
    assert_eq!(sent.code, 0, "{}", sent.stderr);
    assert!(took < COMMAND_BOUND, "the send took {took:?}");
    let want = pasted(&prompt);
    assert_eq!(
        sent.stdout_text().trim(),
        format!("sent {} bytes", want.len())
    );
    assert!(
        wait_until(Duration::from_secs(60), || bench
            .fakes
            .keys("codex-1")
            .len()
            >= want.len()),
        "every byte arrives: {} of {}",
        bench.fakes.keys("codex-1").len(),
        want.len()
    );
    assert!(
        bench.fakes.keys("codex-1") == want,
        "the bytes arrive in order between the two paste markers"
    );
    let lines = sink.lines_with("agent session send");
    assert_eq!(lines.len(), 1, "{lines:?}");
    let blocks: Vec<usize> = lines[0]
        .split("blocks=[")
        .nth(1)
        .and_then(|rest| rest.split(']').next())
        .map(|list| {
            list.split(", ")
                .map(|size| size.parse().expect("a block size"))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(blocks.len(), 3, "{}", lines[0]);
    assert!(blocks.iter().all(|size| *size <= 32_768), "{}", lines[0]);
    assert_eq!(blocks.iter().sum::<usize>(), want.len());
    assert!(
        sink.lines_with("あ").is_empty(),
        "no log line holds the prompt"
    );
}

/// A prompt over 1 000 000 bytes is a usage error before any IPC call.
///
/// `send --stdin` with 1 000 001 bytes exits 2 with the `prompt_too_large`
/// line. The keys of the fake agent stay as they were. The debug log of
/// the Service holds no send line. The same command against a data
/// directory with no Service exits 2 as well: no IPC call ran.
///
/// Falsification: let the command line skip its bound check. The
/// Controller then refuses the params with exit 1, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prompt_over_the_bound_is_a_usage_error() {
    let sink = LogSink::install_with("info,lptr_daemon=debug");
    let bench = Bench::start().await;
    start(&bench, "codex-1", FakeType::Codex, "task-1").await;
    let prefix = bench.prefix();
    let args = ["agent", "session", "send", &prefix, "task-1", "--stdin"];
    let (refused, _) = with_stdin(
        bench.fixture.controllers[0].dir(),
        &bench.config(),
        &args,
        vec![b'x'; 1_000_001],
    )
    .await;
    assert_eq!(refused.code, 2, "{}", refused.stderr);
    assert!(
        refused
            .stderr
            .contains("the prompt holds 1000000+ bytes; the limit is 1000000 bytes"),
        "{}",
        refused.stderr
    );
    std::thread::sleep(Duration::from_millis(300));
    assert!(bench.fakes.keys("codex-1").is_empty(), "no key arrived");
    assert!(sink.lines_with("agent session send").is_empty());

    let empty = tempfile::TempDir::new().expect("a data folder");
    let (offline, _) =
        with_stdin(empty.path(), &bench.config(), &args, vec![b'x'; 1_000_001]).await;
    assert_eq!(offline.code, 2, "no IPC call: {}", offline.stderr);
}

/// `interrupt` sends the interrupt key of each type.
///
/// Each command exits 0 within 5 s. `keys.txt` ends with the interrupt
/// key of the type. That key is `1b` for Codex, Claude Code, and Pi. It
/// is `03` for a custom Agent. For OpenCode it ends with two reads of `1b` at least
/// 250 ms apart. Each fake agent prints `interrupted`.
///
/// Falsification: set the pause of the OpenCode key to 0 in `launch.rs`.
/// The two Esc bytes then arrive together, the fake prints no
/// `interrupted`, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupt_sends_the_key_of_each_type() {
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    for kind in FakeType::ALL {
        let (agent, name) = (agent_of(kind), session_of(kind));
        start(&bench, &agent, kind, &name).await;
        let (done, took) = timed(&bench, &["agent", "session", "interrupt", &prefix, &name]).await;
        assert_eq!(done.code, 0, "{agent}: {}", done.stderr);
        assert!(took < COMMAND_BOUND, "{agent}: {took:?}");
        assert_eq!(done.stdout_text().trim(), "sent the interrupt key");
        let key = kind.interrupt_hex().to_string();
        let writes = kind.interrupt_writes();
        assert!(
            wait_until(WAIT_BOUND, || bench.fakes.keys(&agent).len() >= writes),
            "{agent}: {:?}",
            bench.fakes.keys(&agent)
        );
        assert_eq!(
            bench.fakes.keys(&agent),
            vec![key; writes],
            "{agent}: the keys end with the interrupt key"
        );
        if kind == FakeType::Opencode {
            let times = bench.fakes.key_times(&agent);
            let (Some(first), Some(second)) = (times[0].1, times[1].1) else {
                panic!("{agent}: each read has its time: {times:?}");
            };
            assert!(
                second - first >= 0.25,
                "{agent}: the reads are {:.3} s apart",
                second - first
            );
        }
        assert!(
            wait_until(WAIT_BOUND, || bench
                .fakes
                .printed(&agent)
                .contains(&"interrupted".to_string())),
            "{agent}: {:?}",
            bench.fakes.printed(&agent)
        );
    }
}

/// `interrupt` while the agent waits at its input still sends the key.
///
/// The fake agent of `task-1` waits at its input. `interrupt` exits 0,
/// `keys.txt` holds the key, and `show` still reads `running`.
///
/// Falsification: let `interrupt` of `agent_session.rs` answer before the
/// write. `keys.txt` then stays empty, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interrupt_while_idle_exits_zero() {
    let bench = Bench::start().await;
    start(&bench, "pi-1", FakeType::Pi, "task-1").await;
    let prefix = bench.prefix();
    let (done, took) = timed(
        &bench,
        &["agent", "session", "interrupt", &prefix, "task-1"],
    )
    .await;
    assert_eq!(done.code, 0, "{}", done.stderr);
    assert!(took < COMMAND_BOUND, "{took:?}");
    // The fake agent records the key a moment after the command.
    assert!(
        wait_until(WAIT_BOUND, || !bench.fakes.keys("pi-1").is_empty()),
        "the key reaches the agent"
    );
    assert_eq!(bench.fakes.keys("pi-1"), ["1b"]);
    std::thread::sleep(Duration::from_millis(300));
    let shown = bench
        .on_controller(&["agent", "session", "show", &prefix, "task-1", "--json"])
        .await;
    assert_eq!(shown.code, 0, "{}", shown.stderr);
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("JSON");
    assert_eq!(shown["state"], "running", "{shown}");
}

/// `send` and `interrupt` on an ended session name `attach`.
///
/// The fake agent of `task-1` exits on its stop key, and `list` reads
/// `ended`. `send task-1 "x"` and `interrupt task-1` each exit 1 with the
/// `session_ended` line, which names `lptr agent session attach`. The
/// record stays `ended`, the fake agent started once, and `process list
/// --type agent` is empty.
///
/// Falsification: let `running` of `agent_session.rs` take a record with
/// no process as running. The commands then reach no pane and fail with
/// another line, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn send_on_an_ended_session_names_attach() {
    let bench = Bench::start().await;
    start(&bench, "codex-1", FakeType::Codex, "task-1").await;
    let prefix = bench.prefix();
    let (quit, _) = timed(
        &bench,
        &["agent", "session", "send", &prefix, "task-1", "/quit"],
    )
    .await;
    assert_eq!(quit.code, 0, "{}", quit.stderr);
    let mut ended = false;
    let deadline = Instant::now() + WAIT_BOUND;
    while Instant::now() < deadline {
        if bench
            .row("task-1")
            .await
            .is_some_and(|row| row["state"] == "ended")
        {
            ended = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ended, "the list reads ended");

    for args in [
        vec!["agent", "session", "send", &prefix, "task-1", "x"],
        vec!["agent", "session", "interrupt", &prefix, "task-1"],
    ] {
        let (refused, _) = timed(&bench, &args).await;
        assert_eq!(refused.code, 1, "{args:?}: {}", refused.stderr);
        assert!(
            refused.stderr.contains(
                "the agent of this session ended; start it again with: lptr agent session attach"
            ),
            "{args:?}: {}",
            refused.stderr
        );
    }
    assert_eq!(bench.records()["sessions"][0]["state"], "ended");
    assert_eq!(bench.fakes.starts("codex-1").len(), 1, "no new start");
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

/// Add a custom Agent that runs a plain script. Then start its session
/// with `-d`, and wait until the script is ready.
async fn start_plain(bench: &Bench, agent: &str, body: &str, name: &str) {
    let script = bench.fakes.write_plain(agent, body);
    let added = bench
        .on_target(&[
            "agent",
            "add",
            agent,
            "--type",
            "custom",
            "--name",
            agent,
            "--exec",
            &script.display().to_string(),
        ])
        .await;
    assert_eq!(added.code, 0, "{}", added.stderr);
    start_again(bench, agent, name, 1).await;
}

/// Start one more session of a plain script Agent, and wait until the
/// script printed `ready` `count` times.
async fn start_again(bench: &Bench, agent: &str, name: &str, count: usize) {
    let work = bench.folder(&format!("{agent}-work"));
    bench.new_detached(agent, name, &work).await;
    assert!(
        bench.fakes.wait_plain_ready(agent, count, WAIT_BOUND),
        "{agent} starts"
    );
}

/// The line of a send to a session whose agent ended.
const ENDED_LINE: &str =
    "the agent of this session ended; start it again with: lptr agent session attach";

/// A large send to an agent that exits gives `session_ended`, and the
/// holder stays usable.
///
/// The agent of `task-1` reads one byte and exits. A prompt of 900 000
/// bytes comes from the standard input. The pane cannot hold that many
/// bytes, so a part of the prompt still waits when the agent exits. The
/// first pty write after the hangup fails, and the pane takes no keys
/// again. The holder then answers `session_not_found` for that part.
/// `send` exits 1 with the `session_ended` line, well inside 5 s. The row
/// reads `ended`. A new session of the same Agent starts, so the holder
/// serves on. The holder ends within 5 s of a SIGTERM.
///
/// The test hook of the holder holds back the reap notice by 20 ms. The
/// pane thus stays between the hangup and the reap for that time.
///
/// Falsification: drop the `slave_closed` arm of `write_some` in
/// `holder/pane.rs`. The pane then loops on a pty that takes no byte. The
/// send gets no `session_ended`, and the case goes RED. Or let the failed
/// write of `run_task` keep the key channel open. The pane then takes the
/// rest of the prompt within the 20 ms. The send prints the sent line
/// with code 0, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_a_large_send_to_an_agent_that_exits_reads_session_ended() {
    let bench = Bench::start().await;
    bench.arm_reap_late();
    let _left = common::holders::PidFileGuard(vec![bench.fakes.pid_file("shot")]);
    start_plain(
        &bench,
        "shot",
        "IFS= read -r -n 1 -d '' key\nexit 0",
        "task-1",
    )
    .await;
    let prefix = bench.prefix();
    let holders = common::holders::holder_pids(bench.fixture.target.dir());
    assert_eq!(holders.len(), 1, "one holder: {holders:?}");

    let (sent, took) = with_stdin(
        bench.fixture.controllers[0].dir(),
        &bench.config(),
        &["agent", "session", "send", &prefix, "task-1", "--stdin"],
        vec![b'z'; 900_000],
    )
    .await;
    assert_eq!(sent.code, 1, "{} {}", sent.stdout_text(), sent.stderr);
    assert!(sent.stderr.contains(ENDED_LINE), "{}", sent.stderr);
    assert!(took < COMMAND_BOUND, "the send returns at once: {took:?}");

    let mut ended = false;
    let deadline = Instant::now() + WAIT_BOUND;
    while Instant::now() < deadline && !ended {
        ended = bench
            .row("task-1")
            .await
            .is_some_and(|row| row["state"] == "ended");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ended, "the row reads ended");

    start_again(&bench, "shot", "task-2", 2).await;
    let row = bench.row("task-2").await.expect("the new row");
    assert_eq!(row["state"], "running", "{row}");

    // The holder is a child of this process. After its end it waits for
    // the drop of the bench, and it then counts as gone.
    common::holders::send_signal(holders[0], libc::SIGTERM);
    assert!(
        wait_until(COMMAND_BOUND, || !common::holders::alive(holders[0])),
        "the holder ends on SIGTERM"
    );
}

/// A send to an agent that reads nothing gives `input_stalled`.
///
/// The agent of `task-1` never reads its input. A prompt of 900 000
/// bytes fills the pty and the queue of the pane. The holder answers
/// `input_stalled` after its bound of 5 s. `send` exits 1 with the line
/// of that code, and not with the `session_ended` line. The session
/// still runs, and `stop` ends it.
///
/// Falsification: let `write_keys` of `agent_session.rs` answer
/// `session_ended` for every holder code. The line of the stall then
/// stays out, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_send_to_an_agent_that_reads_nothing_reads_input_stalled() {
    let bench = Bench::start().await;
    let _left = common::holders::PidFileGuard(vec![bench.fakes.pid_file("deaf")]);
    start_plain(&bench, "deaf", "exec sleep 600", "task-1").await;
    let prefix = bench.prefix();
    let (sent, took) = with_stdin(
        bench.fixture.controllers[0].dir(),
        &bench.config(),
        &["agent", "session", "send", &prefix, "task-1", "--stdin"],
        vec![b'z'; 900_000],
    )
    .await;
    assert_eq!(sent.code, 1, "{} {}", sent.stdout_text(), sent.stderr);
    assert!(
        sent.stderr.contains(
            "the agent took no input for 5 seconds; the earlier input stays in the agent"
        ),
        "{}",
        sent.stderr
    );
    assert!(!sent.stderr.contains(ENDED_LINE), "{}", sent.stderr);
    assert!(
        took >= Duration::from_secs(4) && took < Duration::from_secs(15),
        "the holder waits its bound: {took:?}"
    );
    let row = bench.row("task-1").await.expect("the row");
    assert_eq!(row["state"], "running", "{row}");
    let stopped = bench
        .on_controller(&["agent", "session", "stop", &prefix, "task-1"])
        .await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);
}

/// Every file below a folder, with its bytes. A file that does not read
/// gives no bytes.
fn files_below(folder: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    let mut folders = vec![folder.to_path_buf()];
    while let Some(next) = folders.pop() {
        for item in std::fs::read_dir(&next).into_iter().flatten().flatten() {
            let path = item.path();
            let Ok(kind) = item.file_type() else { continue };
            if kind.is_dir() {
                folders.push(path);
            } else if kind.is_file() {
                let bytes = std::fs::read(&path).unwrap_or_default();
                files.push((path, bytes));
            }
        }
    }
    files
}

/// Whether a run of bytes holds a text.
fn holds(bytes: &[u8], text: &str) -> bool {
    bytes
        .windows(text.len())
        .any(|window| window == text.as_bytes())
}

/// No log line holds the prompt, an argument, a variable value, or the
/// native ID. The record file holds none of the first three.
///
/// The Agent has the Advanced argument `secret-arg`. Its Advanced
/// variable is the marker variable of the fake agent, with the value
/// `secret-value`. The log of both Services is captured
/// at the trace level. The case runs `new -d`, `send "secret-prompt"`,
/// `interrupt`, a control attach of two seconds, and `stop`.
///
/// The fake agent got the argument and the variable, so both were in
/// use. No log line holds the prompt, the argument, the value, or the
/// native ID of the session. The debug log holds one line each for the
/// start, the send, the interrupt, and the end. The send line names 26
/// bytes: Codex takes the prompt in the paste form, then the Enter key.
///
/// `agent-sessions.json` has mode 0600 while the session runs. It holds
/// the native ID, and it holds no prompt, no argument, and no value. No
/// file of the two data folders holds the prompt. The registry file
/// `agents.json` alone holds the argument and the value: it is the entry
/// of the Agent.
///
/// Falsification: add the prompt bytes to the debug line of a send in
/// `agent_session.rs`. A log line then holds `secret-prompt`, and the
/// case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_log_line_holds_the_prompt_or_the_arguments() {
    use std::os::unix::fs::PermissionsExt;
    const PROMPT: &str = "secret-prompt";
    const ARGUMENT: &str = "secret-arg";
    const VALUE: &str = "secret-value";
    let sink = LogSink::install_with("trace");
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    let agent = "codex-secret";
    let script = bench.fakes.write(agent, FakeType::Codex, Hup::Default);
    let home = bench.folder("codex-secret-home");
    let added = bench
        .on_target(&[
            "agent",
            "add",
            agent,
            "--type",
            "codex",
            "--name",
            "Secret",
            "--exec",
            &script.display().to_string(),
            "--codex-home",
            &home.display().to_string(),
            "--arg",
            ARGUMENT,
            "--env",
            &format!("LPTR_FAKE_MARK={VALUE}"),
        ])
        .await;
    assert_eq!(added.code, 0, "{}", added.stderr);
    let work = bench.folder("secret-work");
    bench.new_detached(agent, "task-1", &work).await;
    assert!(bench.fakes.wait_ready(agent, 1, WAIT_BOUND), "it starts");
    assert!(
        bench.fakes.last_args(agent).contains(&ARGUMENT.to_string()),
        "the agent got the argument: {:?}",
        bench.fakes.last_args(agent)
    );
    assert_eq!(
        bench.fakes.last(agent, "LPTR_FAKE_MARK").as_deref(),
        Some(VALUE),
        "the agent got the variable"
    );

    let sent = bench
        .on_controller(&["agent", "session", "send", &prefix, "task-1", PROMPT])
        .await;
    assert_eq!(sent.code, 0, "{}", sent.stderr);
    assert_eq!(sent.stdout_text().trim(), "sent 26 bytes");
    let interrupted = bench
        .on_controller(&["agent", "session", "interrupt", &prefix, "task-1"])
        .await;
    assert_eq!(interrupted.code, 0, "{}", interrupted.stderr);
    let control = ControlClient::spawn(&bench, "task-1");
    assert_eq!(control.next_type().as_deref(), Some("attached"));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(control.detach(), Some(0));
    let shown = bench
        .on_controller(&["agent", "session", "show", &prefix, "task-1", "--json"])
        .await;
    assert_eq!(shown.code, 0, "{}", shown.stderr);
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("JSON");
    let native = shown["native_id"]
        .as_str()
        .expect("the session holds its native ID")
        .to_string();

    // The record file, while the session runs.
    let records = bench.fixture.target.dir().join("agent-sessions.json");
    let mode = std::fs::metadata(&records)
        .expect("the record file")
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "the mode of the record file");
    let text = std::fs::read_to_string(&records).expect("the record file reads");
    assert!(text.contains(&native), "the record holds the native ID");
    for secret in [PROMPT, ARGUMENT, VALUE] {
        assert!(!text.contains(secret), "the record file holds {secret}");
    }

    let stopped = bench
        .on_controller(&["agent", "session", "stop", &prefix, "task-1"])
        .await;
    assert_eq!(stopped.code, 0, "{}", stopped.stderr);

    // The logs of both Services.
    for secret in [PROMPT, ARGUMENT, VALUE, native.as_str()] {
        let lines = sink.lines_with(secret);
        assert!(lines.is_empty(), "a log line holds {secret}: {lines:?}");
    }
    assert!(
        !sink.lines_with("lptr_daemon").is_empty(),
        "the capture holds the lines of the Service"
    );
    for (what, count) in [
        ("agent session start", 1),
        ("agent session send", 1),
        ("agent session interrupt", 1),
        ("agent session end", 1),
    ] {
        let lines = sink.lines_with(what);
        assert_eq!(lines.len(), count, "{what}: {lines:?}");
    }
    let send_line = &sink.lines_with("agent session send")[0];
    assert!(send_line.contains("bytes=26"), "{send_line}");
    assert!(sink.lines_with("agent session resume").is_empty());

    // The files of the two data folders.
    let registry = bench.fixture.target.dir().join("agents.json");
    let mut scanned = 0;
    for folder in [
        bench.fixture.target.dir(),
        bench.fixture.controllers[0].dir(),
    ] {
        for (path, bytes) in files_below(folder) {
            scanned += 1;
            assert!(
                !holds(&bytes, PROMPT),
                "{} holds the prompt",
                path.display()
            );
            if path == registry {
                assert!(holds(&bytes, ARGUMENT) && holds(&bytes, VALUE));
                continue;
            }
            for secret in [ARGUMENT, VALUE] {
                assert!(!holds(&bytes, secret), "{} holds {secret}", path.display());
            }
        }
    }
    assert!(scanned >= 2, "the scan read the files of the data folders");
}

/// The end of an Agent session writes no terminal session line.
///
/// The custom Agent `my` has the Advanced argument `zz-arg`. The Claude
/// Code Agent `cl` has no Advanced argument. The Service chooses the
/// native ID of its session and gives it to the program as an argument.
/// So the command text of each session holds a secret near its start.
/// The log of both Services is captured at the trace level. Each session
/// starts with `-d` and stops.
///
/// The fake agents got the argument and the native ID. The log holds one
/// start line and one end line per Agent session. It holds no `terminal
/// session` line. No log line holds the argument, the flag of the native
/// ID, the native ID, or its first group.
///
/// Falsification: let `run_feed` of `mirror.rs` write the session end
/// line for an entry of every kind. The log then holds `terminal session
/// end` with `my zz-arg`, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_of_an_agent_session_writes_no_terminal_line() {
    const ARGUMENT: &str = "zz-arg";
    const ID_FLAG: &str = "--session-id";
    let sink = LogSink::install_with("trace");
    let bench = Bench::start().await;
    let prefix = bench.prefix();

    let custom = bench.fakes.write("my", FakeType::Custom, Hup::Default);
    let added = bench
        .on_target(&[
            "agent",
            "add",
            "my",
            "--type",
            "custom",
            "--name",
            "Mine",
            "--exec",
            &custom.display().to_string(),
            "--arg",
            ARGUMENT,
        ])
        .await;
    assert_eq!(added.code, 0, "{}", added.stderr);
    let claude = bench.fakes.write("cl", FakeType::Claude, Hup::Default);
    let config = bench.folder("cl-config");
    let added = bench
        .on_target(&[
            "agent",
            "add",
            "cl",
            "--type",
            "claude",
            "--name",
            "Second",
            "--exec",
            &claude.display().to_string(),
            "--config-dir",
            &config.display().to_string(),
        ])
        .await;
    assert_eq!(added.code, 0, "{}", added.stderr);

    let work = bench.folder("end-work");
    bench.new_detached("my", "task-my", &work).await;
    assert!(bench.fakes.wait_ready("my", 1, WAIT_BOUND), "my starts");
    assert_eq!(bench.fakes.last_args("my"), [ARGUMENT]);
    bench.new_detached("cl", "task-cl", &work).await;
    assert!(bench.fakes.wait_ready("cl", 1, WAIT_BOUND), "cl starts");
    let shown = bench
        .on_controller(&["agent", "session", "show", &prefix, "task-cl", "--json"])
        .await;
    assert_eq!(shown.code, 0, "{}", shown.stderr);
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("JSON");
    let native = shown["native_id"]
        .as_str()
        .expect("the session holds its native ID")
        .to_string();
    assert_eq!(
        bench.fakes.last_args("cl"),
        [ID_FLAG, native.as_str()],
        "the native ID is the one extra argument"
    );
    let first_group = native.split('-').next().expect("the first group");
    assert_eq!(first_group.len(), 8, "{native}");

    for name in ["task-my", "task-cl"] {
        let stopped = bench
            .on_controller(&["agent", "session", "stop", &prefix, name])
            .await;
        assert_eq!(stopped.code, 0, "{name}: {}", stopped.stderr);
    }

    // The end line of the Agent session follows the removal from the
    // mirror. A line of the feed is thus in the capture by then.
    assert!(
        wait_until(WAIT_BOUND, || sink.lines_with("agent session end").len()
            == 2),
        "one end line per session: {:?}",
        sink.lines_with("agent session end")
    );
    let starts = sink.lines_with("agent session start");
    assert_eq!(starts.len(), 2, "{starts:?}");
    let terminal = sink.lines_with("terminal session");
    assert!(terminal.is_empty(), "a terminal session line: {terminal:?}");
    for secret in [ARGUMENT, ID_FLAG, native.as_str(), first_group] {
        let lines = sink.lines_with(secret);
        assert!(lines.is_empty(), "a log line holds {secret}: {lines:?}");
    }
}

/// `send` and `interrupt` do not wait for the read of the native ID.
///
/// The list call of the OpenCode fake agent waits 8 s. The record of
/// the session has no native ID yet. `send` exits 0 within 5 s, and so
/// does `interrupt`. The keys of both reach the agent. Each command
/// started a read of the store: the fake agent got a list call. After
/// the wait is gone, `show` reads the native ID.
///
/// Falsification: let `running` of `agent_session.rs` wait for the read.
/// `send` then takes 8 s, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn send_and_interrupt_do_not_wait_for_the_native_id_read() {
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    let agent = "opencode-1";
    start(&bench, agent, FakeType::Opencode, "task-1").await;
    let state = bench.fakes.state_of(agent);
    std::fs::write(state.join("opencode-list.sleep"), "8").expect("the wait of the list");

    let (sent, took) = timed(
        &bench,
        &["agent", "session", "send", &prefix, "task-1", "slow store"],
    )
    .await;
    assert_eq!(sent.code, 0, "{}", sent.stderr);
    assert!(took < COMMAND_BOUND, "the send took {took:?}");
    let (interrupted, took) = timed(
        &bench,
        &["agent", "session", "interrupt", &prefix, "task-1"],
    )
    .await;
    assert_eq!(interrupted.code, 0, "{}", interrupted.stderr);
    assert!(took < COMMAND_BOUND, "the interrupt took {took:?}");
    let mut want = hex(b"slow store\r");
    want.extend(hex(FakeType::Opencode.interrupt_key()));
    assert!(
        wait_until(WAIT_BOUND, || bench.fakes.keys(agent).len() >= want.len()),
        "the keys arrive: {:?}",
        bench.fakes.keys(agent)
    );
    let calls = std::fs::read_to_string(state.join("opencode-list-calls.txt")).unwrap_or_default();
    assert!(
        calls.lines().count() >= 1,
        "the send started a read of the store"
    );

    std::fs::remove_file(state.join("opencode-list.sleep")).expect("the wait goes");
    let deadline = Instant::now() + WAIT_BOUND;
    loop {
        let shown = bench
            .on_controller(&["agent", "session", "show", &prefix, "task-1", "--json"])
            .await;
        assert_eq!(shown.code, 0, "{}", shown.stderr);
        let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("JSON");
        if shown["native_id"].is_string() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "show reads the native ID: {shown}"
        );
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// One native ID read of an Agent runs at a time.
///
/// The list call of the OpenCode fake agent waits 8 s and then exits 1.
/// The record of the session has no native ID. Four commands follow,
/// `send` and `interrupt` in turn, 1.2 s apart. Each one comes more than
/// one second after the one before, and each exits 0 within 5 s. The fake
/// agent got one list call in that time: the read of the first command
/// still runs. That read then ends with its debug line. The wait and the
/// exit code go. `show` starts a second list call and reads the native
/// ID. The end of a read thus frees its Agent for the next one.
///
/// Falsification: let `current` of `agent_session.rs` start a read while
/// one runs. The fake agent then gets four list calls, and the case goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_native_id_read_of_an_agent_runs_at_a_time() {
    const READ_FAILED: &str = "agent store read failed";
    let sink = LogSink::install_with("info,lptr_daemon=debug");
    let bench = Bench::start().await;
    let prefix = bench.prefix();
    let agent = "opencode-1";
    let state = bench.fakes.state_of(agent);
    std::fs::create_dir_all(&state).expect("the state folder");
    // The wait is there before the first read, so no read finds the ID.
    std::fs::write(state.join("opencode-list.sleep"), "8").expect("the wait of the list");
    std::fs::write(state.join("opencode-list.exit"), "1").expect("the exit code of the list");
    start(&bench, agent, FakeType::Opencode, "task-1").await;
    let list_calls = || {
        std::fs::read_to_string(state.join("opencode-list-calls.txt"))
            .unwrap_or_default()
            .lines()
            .count()
    };
    assert!(
        bench.records()["sessions"][0].get("native_id").is_none(),
        "the record has no native ID: {}",
        bench.records()
    );
    // A read of the start can still run. The first command comes after
    // its gap.
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let before = list_calls();
    let running_before = before - sink.lines_with(READ_FAILED).len();
    assert!(
        running_before <= 1,
        "{before} list calls before the commands"
    );

    for index in 0..4 {
        if index > 0 {
            tokio::time::sleep(Duration::from_millis(1_200)).await;
        }
        let args: Vec<&str> = if index % 2 == 0 {
            vec!["agent", "session", "send", &prefix, "task-1", "x"]
        } else {
            vec!["agent", "session", "interrupt", &prefix, "task-1"]
        };
        let (done, took) = timed(&bench, &args).await;
        assert_eq!(done.code, 0, "command {index}: {}", done.stderr);
        assert!(took < COMMAND_BOUND, "command {index} took {took:?}");
    }
    // The commands add one list call, unless a read of the start still
    // runs.
    let during = list_calls();
    assert_eq!(
        during,
        before + 1 - running_before,
        "one read runs at a time: {before} list calls before, {during} after"
    );

    // The running read ends at its exit code, with one debug line.
    assert!(
        wait_until(WAIT_BOUND, || sink.lines_with(READ_FAILED).len() == during),
        "each read ended: {:?}",
        sink.lines_with(READ_FAILED)
    );
    std::fs::remove_file(state.join("opencode-list.sleep")).expect("the wait goes");
    std::fs::remove_file(state.join("opencode-list.exit")).expect("the exit code goes");
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let shown = bench
        .on_controller(&["agent", "session", "show", &prefix, "task-1", "--json"])
        .await;
    assert_eq!(shown.code, 0, "{}", shown.stderr);
    let shown: serde_json::Value = serde_json::from_slice(&shown.stdout).expect("JSON");
    assert!(
        shown["native_id"].is_string(),
        "a new read gives the native ID: {shown}"
    );
    assert_eq!(list_calls(), during + 1, "the show ran one more list call");
}
