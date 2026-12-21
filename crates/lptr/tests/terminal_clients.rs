//! Command-line tests of more than one client on one terminal session.
//!
//! One Target and one Controller run inside the test process, over the
//! loopback address. The Target starts its session holder from the `lptr`
//! binary of this build. A guard ends that holder at the end of each case.
//! Interactive clients run on the pty harness. A test build of such a
//! client logs the body of each event that it receives. A control client
//! runs `terminal attach --control` with pipes.
//! No case advertises or browses on the local network.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

use common::holders::HolderGuard;
use common::pty::{PTY_BOUND, PtyClient};
use common::services::Fixture;
use data_encoding::BASE64;
use lptr::attach::EVENT_LOG_VAR;
use lptr::i18n::Catalog;
use lptr_cap_terminal::session_msg::{self, SessionMsg};
use serde_json::{Map, Value};

/// One line of the control client, parsed.
type Line = Map<String, Value>;

/// The bound of one wait for a line of a control client.
const LINE_BOUND: Duration = Duration::from_secs(60);

/// The detach key of the default sequence: `ctrl-\` then `d`.
const DETACH: &[u8] = b"\x1cd";

/// The age of a backlog that pauses a client, as the holder states it.
const PAUSE_AFTER: Duration = lptr_cap_terminal::holder::pane::PAUSE_AFTER;

/// The types of the events of a whole session: their `pane` is null.
const SESSION_EVENTS: [&str; 3] = ["detached", "error", "session_exit"];

/// Read the English catalog.
fn english() -> Catalog {
    Catalog::load(&["en".parse().expect("a valid language tag")])
}

/// The time now, in milliseconds since the Unix epoch.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Parse one line of a control client.
fn parse(line: &str) -> Line {
    match serde_json::from_str::<Value>(line) {
        Ok(Value::Object(fields)) => fields,
        other => panic!("each line must be one JSON object: {line:?} ({other:?})"),
    }
}

/// The type word of a line.
fn kind(line: &Line) -> &str {
    line["type"].as_str().unwrap_or_default()
}

/// The decoded bytes of the `data` key of a line.
fn data_of(line: &Line) -> Vec<u8> {
    let data = line["data"].as_str().expect("the line must carry data");
    match line["encoding"].as_str() {
        Some("utf8") => data.as_bytes().to_vec(),
        Some("base64") => BASE64
            .decode(data.as_bytes())
            .expect("the data must be base64"),
        other => panic!("an unknown encoding: {other:?}"),
    }
}

/// The bytes of every `output` line, joined.
fn output_bytes(lines: &[Line]) -> Vec<u8> {
    lines
        .iter()
        .filter(|line| kind(line) == "output")
        .flat_map(data_of)
        .collect()
}

/// The text of the screen that a snapshot line rebuilds.
fn snapshot_text(line: &Line) -> String {
    let cols = line["cols"]
        .as_u64()
        .and_then(|cols| u16::try_from(cols).ok());
    let rows = line["rows"]
        .as_u64()
        .and_then(|rows| u16::try_from(rows).ok());
    let (Some(cols), Some(rows)) = (cols, rows) else {
        panic!("a snapshot must carry its size: {line:?}");
    };
    let mut grid = lptr_grid::PaneGrid::new(cols, rows, 100);
    grid.feed(&data_of(line));
    let state = grid.state();
    (0..state.rows)
        .map(|row| state.text(row))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The size of a `resized` or `snapshot` line: columns, then rows.
fn size_of(line: &Line) -> (u64, u64) {
    (
        line["cols"].as_u64().unwrap_or_default(),
        line["rows"].as_u64().unwrap_or_default(),
    )
}

/// Read the events of an event log: one base64 message body per line.
fn read_log(path: &Path) -> Vec<SessionMsg> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(|line| {
            let body = BASE64
                .decode(line.as_bytes())
                .expect("each log line must be base64");
            session_msg::decode(&body).expect("each log line must hold one message")
        })
        .collect()
}

/// The bytes of every `output` event of a log, joined.
fn received_bytes(events: &[SessionMsg]) -> Vec<u8> {
    events
        .iter()
        .filter_map(|event| match event {
            SessionMsg::Output { data, .. } => Some(data.as_slice()),
            _ => None,
        })
        .flatten()
        .copied()
        .collect()
}

/// Create a session of `/bin/sh` without an attach, and return its ID.
async fn new_session(fixture: &Fixture, name: &str) -> String {
    let prefix = fixture.target_prefix();
    let output = fixture
        .controller_run(
            0,
            &[
                "terminal", "new", &prefix, "-d", "--name", name, "--shell", "/bin/sh",
            ],
        )
        .await;
    assert_eq!(output.code, 0, "the start must pass: {}", output.stderr);
    let output = fixture
        .controller_run(0, &["terminal", "list", &prefix, "--json"])
        .await;
    assert_eq!(output.code, 0, "the list must pass: {}", output.stderr);
    let list: Value = serde_json::from_slice(&output.stdout).expect("the list must be JSON");
    list["sessions"]
        .as_array()
        .and_then(|sessions| sessions.iter().find(|session| session["name"] == name))
        .and_then(|session| session["id"].as_str())
        .map(str::to_string)
        .unwrap_or_else(|| panic!("the list must hold {name}: {list}"))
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

/// Attach one interactive client of a size, with an event log, and wait
/// for its shell.
fn attach(fixture: &Fixture, name: &str, size: (u16, u16), log: &Path, tag: &str) -> PtyClient {
    let prefix = fixture.target_prefix();
    let log = log.display().to_string();
    let mut client = PtyClient::spawn(
        fixture.controllers[0].dir(),
        &["terminal", "attach", &prefix, name],
        &[(EVENT_LOG_VAR, log.as_str())],
        size.0,
        size.1,
    );
    wait_ready(&mut client, tag);
    client
}

/// Detach one interactive client with the detach key. It exits with 0.
fn detach(client: &mut PtyClient) {
    client.type_bytes(DETACH);
    let status = client.wait_exit(PTY_BOUND).expect("the client must end");
    assert_eq!(status.code(), Some(0), "a detach ends with 0");
}

/// One `terminal attach --control` process with pipes.
///
/// A thread reads the lines of the standard output and gives them to the
/// test. The test can hold that thread: the pipe then fills, as a reader
/// that stopped. Another thread keeps the error output. The drop ends the
/// process.
struct ControlClient {
    /// The process.
    child: Option<Child>,
    /// The standard input of the process, until the test closes it.
    stdin: Option<ChildStdin>,
    /// The lines of the standard output, in order.
    lines: mpsc::Receiver<String>,
    /// The hold flag of the reader thread.
    hold: Arc<AtomicBool>,
    /// The error output so far.
    stderr: Arc<Mutex<String>>,
    /// Every line that the test took, parsed.
    seen: Vec<Line>,
}

impl ControlClient {
    /// Start a control client of the Controller on one session.
    fn spawn(fixture: &Fixture, name: &str) -> Self {
        let mut command = Command::new(assert_cmd::cargo::cargo_bin("lptr"));
        command.env_remove("RUST_LOG");
        command
            .args(["terminal", "attach", "--control"])
            .arg(fixture.target_prefix())
            .arg(name)
            .env("LPTR_DATA_DIR", fixture.controllers[0].dir())
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().expect("the lptr binary must start");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("the output must be a pipe");
        let stderr = child
            .stderr
            .take()
            .expect("the error output must be a pipe");
        let hold = Arc::new(AtomicBool::new(false));
        let (lines_tx, lines) = mpsc::channel();
        let held = Arc::clone(&hold);
        std::thread::spawn(move || {
            let mut stdout = BufReader::new(stdout);
            loop {
                if held.load(Ordering::Relaxed) {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
                let mut line = String::new();
                match stdout.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        if lines_tx.send(line).is_err() {
                            return;
                        }
                    }
                }
            }
        });
        let errors = Arc::new(Mutex::new(String::new()));
        let kept = Arc::clone(&errors);
        std::thread::spawn(move || {
            let mut stderr = BufReader::new(stderr);
            let mut line = String::new();
            while matches!(stderr.read_line(&mut line), Ok(read) if read > 0) {
                kept.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push_str(&line);
                line.clear();
            }
        });
        Self {
            child: Some(child),
            stdin,
            lines,
            hold,
            stderr: errors,
            seen: Vec::new(),
        }
    }

    /// Stop or resume the reads of the standard output.
    fn hold_reads(&self, held: bool) {
        self.hold.store(held, Ordering::Relaxed);
    }

    /// Write one request line to the standard input.
    fn send(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().expect("the input must be open");
        stdin
            .write_all(format!("{line}\n").as_bytes())
            .and_then(|()| stdin.flush())
            .expect("the request must go in");
    }

    /// Close the standard input.
    fn close_input(&mut self) {
        drop(self.stdin.take());
    }

    /// Take the next line within a bound. Every line is one JSON object.
    fn next(&mut self, bound: Duration) -> Option<Line> {
        let text = self.lines.recv_timeout(bound).ok()?;
        assert!(text.ends_with('\n'), "a line ends with a line break");
        let line = parse(&text);
        self.seen.push(line.clone());
        Some(line)
    }

    /// Take lines until one of a kind comes, and return it.
    ///
    /// The whole search has one bound.
    fn until(&mut self, wanted: &str) -> Line {
        let deadline = Instant::now() + LINE_BOUND;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let Some(line) = self.next(left) else {
                panic!(
                    "a {wanted} line must come; the errors: {}",
                    self.stderr_text()
                );
            };
            if kind(&line) == wanted {
                return line;
            }
        }
    }

    /// Take every line that comes within a quiet time.
    fn drain(&mut self, quiet: Duration) {
        while self.next(quiet).is_some() {}
    }

    /// Wait for the end of the process, with a bound.
    fn wait_exit(&mut self, bound: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + bound;
        loop {
            let child = self.child.as_mut()?;
            if let Ok(Some(status)) = child.try_wait() {
                self.child = None;
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Report whether the process still runs.
    fn running(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|child| matches!(child.try_wait(), Ok(None)))
    }

    /// The error output so far.
    fn stderr_text(&self) -> String {
        self.stderr
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for ControlClient {
    fn drop(&mut self) {
        self.hold_reads(false);
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// An interactive client and a control client get the same output.
///
/// Session `same` runs `/bin/sh`. Client A attaches on the pty harness at
/// 80 by 24 and logs each event that it receives. A control client
/// attaches. A prints ASCII and UTF-8 text, then the bytes `ff fe`, then a
/// marker. The control client prints one JSON object per line. Each line
/// carries `v` 1 and a `seq` that counts from 1. It also carries the time
/// in Unix milliseconds, the type, the session ID, and `pane`. `pane` is the pane
/// ID, and null on an event of the whole session. The UTF-8 text stands as
/// `utf8`, and the chunk with `ff fe` as `base64`. The decoded output
/// bytes of the control client equal the bytes of the replica of A. The
/// interval starts at the snapshot of the control client. The shell is idle
/// at that snapshot, so the log of A gives the start of the interval.
/// Keys on the input of the control client get
/// `control_client` with their ID. The end of the input detaches the
/// control client with the code 0. Its `detached` line has a null pane,
/// and its error output has the return line. `--control` is not in the
/// help of `terminal attach`.
///
/// Falsification: let the control client render every output as lossy
/// UTF-8 text (`put_bytes`). The chunk with `ff fe` then loses those
/// bytes, and the search for them goes RED. Let `put_bytes` write `#` for
/// each `$` of the text. The markers stay, and the equality with the log
/// of A goes RED. Let the renderer drop the first output event after the
/// snapshot. The rest is still a suffix of the log of A, and the equality
/// of the interval goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn interactive_and_control_same_output() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let cat = english();
    let started_ms = now_ms();
    let id = new_session(&fixture, "same").await;
    let logs = tempfile::tempdir().expect("the directory must open");
    let log = logs.path().join("interactive.jsonl");
    let mut interactive = attach(&fixture, "same", (80, 24), &log, "joined");
    let mut control = ControlClient::spawn(&fixture, "same");
    let attached = control.until("attached");
    assert_eq!(attached["name"], "same");
    control.until("snapshot");
    // The shell is idle here: its prompt came before the control client
    // attached. The output that A received so far stays out of the
    // interval.
    let offset = received_bytes(&read_log(&log)).len();

    // The bytes are octal escapes, so the typed line is ASCII.
    interactive.type_bytes(
        b"printf 'ascii-%d \\346\\274\\242\\345\\255\\227\\n' 42; sleep 0.5; \
          printf '\\377\\376\\n'; echo done-$((6*7))\r",
    );
    assert!(
        interactive.wait_text("done-42", PTY_BOUND),
        "the shell must print the marker: {}",
        interactive.screen_text()
    );
    let deadline = Instant::now() + LINE_BOUND;
    while !String::from_utf8_lossy(&output_bytes(&control.seen)).contains("done-42\r\n") {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            control.next(left).is_some(),
            "the control client must print the marker"
        );
    }

    control.send(r#"{"type":"input","id":9,"data":"x"}"#);
    let refused = control.until("error");
    assert_eq!(
        refused["code"], "control_client",
        "a control client sends no keys"
    );
    assert_eq!(refused["id"], 9, "the refusal echoes the ID");

    control.close_input();
    let detached = control.until("detached");
    assert!(detached["pane"].is_null(), "an event of the whole session");
    let status = control
        .wait_exit(PTY_BOUND)
        .expect("the end of the input must end the client");
    assert_eq!(status.code(), Some(0), "{}", control.stderr_text());
    control.drain(Duration::from_millis(200));
    assert!(
        control
            .stderr_text()
            .contains(&cat.get1("msg-detached", "name", "same")),
        "the return line: {}",
        control.stderr_text()
    );

    let ended_ms = now_ms();
    for (index, line) in control.seen.iter().enumerate() {
        assert_eq!(line["v"], 1, "{line:?}");
        assert_eq!(line["seq"], index + 1, "seq counts from 1: {line:?}");
        let time = line["time_ms"].as_u64().expect("the time is a number");
        assert!(
            (started_ms..=ended_ms).contains(&time),
            "the time is Unix milliseconds: {line:?}"
        );
        assert!(line["type"].is_string(), "the type word: {line:?}");
        assert_eq!(line["session"], id.as_str(), "the session ID: {line:?}");
        if SESSION_EVENTS.contains(&kind(line)) {
            assert!(line["pane"].is_null(), "{line:?}");
        } else {
            assert!(line["pane"].is_u64(), "a pane event: {line:?}");
        }
    }
    let outputs: Vec<&Line> = control
        .seen
        .iter()
        .filter(|line| kind(line) == "output")
        .collect();
    let text = outputs
        .iter()
        .find(|line| String::from_utf8_lossy(&data_of(line)).contains("ascii-42 漢字"))
        .expect("an output line holds the UTF-8 text");
    assert_eq!(text["encoding"], "utf8", "valid UTF-8 stands as text");
    let binary = outputs
        .iter()
        .find(|line| data_of(line).windows(2).any(|bytes| bytes == [0xff, 0xfe]))
        .expect("an output line holds the bytes ff fe");
    assert_eq!(binary["encoding"], "base64", "bytes that are no UTF-8");

    detach(&mut interactive);
    let received = received_bytes(&read_log(&log));
    let printed = output_bytes(&control.seen);
    let interval = received.get(offset..).unwrap_or_default();
    assert!(
        String::from_utf8_lossy(&printed).contains("done-42"),
        "the control client printed the command"
    );
    assert_eq!(
        interval,
        printed.as_slice(),
        "the decoded output equals what the replica received in the interval: {:?} {:?}",
        String::from_utf8_lossy(interval),
        String::from_utf8_lossy(&printed)
    );

    let help = fixture
        .controller_run(0, &["terminal", "attach", "--help"])
        .await;
    assert_eq!(help.code, 0);
    let help = help.stdout_text();
    assert!(help.contains("--detach-keys"), "the help of attach: {help}");
    assert!(!help.contains("--control"), "the flag is hidden: {help}");
}

/// Type a line that prints the size of the pty and the SIGWINCH count.
/// Then wait until the screen shows the expected line.
fn size_step(client: &mut PtyClient, tag: &str, expected: &str) {
    client.type_bytes(
        format!("printf '{tag}-%s-w%s\\n' \"$(stty size | tr ' ' x)\" \"$w\"\r").as_bytes(),
    );
    let line = format!("{tag}-{expected}");
    assert!(
        client.wait_text(&line, PTY_BOUND),
        "the shell must print {line}: {}",
        client.screen_text()
    );
}

/// Wait for a `resized` line of a size in a control client.
fn wait_resized(control: &mut ControlClient, size: (u64, u64)) {
    loop {
        let line = control.until("resized");
        if size_of(&line) == size {
            return;
        }
    }
}

/// The sizes of the `resized` events of a log, each checked against the
/// snapshot that follows it.
fn resizes(events: &[SessionMsg]) -> Vec<(u16, u16)> {
    let mut sizes = Vec::new();
    for (index, event) in events.iter().enumerate() {
        let SessionMsg::Resized { cols, rows, .. } = event else {
            continue;
        };
        match events.get(index + 1) {
            Some(SessionMsg::Snapshot {
                cols: snapshot_cols,
                rows: snapshot_rows,
                ..
            }) => assert_eq!(
                (snapshot_cols, snapshot_rows),
                (cols, rows),
                "the snapshot has the size"
            ),
            other => panic!("a snapshot follows resized: {other:?}"),
        }
        sizes.push((*cols, *rows));
    }
    sizes
}

/// The most recent interactive client sets the size, and a local resize
/// reaches the shell.
///
/// The session starts at 80 by 24. The shell counts SIGWINCH and prints
/// `stty size` at each step. Client A attaches at 100 by 30: 30 100.
/// Client B attaches at 80 by 24: 24 80. A control client attaches: still
/// 24 80, and no SIGWINCH. B detaches: 30 100. A resizes its terminal to
/// 120 by 40: 40 120, and the shell gets one more SIGWINCH. A gets
/// `resized` and a snapshot of that size at each of the four changes, its
/// own attach too. A gets nothing at the attach of the control client. The
/// control client gets `resized` and a snapshot at the last two changes. B
/// gets `attached`, then `resized` to 80 by 24, then a snapshot of that
/// size.
///
/// Falsification: let `apply_size` pick the oldest interactive client.
/// The attach of B then keeps 30 100, and the second step goes RED. Let an
/// attach skip the `resized` of its own client. The log of B then holds no
/// `resized`, and its check goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn latest_interactive_sets_size() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    new_session(&fixture, "sized").await;
    let logs = tempfile::tempdir().expect("the directory must open");
    let (log_a, log_b) = (logs.path().join("a.jsonl"), logs.path().join("b.jsonl"));
    let mut first = attach(&fixture, "sized", (100, 30), &log_a, "first");
    first.type_bytes(b"w=0; trap 'w=$((w+1))' WINCH\r");
    size_step(&mut first, "one", "30x100-w0");

    let mut second = attach(&fixture, "sized", (80, 24), &log_b, "second");
    size_step(&mut first, "two", "24x80-w1");

    let mut control = ControlClient::spawn(&fixture, "sized");
    let snapshot = control.until("snapshot");
    assert_eq!(
        size_of(&snapshot),
        (80, 24),
        "the control client sees the size"
    );
    size_step(&mut first, "three", "24x80-w1");

    detach(&mut second);
    wait_resized(&mut control, (100, 30));
    assert_eq!(size_of(&control.until("snapshot")), (100, 30));
    size_step(&mut first, "four", "30x100-w2");

    first.resize(120, 40);
    wait_resized(&mut control, (120, 40));
    assert_eq!(size_of(&control.until("snapshot")), (120, 40));
    size_step(&mut first, "five", "40x120-w3");

    detach(&mut first);
    control.close_input();
    assert_eq!(
        control
            .wait_exit(PTY_BOUND)
            .and_then(|status| status.code()),
        Some(0)
    );
    assert_eq!(
        resizes(&read_log(&log_a)),
        [(100, 30), (80, 24), (100, 30), (120, 40)],
        "A gets its own change, each later change, and nothing at the control attach"
    );
    let b = read_log(&log_b);
    assert!(
        matches!(b.first(), Some(SessionMsg::Attached { .. })),
        "{b:?}"
    );
    assert!(
        matches!(
            b.get(1),
            Some(SessionMsg::Resized {
                cols: 80,
                rows: 24,
                ..
            })
        ),
        "B gets resized after attached: {:?}",
        b.get(1)
    );
    assert!(
        matches!(
            b.get(2),
            Some(SessionMsg::Snapshot {
                cols: 80,
                rows: 24,
                ..
            })
        ),
        "B gets its snapshot after resized: {:?}",
        b.get(2)
    );
    assert_eq!(
        resizes(&b),
        [(80, 24)],
        "B gets the change of its own attach alone"
    );
}

/// A paused control client never slows the shell or the other client. An
/// interactive client that stalls resumes by itself.
///
/// Client A attaches on the pty harness and logs its events. A control
/// client attaches. A `continue` before any pause gets an `error` line with
/// `not_paused` and its ID. The reader of the control client then stops. A runs `seq 1 2000000` and
/// a marker. A shows the marker while the reader of the control client
/// stays stopped. The output reaches A without a gap of 3 seconds. A wait
/// for the paused client would take the 5 seconds of the pause bound. The
/// reader resumes after the marker, and not earlier than 10 seconds after
/// its stop. The wait for the marker has the bound of a line, so a slow
/// host only makes the stop longer. When the reader resumes, the control client prints
/// `pause`. It still runs, `terminal show` still lists it, and it prints
/// no output until `continue`. A `continue` request gives a snapshot that
/// echoes its ID and shows the marker, and output follows it.
///
/// Then the terminal of A stalls while A runs the output again with a new
/// marker. A resumes with no key when its terminal reads again. Its log
/// holds `pause`, then a snapshot. Its screen shows the new marker.
///
/// Falsification: let the pane read no pty output while a client holds
/// more than 64 events (`pane::run`). A then waits for the paused client,
/// and the gap assertion goes RED. Let `LineRenderer::continue_request`
/// give nothing outside a pause. The early `continue` then gets no line,
/// and the wait for its answer goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn paused_control_client() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let prefix = fixture.target_prefix();
    new_session(&fixture, "flood").await;
    let logs = tempfile::tempdir().expect("the directory must open");
    let log = logs.path().join("interactive.jsonl");
    let mut interactive = attach(&fixture, "flood", (80, 24), &log, "joined");
    let mut control = ControlClient::spawn(&fixture, "flood");
    control.until("snapshot");
    control.send(r#"{"type":"continue","id":5}"#);
    let early = control.until("error");
    assert_eq!(
        early["code"], "not_paused",
        "a continue outside a pause: {early:?}"
    );
    assert_eq!(early["id"], 5, "the answer echoes the ID");

    control.hold_reads(true);
    let held = Instant::now();
    interactive.type_bytes(b"seq 1 2000000; echo end-$((6*7))\r");
    interactive.reset_gap();
    assert!(
        interactive.wait_text("end-42", LINE_BOUND),
        "A must end the output while the control client is paused: {}",
        interactive.screen_text()
    );
    let gap = interactive.longest_gap();
    assert!(
        gap < Duration::from_secs(3),
        "A never waits for the paused client: a gap of {gap:?}"
    );
    // The reader stays stopped for twice the pause bound at least.
    let resume = held + Duration::from_secs(10);
    std::thread::sleep(resume.saturating_duration_since(Instant::now()));

    control.hold_reads(false);
    let paused = control.until("pause");
    assert!(paused["pane"].is_u64(), "{paused:?}");
    assert!(control.running(), "the paused client stays attached");
    let show = fixture
        .controller_run(0, &["terminal", "show", &prefix, "flood", "--json"])
        .await;
    assert_eq!(show.code, 0, "{}", show.stderr);
    let show: Value = serde_json::from_slice(&show.stdout).expect("the show must be JSON");
    let kinds: Vec<&str> = show["clients"]
        .as_array()
        .expect("the show lists the clients")
        .iter()
        .filter_map(|client| client["kind"].as_str())
        .collect();
    assert!(
        kinds.contains(&"control"),
        "the control client stays: {show}"
    );
    let quiet = control.next(Duration::from_millis(500));
    assert!(quiet.is_none(), "no output until continue: {quiet:?}");

    control.send(r#"{"type":"continue","id":7}"#);
    let mut between = Vec::new();
    let snapshot = loop {
        let line = control.until_any();
        if kind(&line) == "snapshot" {
            break line;
        }
        between.push(kind(&line).to_string());
    };
    assert!(between.is_empty(), "the snapshot comes first: {between:?}");
    assert_eq!(snapshot["id"], 7, "the snapshot answers the continue");
    let screen = snapshot_text(&snapshot);
    assert!(
        screen.contains("end-42"),
        "the snapshot shows the screen: {screen}"
    );

    // The terminal of A stalls during the next output.
    interactive.type_bytes(b"seq 1 2000000; echo fin-$((6*7))\r");
    interactive.hold_reads(true);
    std::thread::sleep(PAUSE_AFTER + Duration::from_secs(5));
    interactive.hold_reads(false);
    assert!(
        interactive.wait_text("fin-42", LINE_BOUND),
        "A must resume by itself: {}",
        interactive.screen_text()
    );
    let events = read_log(&log);
    let pause = events
        .iter()
        .position(|event| matches!(event, SessionMsg::Pause { .. }))
        .expect("the stalled terminal pauses A");
    assert!(
        events[pause..]
            .iter()
            .any(|event| matches!(event, SessionMsg::Snapshot { .. })),
        "a snapshot follows the pause of A"
    );
    let after = control.until("output");
    assert!(after["pane"].is_u64(), "output follows the continue");

    detach(&mut interactive);
    control.hold_reads(false);
    control.close_input();
    let status = control.wait_exit(LINE_BOUND);
    assert_eq!(
        status.and_then(|status| status.code()),
        Some(0),
        "{}",
        control.stderr_text()
    );
}

impl ControlClient {
    /// Take the next line within the line bound, of any kind.
    fn until_any(&mut self) -> Line {
        let Some(line) = self.next(LINE_BOUND) else {
            panic!("a line must come; the errors: {}", self.stderr_text());
        };
        line
    }
}

/// The colored text of numbered line `n`, as a scrollback fetch gives it.
///
/// The shell prints line `n` with the basic text color `n % 8`. The fetch
/// starts each line with SGR 0 and ends it in the default style.
fn colored(n: usize) -> Vec<u8> {
    format!("\x1b[0;3{}mline {n}\x1b[0m", n % 8).into_bytes()
}

/// The length of a scrollback with the line cap `cap` after `pushed`
/// lines. At the cap, the oldest tenth goes before the next line comes.
fn trimmed_len(pushed: usize, cap: usize) -> usize {
    let mut len = 0;
    for _ in 0..pushed {
        if len >= cap {
            len -= (cap / 10).max(1);
        }
        len += 1;
    }
    len
}

/// Set the scrollback cap of the Target for the next session.
fn set_scrollback_lines(dir: &Path, lines: usize) {
    let path = dir.join(lptr_cap_terminal::config::CONFIG_NAME);
    let text = std::fs::read_to_string(&path).unwrap_or_default();
    // An earlier section of this test is the last part of the file.
    let kept = text.split("[terminal]").next().unwrap_or_default();
    std::fs::write(
        &path,
        format!("{kept}[terminal]\nscrollback_lines = {lines}\n"),
    )
    .expect("the config file must take the cap");
}

/// Clear the screen and the scrollback of a session, then print numbered
/// lines 1 to `count` in color.
///
/// The screen has 24 rows. After the output, the screen holds the last 23
/// lines and the prompt, so `count - 23` lines went into the scrollback.
fn print_numbered(client: &mut PtyClient, count: usize) {
    client.type_bytes(
        format!(
            "printf '\\033[H\\033[2J\\033[3J'; seq 1 {count} | \
             awk '{{printf \"\\033[3%dmline %d\\033[m\\n\", $1 % 8, $1}}'\r"
        )
        .as_bytes(),
    );
    assert!(
        client.wait_text(&format!("line {count}"), LINE_BOUND),
        "the shell must print the lines: {}",
        client.screen_text()
    );
}

/// Fetch a range of the scrollback through a control client, and return
/// the decoded lines.
fn fetch(control: &mut ControlClient, id: u32, start: u32, count: u32) -> Vec<Vec<u8>> {
    control.send(&format!(
        r#"{{"type":"scrollback","id":{id},"start":{start},"count":{count}}}"#
    ));
    let answer = control.until("scrollback_lines");
    assert_eq!(answer["id"], id, "the answer echoes the ID");
    assert!(answer["pane"].is_u64(), "a pane event: {answer:?}");
    answer["lines"]
        .as_array()
        .expect("the answer carries its lines")
        .iter()
        .map(|line| data_of(line.as_object().expect("each line is an object")))
        .collect()
}

/// Print lines into a new session with a cap, attach a control client,
/// and return both clients.
async fn numbered_session(
    fixture: &Fixture,
    name: &str,
    count: usize,
    log: &Path,
) -> (PtyClient, ControlClient) {
    new_session(fixture, name).await;
    let mut interactive = attach(fixture, name, (80, 24), log, name);
    print_numbered(&mut interactive, count);
    let mut control = ControlClient::spawn(fixture, name);
    control.until("snapshot");
    (interactive, control)
}

/// The control client fetches the scrollback as colored text lines. The
/// line cap follows the config key, with the ten percent trim.
///
/// Session `fetch` has the default cap of 5000 lines. The shell clears
/// the screen and the scrollback and prints 12 000 numbered lines in color.
/// 11 977 lines then went into the scrollback. At the cap, the scrollback
/// drops its oldest tenth, so it keeps 4977 lines: numbers 7001 to 11 977.
/// The fetch of lines 0 to 100 gives numbers 7001 to 7100 as colored text,
/// in order. A fetch with the largest count gives all 4977 lines. A range
/// past the end is cut: from line 4970, 7 lines come. From line 4977 and
/// from the largest start, no line comes. The Target then sets
/// `terminal.scrollback_lines` to 0: a new session that prints 200 lines
/// keeps none. With 10 000, a new session prints 10 024 lines, so 10 001
/// lines went into the scrollback. The first trim dropped 1000 lines, and
/// the scrollback keeps 9001 lines: numbers 1001 to 10 001.
///
/// Falsification: let the holder ignore the config file and use the
/// default cap (`Holder::scrollback_lines`). The session with the cap 0
/// then keeps lines, and its assertion goes RED. Let the pane start a
/// fetch one line late. The first fetch then starts at 7002, and the
/// first assertion goes RED. Let the grid drop a fifth at the cap. The
/// session with the cap 10 000 then keeps 8001 lines, and its count
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scrollback_fetch() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let logs = tempfile::tempdir().expect("the directory must open");
    let log = logs.path().join("interactive.jsonl");
    let pushed = 12_000 - 23;

    let (mut interactive, mut control) = numbered_session(&fixture, "fetch", 12_000, &log).await;
    let kept = trimmed_len(pushed, 5000);
    assert_eq!(kept, 4977, "the cap keeps 90 to 100 percent");
    let oldest = pushed - kept + 1;
    assert_eq!(oldest, 7001);
    let first: Vec<Vec<u8>> = (oldest..oldest + 100).map(colored).collect();
    assert_eq!(
        fetch(&mut control, 1, 0, 100),
        first,
        "the first 100 lines are colored text in order"
    );
    let all = fetch(&mut control, 2, 0, u32::MAX);
    assert_eq!(
        all.len(),
        kept,
        "the scrollback follows the cap and the trim"
    );
    assert_eq!(all.first(), Some(&colored(oldest)));
    assert_eq!(all.last(), Some(&colored(pushed)));
    let tail: Vec<Vec<u8>> = (pushed - 6..=pushed).map(colored).collect();
    assert_eq!(fetch(&mut control, 3, 4970, 100), tail, "a range is cut");
    assert!(fetch(&mut control, 4, 4977, 10).is_empty(), "past the end");
    assert!(fetch(&mut control, 5, u32::MAX, u32::MAX).is_empty());
    control.close_input();
    detach(&mut interactive);

    set_scrollback_lines(fixture.target.dir(), 0);
    let (mut interactive, mut control) = numbered_session(&fixture, "none", 200, &log).await;
    assert!(
        fetch(&mut control, 1, 0, u32::MAX).is_empty(),
        "the cap 0 keeps no line"
    );
    control.close_input();
    detach(&mut interactive);

    // One line past the cap drops the oldest tenth. This count tells the
    // ten percent trim from other trims.
    set_scrollback_lines(fixture.target.dir(), 10_000);
    let (mut interactive, mut control) = numbered_session(&fixture, "most", 10_024, &log).await;
    let pushed = 10_024 - 23;
    let kept = trimmed_len(pushed, 10_000);
    assert_eq!(kept, 9001);
    let all = fetch(&mut control, 1, 0, u32::MAX);
    assert_eq!(all.len(), kept, "the config key sets the cap");
    assert_eq!(all.first(), Some(&colored(1001)));
    assert_eq!(all.last(), Some(&colored(pushed)));
    control.close_input();
    let status = control.wait_exit(PTY_BOUND);
    assert_eq!(status.and_then(|status| status.code()), Some(0));
    detach(&mut interactive);
}
