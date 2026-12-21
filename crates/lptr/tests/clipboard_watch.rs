//! Command-line tests of `lptr clipboard get --watch`.
//!
//! One Target and its Controllers run inside the test process, over the
//! loopback address. The Target holds a fake clipboard in memory behind
//! the platform trait, so no case needs a display. A program of the
//! Target changes the fake clipboard, and the watch reports each change.
//! No case advertises or browses on the local network.

mod common;

use std::io::{BufRead, Read};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::log_sink::LogSink;
use common::services::{Fixture, Guard, Output, Service, wait_for_output};
use lptr::i18n::Catalog;
use lptr_cap_clipboard::HandOverStop;
use lptr_cap_clipboard::platform::fake::MemoryPlatform;
use lptr_cap_clipboard::platform::{PNG_SIGNATURE, PlatformError, Snapshot};

/// The bound of one change, as the spec states it.
const CHANGE_BOUND: Duration = Duration::from_secs(1);

/// The bound of the first line: the Session opens first.
const FIRST_BOUND: Duration = Duration::from_secs(15);

/// The bound of the end of a watch after a revoke or a lost Session.
const END_BOUND: Duration = Duration::from_secs(5);

/// The pause of a watch before each new read after a busy read.
const BUSY_PAUSE: Duration = Duration::from_millis(250);

/// The catalog key of the reason of a Session that the Target dropped.
const LOST_SESSION_KEY: &str = "error-session-lost";

/// The wait that shows that no further line, Session, or connection
/// comes.
const QUIET: Duration = Duration::from_millis(800);

/// Read the English catalog.
fn english() -> Catalog {
    Catalog::load(&["en".parse().expect("a valid language tag")])
}

/// Put a fake clipboard behind the clipboard provider of a Service.
fn fake_clipboard(service: &Service) -> Arc<MemoryPlatform> {
    let fake = Arc::new(MemoryPlatform::new());
    service
        .daemon()
        .clipboard()
        .use_platform_for_test(Box::new(Arc::clone(&fake)))
        .expect("the fake clipboard must start");
    fake
}

/// A text item of a program of the Target.
fn text_item(text: &str) -> Snapshot {
    Snapshot {
        text: Some(text.as_bytes().to_vec()),
        ..Snapshot::default()
    }
}

/// A text with no squeezed spaces.
fn squash(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// One running watch command with its output lines.
///
/// A reader thread takes each output. The standard output thread can
/// wait for a release first, so the command meets a full pipe.
struct Watch {
    /// The command under its guard: it ends at the drop.
    guard: Guard,
    /// The lines of the standard output.
    stdout: mpsc::Receiver<String>,
    /// The lines of the error output.
    stderr: mpsc::Receiver<String>,
    /// The release of a held standard output reader.
    release: Option<mpsc::Sender<()>>,
}

impl Watch {
    /// Start `clipboard get <target> --watch` of one Controller.
    fn start(fixture: &Fixture, controller: usize, arguments: &[&str], held: bool) -> Self {
        Self::start_on(
            fixture.controllers[controller].dir(),
            &fixture.target_prefix(),
            arguments,
            held,
        )
    }

    /// Start `clipboard get <point> --watch` from one data folder.
    fn start_on(dir: &std::path::Path, point: &str, arguments: &[&str], held: bool) -> Self {
        let mut command = Fixture::command(dir, "C");
        command
            .args(["clipboard", "get", point, "--watch"])
            .args(arguments);
        let mut child = command.spawn().expect("the lptr binary must start");
        let out = child.stdout.take().expect("a piped output");
        let err = child.stderr.take().expect("a piped error output");
        let (release, go) = mpsc::channel::<()>();
        let (out_lines, stdout) = mpsc::channel();
        std::thread::spawn(move || {
            if held {
                let _ = go.recv();
            }
            for line in std::io::BufReader::new(out).lines() {
                let Ok(line) = line else { break };
                if out_lines.send(line).is_err() {
                    break;
                }
            }
        });
        let (err_lines, stderr) = mpsc::channel();
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(err).lines() {
                let Ok(line) = line else { break };
                if err_lines.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            guard: Guard::new(child),
            stdout,
            stderr,
            release: held.then_some(release),
        }
    }

    /// Let a held standard output reader read.
    fn release(&mut self) {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
    }

    /// The next line of the standard output within a bound.
    fn line(&self, bound: Duration) -> Option<String> {
        self.stdout.recv_timeout(bound).ok()
    }

    /// The next JSON line of the standard output within a bound.
    fn json(&self, bound: Duration) -> serde_json::Value {
        let line = self.line(bound).expect("a JSON line within the bound");
        serde_json::from_str(&line).expect("each line is one JSON object")
    }

    /// The next line of the error output within a bound.
    fn err_line(&self, bound: Duration) -> Option<String> {
        self.stderr.recv_timeout(bound).ok()
    }

    /// Wait for the end of the command within a bound.
    fn exit(&mut self, bound: Duration) -> Option<i32> {
        let deadline = Instant::now() + bound;
        while Instant::now() < deadline {
            if let Some(code) = self.guard.try_code() {
                return Some(code);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        None
    }

    /// Every error line so far.
    fn err_text(&self) -> String {
        self.err_lines().join("\n")
    }

    /// Every error line so far, one by one.
    fn err_lines(&self) -> Vec<String> {
        std::iter::from_fn(|| self.stderr.try_recv().ok()).collect()
    }
}

/// The Session IDs between the Target and one Controller. The first is
/// in the table of the Target, the second in the table of the Controller.
fn session_ids(fixture: &Fixture, controller: usize) -> (Option<u64>, Option<u64>) {
    let peer = fixture.controllers[controller].device_id();
    let target = fixture.target.device_id();
    let at_target = fixture
        .target
        .daemon()
        .sessions()
        .lock()
        .expect("the table must lock")
        .get(&peer)
        .map(|session| session.id().as_u64());
    let at_controller = fixture.controllers[controller]
        .daemon()
        .sessions()
        .lock()
        .expect("the table must lock")
        .get(&target)
        .map(|session| session.id().as_u64());
    (at_target, at_controller)
}

/// Check that no new Session stands between the Target and one
/// Controller. Each end holds the Session of `before`, or none.
fn no_new_session(fixture: &Fixture, controller: usize, before: (Option<u64>, Option<u64>)) {
    let after = session_ids(fixture, controller);
    assert!(
        after.0.is_none() || after.0 == before.0,
        "the Target holds no new Session: {before:?} then {after:?}"
    );
    assert!(
        after.1.is_none() || after.1 == before.1,
        "the Controller holds no new Session: {before:?} then {after:?}"
    );
}

/// The catalog line of the skip of a concealed or transient item,
/// without its sequence and origin.
fn skip_tail() -> String {
    let words = english().get2("msg-clipboard-watch-skipped", "seq", "", "origin", "");
    words
        .split(": ")
        .nth(1)
        .expect("the catalog line has a tail")
        .to_string()
}

/// A PNG of the signature and some bytes.
fn png_bytes(len: usize) -> Vec<u8> {
    let mut png = PNG_SIGNATURE.to_vec();
    png.extend(std::iter::repeat_n(7, len));
    png
}

/// The sequence of a JSON item.
fn seq_of(item: &serde_json::Value) -> u64 {
    item["seq"].as_u64().expect("a sequence")
}

/// Run one `clipboard` command of a Controller against the Target.
async fn clipboard(fixture: &Fixture, controller: usize, arguments: &[&str]) -> Output {
    let prefix = fixture.target_prefix();
    let mut all = vec!["clipboard", arguments[0], prefix.as_str()];
    all.extend_from_slice(&arguments[1..]);
    fixture.controller_run(controller, &all).await
}

/// Check the stderr header line of one JSON item: its sequence and its
/// origin.
fn assert_header(watch: &Watch, item: &serde_json::Value, origin: &str) {
    let header = watch.err_line(CHANGE_BOUND).expect("a header line");
    let seq = seq_of(item);
    assert!(
        header.starts_with(&format!("seq {seq} from {origin}")),
        "{header}"
    );
}

/// A watch prints the current item first. Then it prints each change
/// within one second: five change lines plus the current line, and no
/// seventh line. Three local copies show the Target origin and a rising
/// sequence. Two sets show the origin of their Controller. Each JSON
/// item also gets its header line on stderr.
///
/// Falsification: count the current item as seen in `serve_watch`
/// (`lptr-cap-clipboard/src/lib.rs`). The first line then misses, and
/// the case goes RED. Let the actor give no event pass to a watch in
/// `run_actor`. The local copies then come late, and the case goes RED.
/// Write no header in the JSON mode of `print_item`
/// (`lptr/src/commands/clipboard.rs`). The header assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changes() {
    let fixture = Fixture::start(2).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("zero"));
    let watch = Watch::start(&fixture, 0, &["--json"], false);
    let first = watch.json(FIRST_BOUND);
    assert_eq!(first["text"], "zero", "the current item comes first");
    assert_eq!(first["origin"], serde_json::json!({ "kind": "target" }));
    assert_header(&watch, &first, "target");
    let mut last = seq_of(&first);

    for text in ["one", "two", "three"] {
        let changed = Instant::now();
        fake.put(text_item(text));
        let item = watch.json(CHANGE_BOUND);
        assert!(changed.elapsed() <= CHANGE_BOUND, "{:?}", changed.elapsed());
        assert_eq!(item["text"], text);
        assert_eq!(item["origin"], serde_json::json!({ "kind": "target" }));
        assert!(seq_of(&item) > last, "the sequence rises: {item}");
        assert_header(&watch, &item, "target");
        last = seq_of(&item);
    }

    for controller in [0, 1] {
        let text = format!("from {controller}");
        let asked = Instant::now();
        let set = clipboard(&fixture, controller, &["set", &text]).await;
        assert_eq!(set.code, 0, "the set passes: {}", set.stderr);
        let set_took = asked.elapsed();
        let item = watch.json(CHANGE_BOUND);
        // The write of the item ends before the set returns. The line
        // therefore comes within one second of that end.
        assert!(
            asked.elapsed() <= set_took + CHANGE_BOUND,
            "the set took {set_took:?}, the line came after {:?}",
            asked.elapsed()
        );
        assert_eq!(item["text"], text);
        let short_id = fixture.controllers[controller].short_id();
        assert_eq!(item["origin"]["kind"], "controller");
        assert_eq!(item["origin"]["short_id"], short_id.as_str());
        assert!(seq_of(&item) > last, "the sequence rises: {item}");
        assert_header(&watch, &item, &format!("controller {short_id}"));
        last = seq_of(&item);
    }
    assert_eq!(watch.line(QUIET), None, "no seventh line");
    assert!(watch.err_lines().is_empty(), "no further stderr line");
}

/// A watch prints one skip line for a concealed item and no content.
/// With `--include-concealed` it prints the content with
/// `concealed: true`.
///
/// Falsification: show every item in `serve_watch`. The first watch
/// then prints the content, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concealed_skip() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("open"));
    let watch = Watch::start(&fixture, 0, &[], false);
    assert_eq!(watch.line(FIRST_BOUND).as_deref(), Some("open"));
    let header = watch.err_line(CHANGE_BOUND).expect("a header line");
    assert!(header.contains("seq"), "{header}");
    let tail = skip_tail();
    for marked in [
        Snapshot {
            concealed: true,
            ..text_item("s3cret")
        },
        Snapshot {
            transient: true,
            ..text_item("tr4nsient")
        },
    ] {
        fake.put(marked);
        let skipped = watch.err_line(CHANGE_BOUND).expect("a skip line");
        assert!(skipped.contains(&tail), "{skipped}");
        assert_eq!(watch.line(QUIET), None, "no content of a marked item");
        assert!(
            watch.err_lines().is_empty(),
            "exactly one skip line for the item"
        );
    }
    fake.put(text_item("after"));
    assert_eq!(
        watch.line(CHANGE_BOUND).as_deref(),
        Some("after"),
        "no content of the marked items"
    );
    drop(watch);

    fake.put(Snapshot {
        concealed: true,
        ..text_item("s3cret")
    });
    let shown = Watch::start(&fixture, 0, &["--include-concealed", "--json"], false);
    let item = shown.json(FIRST_BOUND);
    assert_eq!(item["text"], "s3cret");
    assert_eq!(item["concealed"], true);
    assert_header(&shown, &item, "target");
}

/// A client reads nothing for 12.5 s while 50 copies of 1 MiB come. The
/// hold is longer than the stall bound of one IPC reply. The client
/// keeps its watch and gets the newest item once the hold ends. Each
/// item it gets is whole. The Service reads one pending item at a time,
/// so the client gets a few items, not 50.
///
/// Falsification: mark the changes as seen after each sent item in
/// `serve_watch`. The newest item then never comes, and the case goes
/// RED. Write the watch updates with the stall bound in `put`
/// (`lptr-daemon/src/clipboard.rs`). The Service then drops the held
/// client, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_client() {
    const SIZE: usize = 1 << 20;
    const COPIES: usize = 50;
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    let letter = |n: usize| char::from(b'a' + u8::try_from(n % 26).expect("a letter"));
    let big = |n: usize| letter(n).to_string().repeat(SIZE);
    fake.put(text_item(&format!("{}{}", big(0), "!")));
    let mut watch = Watch::start(&fixture, 0, &["--json"], true);
    // Let the current item fill the pipe of the held client.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let reads_before = fake.read_calls();
    let held = Instant::now();
    for n in 1..=COPIES {
        fake.put(text_item(&format!("{}{n}", big(n))));
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    assert!(
        held.elapsed() >= Duration::from_secs(12),
        "{:?}",
        held.elapsed()
    );
    let reads_held = fake.read_calls() - reads_before;
    assert_eq!(
        watch.guard.try_code(),
        None,
        "the held client keeps its watch"
    );
    watch.release();
    let newest = format!("{}{COPIES}", big(COPIES));
    let mut got = Vec::new();
    loop {
        let item = watch.json(Duration::from_secs(20));
        let text = item["text"].as_str().expect("a text item").to_string();
        assert_eq!(
            text.len()
                - text
                    .trim_start_matches(text.chars().next().unwrap_or('a'))
                    .len(),
            SIZE,
            "the item is whole"
        );
        let done = text == newest;
        got.push(seq_of(&item));
        if done {
            break;
        }
    }
    println!(
        "slow client: {} items after {COPIES} copies; the Service read {reads_held} items in the hold",
        got.len()
    );
    assert!(got.len() <= 4, "the newest replaces the backlog: {got:?}");
    assert!(got.windows(2).all(|two| two[0] < two[1]), "{got:?}");
    assert!(
        reads_held <= 2,
        "one pending item at most: {reads_held} reads"
    );
}

/// A revoke ends a running watch with `no_grant` within 5 s. The Target
/// sends the end on the watch stream itself. No new Session follows on
/// either end, and no connection attempt reaches the Target.
///
/// A lost Session ends another watch with the reason of that Session,
/// never `no_grant`. The Target still admits Sessions, yet no new
/// Session and no connection attempt follow.
///
/// Falsification: drop the end of the clipboard watches in
/// `revoke_grant_by_prefix` (`lptr-daemon/src/session_lifecycle.rs`).
/// The watch then reads the lost Session, and the revoke assertion goes
/// RED. Map the end code of the revoke to the internal error in
/// `end_error` (`lptr-daemon/src/clipboard.rs`). The revoke assertion
/// goes RED as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_ends() {
    let sink = LogSink::install();
    let fixture = Fixture::start(2).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("kept"));
    let no_grant = squash(&english().get("error-no-grant"));

    let mut revoked = Watch::start(&fixture, 0, &[], false);
    assert_eq!(revoked.line(FIRST_BOUND).as_deref(), Some("kept"));
    let before = session_ids(&fixture, 0);
    assert!(before.0.is_some() && before.1.is_some(), "{before:?}");
    let attempts = sink.lines_with("inbound connection").len();
    let prefix = fixture.controllers[0].device_id().full()[..12].to_string();
    let asked = Instant::now();
    let revoke = fixture.target_run(&["grant", "revoke", &prefix]).await;
    assert_eq!(revoke.code, 0, "the revoke passes: {}", revoke.stderr);
    let code = revoked.exit(END_BOUND);
    assert!(asked.elapsed() <= END_BOUND, "{:?}", asked.elapsed());
    assert_eq!(code, Some(1), "the watch exits with 1");
    let text = revoked.err_text();
    assert!(squash(&text).contains(&no_grant), "{text}");
    // The final of the Target names the build of the Service. A final with
    // no build reads as another build, and the client prints the notice.
    assert!(
        !text.contains("notice:"),
        "the relayed final names the build: {text}"
    );
    tokio::time::sleep(QUIET).await;
    no_new_session(&fixture, 0, before);
    assert_eq!(
        sink.lines_with("inbound connection").len(),
        attempts,
        "no connection attempt follows the revoke"
    );

    let mut lost = Watch::start(&fixture, 1, &[], false);
    assert_eq!(lost.line(FIRST_BOUND).as_deref(), Some("kept"));
    let before = session_ids(&fixture, 1);
    let peer = fixture.controllers[1].device_id();
    let id = fixture
        .target
        .daemon()
        .sessions()
        .lock()
        .expect("the table must lock")
        .get(&peer)
        .map(|session| session.id())
        .expect("a Session of the watch");
    let attempts = sink.lines_with("inbound connection").len();
    let streams = admitted_streams(&fixture);
    // The table drops the Session alone. The Target still admits a new
    // Session, so a reconnect would show.
    let removed = fixture
        .target
        .daemon()
        .sessions()
        .lock()
        .expect("the table must lock")
        .remove_if_id(&peer, id);
    assert!(removed, "the Session leaves the table");
    let code = lost.exit(END_BOUND + Duration::from_secs(1));
    assert_eq!(code, Some(1), "the watch exits with 1");
    let text = lost.err_text();
    assert!(!squash(&text).contains(&no_grant), "{text}");
    assert!(
        !text.contains("notice:"),
        "the final of the lost Session names the build: {text}"
    );
    assert!(
        squash(&text).contains(&squash(&english().get(LOST_SESSION_KEY))),
        "the watch names the reason of its Session: {text}"
    );
    assert!(lost.line(QUIET).is_none(), "no new item");
    no_new_session(&fixture, 1, before);
    assert_eq!(
        sink.lines_with("inbound connection").len(),
        attempts,
        "no connection attempt follows the lost Session"
    );
    assert_eq!(
        admitted_streams(&fixture),
        streams,
        "no other stream opens on the old Session"
    );
}

/// The number of streams that the gate of the Target admitted so far.
fn admitted_streams(fixture: &Fixture) -> u64 {
    fixture
        .target
        .daemon()
        .providers()
        .lock()
        .expect("the registry must lock")
        .admitted_streams()
}

/// A Target can send the end code of a revoke for a live grant. The
/// watch then ends with `no_grant` and exit 1. The Target owns its grant, so
/// its word decides. The grant stays.
///
/// Falsification: map the end code of the revoke to the internal error
/// in `end_error` (`lptr-daemon/src/clipboard.rs`). The `no_grant`
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_revoke_end() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("kept"));
    let mut watch = Watch::start(&fixture, 0, &[], false);
    assert_eq!(watch.line(FIRST_BOUND).as_deref(), Some("kept"));
    let peer = fixture.controllers[0].device_id().full();
    let clipboard = fixture.target.daemon().clipboard();
    assert_eq!(
        clipboard.end_streams_of(&peer),
        1,
        "one stream of the Controller"
    );
    let ended = clipboard.wait_for_stream_ends(&peer, END_BOUND).await;
    assert_eq!(ended, 1, "one watch of the Controller ends");
    assert_eq!(watch.exit(END_BOUND), Some(1), "the watch exits with 1");
    let text = watch.err_text();
    assert!(
        squash(&text).contains(&squash(&english().get("error-no-grant"))),
        "{text}"
    );
    let grants = fixture.target_run(&["grant", "list", "--json"]).await;
    assert_eq!(grants.code, 0, "{}", grants.stderr);
    let listed = grants.stdout_text();
    assert!(listed.contains(&peer[..12]), "the grant stays: {listed}");
}

/// The human output gives one header line on stderr per item. The text
/// goes to stdout with an added newline. An image goes to `<seq>.png` in
/// the image folder, with no content on stdout.
///
/// Falsification: write no header line in `print_item`
/// (`lptr/src/commands/clipboard.rs`). The header assertion goes RED.
/// Add no newline. The next line then joins the text, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn human_output() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    let folder = tempfile::tempdir().expect("a folder");
    let images = folder.path().join("out");
    fake.put(text_item("no newline"));
    let watch = Watch::start(
        &fixture,
        0,
        &["--image", images.to_str().expect("a UTF-8 path")],
        false,
    );
    assert_eq!(watch.line(FIRST_BOUND).as_deref(), Some("no newline"));
    let header = watch.err_line(CHANGE_BOUND).expect("a header line");
    assert!(header.contains("from target"), "{header}");
    assert!(header.contains("text, 10 bytes"), "{header}");

    let mut png = PNG_SIGNATURE.to_vec();
    png.extend_from_slice(&[7; 100]);
    fake.put(Snapshot {
        image: Some(png.clone()),
        ..Snapshot::default()
    });
    let header = watch.err_line(CHANGE_BOUND).expect("a header line");
    assert!(header.contains("image, 108 bytes"), "{header}");
    let seq: u64 = header
        .split_whitespace()
        .nth(1)
        .and_then(|seq| seq.parse().ok())
        .expect("the sequence in the header");
    let saved = std::fs::read(images.join(format!("{seq}.png"))).expect("the image file");
    assert!(saved == png, "the file holds the image");
    fake.put(text_item("after"));
    assert_eq!(
        watch.line(CHANGE_BOUND).as_deref(),
        Some("after"),
        "the image prints no content"
    );
}

/// A watch on a Target with no display fails as `get` does.
///
/// Falsification: pass over `no_display` in the watch of the provider.
/// The watch then waits, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn headless() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.fail_with(Some(PlatformError::NoDisplay));
    let mut command = Fixture::command(fixture.controllers[0].dir(), "C");
    command.args(["clipboard", "get", &fixture.target_prefix(), "--watch"]);
    let output = wait_for_output(Guard::new(
        command.spawn().expect("the lptr binary must start"),
    ))
    .await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(
        squash(&output.stderr).contains(&squash(&english().get("error-clipboard-no-display"))),
        "{}",
        output.stderr
    );
}

/// A mixed item (text and an image) prints its text and, with
/// `--image <folder>`, also saves its image as `<seq>.png`. The human
/// watch gives one header line that names both types. The JSON watch
/// gives one object with the text and the image path.
///
/// Falsification: send only the first type of an item in `serve_watch`
/// (`lptr-cap-clipboard/src/lib.rs`). The image file then misses, and
/// the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mixed_item() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    let folder = tempfile::tempdir().expect("a folder");
    let human_dir = folder.path().join("human");
    let json_dir = folder.path().join("json");
    let png = png_bytes(50);
    fake.put(Snapshot {
        text: Some(b"both".to_vec()),
        image: Some(png.clone()),
        ..Snapshot::default()
    });
    let human = Watch::start(
        &fixture,
        0,
        &["--image", human_dir.to_str().expect("a UTF-8 path")],
        false,
    );
    assert_eq!(human.line(FIRST_BOUND).as_deref(), Some("both"));
    let header = human.err_line(CHANGE_BOUND).expect("a header line");
    assert!(
        header.contains("text, 4 bytes, and image, 58 bytes"),
        "{header}"
    );
    let seq: u64 = header
        .split_whitespace()
        .nth(1)
        .and_then(|seq| seq.parse().ok())
        .expect("the sequence in the header");
    let saved = std::fs::read(human_dir.join(format!("{seq}.png"))).expect("the image file");
    assert!(saved == png, "the file holds the image");
    assert!(human.err_lines().is_empty(), "one header line for the item");

    let json = Watch::start(
        &fixture,
        0,
        &[
            "--json",
            "--image",
            json_dir.to_str().expect("a UTF-8 path"),
        ],
        false,
    );
    let item = json.json(FIRST_BOUND);
    assert_eq!(item["text"], "both");
    let path = json_dir.join(format!("{}.png", seq_of(&item)));
    assert_eq!(item["image"], path.to_str().expect("a UTF-8 path"));
    assert!(std::fs::read(&path).expect("the image file") == png);
    assert_header(&json, &item, "target");
}

/// A busy read gets three more reads, 250 ms apart. A change whose
/// reads pass within them prints as usual, after the three pauses. A
/// change that stays busy gets one stderr skip line, and the watch goes
/// on.
///
/// Falsification: set `WATCH_BUSY_PAUSE` to 10 ms. The late item then
/// comes before three pauses, and the case goes RED. Give a busy read
/// no retry in `watch_read`
/// (`lptr-cap-clipboard/src/lib.rs`). The first change is then skipped,
/// and the case goes RED. End the watch at a busy read in
/// `serve_watch`. The watch then exits, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn busy_read() {
    // The actor tries each read three times. A watch read refused as
    // busy thus takes three platform calls.
    const CALLS_PER_READ: u64 = 3;
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("zero"));
    let mut watch = Watch::start(&fixture, 0, &[], false);
    assert_eq!(watch.line(FIRST_BOUND).as_deref(), Some("zero"));
    assert!(watch.err_line(CHANGE_BOUND).is_some(), "a header line");
    let bound = CHANGE_BOUND * 2;

    // The first read and two retries stay busy; the third retry passes.
    fake.busy_times(3 * CALLS_PER_READ);
    let first = fake.read_times().len();
    fake.put(text_item("late"));
    assert_eq!(watch.line(bound).as_deref(), Some("late"));
    // Three watch pauses lie between the last call of the first read and
    // the passing call. The fake takes the time of each call itself.
    let calls = fake.read_times();
    let last_busy = first + CALLS_PER_READ as usize - 1;
    let passing = first + 3 * CALLS_PER_READ as usize;
    assert!(calls.len() > passing, "{} reads", calls.len() - first);
    let paused = calls[passing].duration_since(calls[last_busy]);
    // The spec value, not the constant: a changed constant must fail.
    assert!(paused >= BUSY_PAUSE * 3, "three busy pauses: {paused:?}");
    let header = watch.err_line(CHANGE_BOUND).expect("a header line");
    assert!(header.contains("text, 4 bytes"), "{header}");

    // Every read of this change stays busy.
    fake.busy_times(4 * CALLS_PER_READ);
    fake.put(text_item("lost"));
    let skipped = watch.err_line(bound).expect("a skip line");
    assert!(
        squash(&skipped).contains(&squash(&english().get("msg-clipboard-watch-busy"))),
        "{skipped}"
    );
    assert_eq!(watch.line(QUIET), None, "no content of the skipped change");
    assert!(watch.err_lines().is_empty(), "one skip line");
    fake.put(text_item("after"));
    assert_eq!(watch.line(CHANGE_BOUND).as_deref(), Some("after"));
    assert_eq!(watch.guard.try_code(), None, "the watch goes on");
}

/// An empty item, a text that is not UTF-8, and an image that is not a
/// PNG send nothing. The watch goes on and prints the next item.
///
/// Falsification: end the watch at a bad representation in
/// `watch_skips` (`lptr-cap-clipboard/src/lib.rs`). The watch then
/// exits, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty_and_malformed() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("zero"));
    let mut watch = Watch::start(&fixture, 0, &[], false);
    assert_eq!(watch.line(FIRST_BOUND).as_deref(), Some("zero"));
    assert!(watch.err_line(CHANGE_BOUND).is_some(), "a header line");
    for item in [
        Snapshot::default(),
        Snapshot {
            text: Some(vec![0xff, 0xfe, 0x00]),
            ..Snapshot::default()
        },
        Snapshot {
            image: Some(b"GIF89a no png".to_vec()),
            ..Snapshot::default()
        },
    ] {
        fake.put(item);
        assert_eq!(watch.line(QUIET), None, "nothing on stdout");
        assert!(watch.err_lines().is_empty(), "nothing on stderr");
    }
    fake.put(text_item("after"));
    assert_eq!(watch.line(CHANGE_BOUND).as_deref(), Some("after"));
    assert_eq!(watch.guard.try_code(), None, "the watch goes on");
}

/// Start a watch, read its first bytes, and close the reader of its
/// standard output, as `head -c 4` does.
fn watch_with_closed_output(
    fixture: &Fixture,
    arguments: &[&str],
) -> (Guard, std::process::ChildStderr) {
    let mut command = Fixture::command(fixture.controllers[0].dir(), "C");
    command
        .args(["clipboard", "get", &fixture.target_prefix(), "--watch"])
        .args(arguments);
    let mut child = command.spawn().expect("the lptr binary must start");
    let mut out = child.stdout.take().expect("a piped output");
    let err = child.stderr.take().expect("a piped error output");
    let mut first = [0u8; 4];
    out.read_exact(&mut first).expect("the first bytes");
    drop(out);
    (Guard::new(child), err)
}

/// A watch whose reader closes the standard output ends quietly with
/// exit 0 at the next item. This holds in JSON mode and in human mode. Its error
/// output holds no error line.
///
/// Falsification: count a closed output as a failure in `out`
/// (`lptr/src/commands/clipboard.rs`). The human watch then exits 1, and
/// the case goes RED. Ignore the failed write in the JSON mode. That
/// watch then runs on, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closed_output() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("zero"));
    for (n, arguments) in [&["--json"][..], &[][..]].into_iter().enumerate() {
        let (mut guard, mut err) = watch_with_closed_output(&fixture, arguments);
        fake.put(text_item(&format!("change {n}")));
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut code = None;
        while code.is_none() && Instant::now() < deadline {
            code = guard.try_code();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(code, Some(0), "{arguments:?}: a quiet end with 0");
        let mut text = String::new();
        let _ = err.read_to_string(&mut text);
        assert!(!text.contains("error"), "{arguments:?}: {text}");
    }
}

/// Ctrl-C ends the watch of the CLI. The Target then stops its watch:
/// later changes cause no read.
///
/// Falsification: drop the arm of the gone client from the wait of the
/// next item in `next_header_body` (`lptr-daemon/src/clipboard.rs`).
/// The Target then reads each later change, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ctrl_c() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("zero"));
    let mut watch = Watch::start(&fixture, 0, &[], false);
    assert_eq!(watch.line(FIRST_BOUND).as_deref(), Some("zero"));
    let pid = watch.guard.pid().expect("the process ID of the watch");
    // SAFETY: kill(2) sends SIGINT to a child process of this test. The
    // call reads and writes no memory of this process.
    let sent = unsafe { libc::kill(pid, libc::SIGINT) };
    assert_eq!(sent, 0, "the signal reaches the watch");
    assert!(watch.exit(END_BOUND).is_some(), "the watch ends");
    tokio::time::sleep(QUIET).await;
    let reads = fake.read_calls();
    for n in 0..3 {
        fake.put(text_item(&format!("later {n}")));
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    tokio::time::sleep(QUIET).await;
    assert_eq!(fake.read_calls(), reads, "the Target reads no later change");
}

/// The bound of a revoke while a Controller holds its credit. It holds
/// the wait of the revoke for the watch ends, and a margin.
const HELD_REVOKE_BOUND: Duration = Duration::from_millis(1500);

/// A copy that a program of the Target makes after the revoke starts.
const AFTER_REVOKE: &str = "copied-after-the-revoke";

/// The short prefix of the Device ID of a Service.
fn prefix_of(service: &Service) -> String {
    service.device_id().full()[..12].to_string()
}

/// Fill the stream of a held watch: four copies of 1 MiB.
///
/// The client reads nothing, so the Target waits for credit inside an
/// item.
async fn fill_held(fake: &MemoryPlatform) {
    const SIZE: usize = 1 << 20;
    for n in 0..4u8 {
        let letter = char::from(b'a' + n);
        fake.put(text_item(&letter.to_string().repeat(SIZE)));
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
}

/// The Target also controls Controller 0, and watches its clipboard.
///
/// The answer is the fake clipboard of Controller 0 and the watch of
/// the Target. The watch already printed its first item.
async fn reverse_watch(fixture: &mut Fixture) -> (Arc<MemoryPlatform>, Watch) {
    fixture.controllers[0].listen().await;
    let fake = fake_clipboard(&fixture.controllers[0]);
    fake.put(text_item("reverse-zero"));
    fixture.controllers[0].seed_record(&fixture.target, true, true, "target");
    fixture
        .target
        .seed_record(&fixture.controllers[0], true, true, "controller");
    fixture.target.seed_discovery(&fixture.controllers[0]);
    let watch = Watch::start_on(
        fixture.target.dir(),
        &prefix_of(&fixture.controllers[0]),
        &[],
        false,
    );
    assert_eq!(watch.line(FIRST_BOUND).as_deref(), Some("reverse-zero"));
    (fake, watch)
}

/// Wait until the Target holds no grant of a Controller.
///
/// A copy made after this wait comes after the removal of the grant.
/// The time of the CLI start thus never moves it.
async fn grant_gone(fixture: &Fixture, controller: usize) {
    let peer = fixture.controllers[controller].device_id();
    let deadline = Instant::now() + HELD_REVOKE_BOUND;
    loop {
        let held = fixture
            .target
            .daemon()
            .trust_store()
            .lock()
            .expect("the store must lock")
            .grant_for(&peer)
            .is_some();
        if !held {
            return;
        }
        assert!(Instant::now() < deadline, "the grant stays past the bound");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// Read the lines of a watch until a wanted line comes.
fn line_until(watch: &Watch, wanted: &str, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match watch.line(left) {
            Some(line) if line == wanted => return true,
            Some(_) => {}
            None => return false,
        }
    }
    false
}

/// A revoke ends every watch of the revoked Controller with `no_grant`.
/// One watch holds its credit inside an item; the other reads. The
/// revoke ends within 1.5 s. No copy made after the removal of the
/// grant reaches the revoked Controller. The watch of another Controller
/// stays, and so does the watch of the other direction. The case runs
/// ten times.
///
/// Falsification: drop `biased;` in `send_part`
/// (`lptr-cap-clipboard/src/lib.rs`) or the end arm there. The held
/// watch then sends the rest of its item and the next copy. In
/// `end_streams_with_removal`, set the end state of the first stream
/// only. The second watch then reads on. Take the end code only at a header in `relay`
/// (`lptr-daemon/src/clipboard.rs`). The held watch then ends with the
/// reason of its Session. Each goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_revoke() {
    let no_grant = squash(&english().get("error-no-grant"));
    for trial in 0..10 {
        let mut fixture = Fixture::start(2).await;
        let fake = fake_clipboard(&fixture.target);
        let (reverse_fake, reverse) = reverse_watch(&mut fixture).await;
        fake.put(text_item("zero"));
        let mut held = Watch::start(&fixture, 0, &["--json"], true);
        let mut reading = Watch::start(&fixture, 0, &[], false);
        let other = Watch::start(&fixture, 1, &[], false);
        assert_eq!(reading.line(FIRST_BOUND).as_deref(), Some("zero"));
        assert_eq!(other.line(FIRST_BOUND).as_deref(), Some("zero"));
        fill_held(&fake).await;

        let prefix = prefix_of(&fixture.controllers[0]);
        let started = Instant::now();
        let args = ["grant", "revoke", prefix.as_str()];
        let revoke = fixture.target_run(&args);
        let during = async {
            grant_gone(&fixture, 0).await;
            fake.put(text_item(AFTER_REVOKE));
            tokio::time::sleep(Duration::from_millis(150)).await;
            held.release();
        };
        let (revoked, ()) = tokio::join!(revoke, during);
        let took = started.elapsed();
        assert_eq!(revoked.code, 0, "trial {trial}: {}", revoked.stderr);
        assert!(took <= HELD_REVOKE_BOUND, "trial {trial}: {took:?}");

        for (name, watch) in [("held", &mut held), ("reading", &mut reading)] {
            assert_eq!(watch.exit(END_BOUND), Some(1), "trial {trial}: {name}");
            let text = watch.err_text();
            assert!(
                squash(&text).contains(&no_grant),
                "trial {trial}: {name}: {text}"
            );
            let lines: Vec<String> = std::iter::from_fn(|| watch.stdout.try_recv().ok()).collect();
            assert!(
                !lines.iter().any(|line| line.contains(AFTER_REVOKE)),
                "trial {trial}: {name}: a copy after the revoke reached the revoked Controller"
            );
        }

        assert!(
            line_until(&other, AFTER_REVOKE, FIRST_BOUND),
            "trial {trial}: the other Controller keeps its watch"
        );
        fake.put(text_item("after"));
        assert!(line_until(&other, "after", FIRST_BOUND), "trial {trial}");
        reverse_fake.put(text_item("reverse-after"));
        assert!(
            line_until(&reverse, "reverse-after", FIRST_BOUND),
            "trial {trial}: the other direction keeps its watch"
        );
    }
}

/// A Controller that holds its credit past the wait of the revoke
/// never delays the revoke beyond 1.5 s. No copy made after the removal
/// of the grant reaches it after the release, and its watch ends.
///
/// Falsification: drop the wait bound of `wait_for_stream_ends`
/// (`lptr-cap-clipboard/src/lib.rs`), or raise `WATCH_END_WAIT`
/// (`lptr-daemon/src/session_lifecycle.rs`) by 600 s. The revoke then
/// waits for the held watch, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn held_past_the_wait() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("zero"));
    let mut held = Watch::start(&fixture, 0, &["--json"], true);
    tokio::time::sleep(Duration::from_millis(500)).await;
    fill_held(&fake).await;
    let prefix = prefix_of(&fixture.controllers[0]);
    let args = ["grant", "revoke", prefix.as_str()];
    let started = Instant::now();
    let revoke = fixture.target_run(&args);
    tokio::pin!(revoke);
    let copy = async {
        grant_gone(&fixture, 0).await;
        fake.put(text_item(AFTER_REVOKE));
        std::future::pending::<()>().await;
    };
    let first = tokio::select! {
        out = tokio::time::timeout(HELD_REVOKE_BOUND, &mut revoke) => out,
        () = copy => unreachable!("the copy never ends"),
    };
    let took = started.elapsed();
    held.release();
    let revoked = match first {
        Ok(revoked) => revoked,
        Err(_) => revoke.await,
    };
    assert_eq!(revoked.code, 0, "{}", revoked.stderr);
    assert!(took <= HELD_REVOKE_BOUND, "the revoke took {took:?}");
    assert_eq!(held.exit(END_BOUND), Some(1), "the held watch ends");
    let lines: Vec<String> = std::iter::from_fn(|| held.stdout.try_recv().ok()).collect();
    assert!(
        !lines.iter().any(|line| line.contains(AFTER_REVOKE)),
        "a copy after the revoke reached the revoked Controller"
    );
}

/// A set whose stream the gate admitted before a revoke ends with
/// `no_grant` and exit 1. The Target clipboard stays as it was.
///
/// A hold stops the set on the Target before its registration. A held
/// watch keeps the revoke in its wait, so the Session still carries the
/// set. The hold then ends, and the set meets the grant check.
///
/// Falsification: drop the grant check in `serve_set`
/// (`lptr-cap-clipboard/src/lib.rs`). The write then lands, and the case
/// goes RED. Map the end code to the internal error in `read_set_answer`
/// (`lptr-daemon/src/clipboard.rs`). The `no_grant` assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn set_during_a_revoke() {
    const PLANTED: &str = "planted-by-the-revoked-controller";
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("zero"));
    let mut held = Watch::start(&fixture, 0, &["--json"], true);
    tokio::time::sleep(Duration::from_millis(500)).await;
    fill_held(&fake).await;
    let kept = fake.item();
    let writes = fake.write_calls();
    let registration = fixture
        .target
        .daemon()
        .clipboard()
        .hold_next_registration_for_test();
    let set = clipboard(&fixture, 0, &["set", PLANTED]);
    let prefix = prefix_of(&fixture.controllers[0]);
    let args = ["grant", "revoke", prefix.as_str()];
    let revoke_after_the_hold = async {
        let deadline = Instant::now() + FIRST_BOUND;
        while !registration.is_reached() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(registration.is_reached(), "the set reaches its hold");
        let revoke = fixture.target_run(&args);
        let release = async {
            grant_gone(&fixture, 0).await;
            registration.release();
        };
        let (revoked, ()) = tokio::join!(revoke, release);
        revoked
    };
    let (set, revoked) = tokio::join!(set, revoke_after_the_hold);
    held.release();
    assert_eq!(revoked.code, 0, "{}", revoked.stderr);
    assert_eq!(set.code, 1, "the set fails: {}", set.stdout_text());
    assert!(
        squash(&set.stderr).contains(&squash(&english().get("error-no-grant"))),
        "{}",
        set.stderr
    );
    assert_eq!(fake.write_calls(), writes, "the set writes nothing");
    assert_eq!(fake.item().text, kept.text, "the clipboard stays");
}

/// The length of one try of a platform write in the busy set case.
const SLOW_TRY: Duration = Duration::from_millis(800);

/// A set that the Target answers busy twice meets a revoke during its
/// first try. The set exits 1 with `no_grant`, never with the busy text.
/// The revoke waits for the first try only. No further try starts, and
/// the Target clipboard stays.
///
/// Each try of the platform write takes 800 ms. The revoke starts when
/// the first try runs. The removal waits for that try under its lock.
/// The removal then sets the end state, so the next hand-over stops the
/// write.
///
/// Falsification: run all tries of a write in one hand-over in
/// `run_actor` (`lptr-cap-clipboard/src/lib.rs`). The revoke then waits
/// for the three tries, the third try lands, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn busy_set_cut_by_a_revoke() {
    const PLANTED: &str = "planted-during-busy-tries";
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("zero"));
    let kept = fake.item();
    fake.delay_writes(SLOW_TRY);
    fake.busy_times(2);
    let writes = fake.write_calls();
    let set = clipboard(&fixture, 0, &["set", PLANTED]);
    let prefix = prefix_of(&fixture.controllers[0]);
    let args = ["grant", "revoke", prefix.as_str()];
    let revoke_during_the_first_try = async {
        let deadline = Instant::now() + FIRST_BOUND;
        while fake.write_calls() == writes && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(fake.write_calls(), writes + 1, "the first try runs");
        let started = Instant::now();
        let revoked = fixture.target_run(&args).await;
        (revoked, started.elapsed())
    };
    let (set, (revoked, took)) = tokio::join!(set, revoke_during_the_first_try);
    assert_eq!(revoked.code, 0, "{}", revoked.stderr);
    assert!(
        took <= SLOW_TRY + HELD_REVOKE_BOUND,
        "the revoke waits for one try at most: {took:?}"
    );
    assert_eq!(set.code, 1, "the set fails: {}", set.stdout_text());
    assert!(
        squash(&set.stderr).contains(&squash(&english().get("error-no-grant"))),
        "the set reads no_grant: {}",
        set.stderr
    );
    assert!(
        !squash(&set.stderr).contains(&squash(&english().get("error-clipboard-busy"))),
        "never the busy text: {}",
        set.stderr
    );
    assert_eq!(fake.write_calls(), writes + 1, "no further try starts");
    assert_eq!(fake.writes(), 0, "nothing lands");
    assert_eq!(fake.item().text, kept.text, "the clipboard stays");
}

/// The debug line of the Service at a protocol violation of a stream.
const VIOLATION_LINE: &str = "reported a protocol violation";

/// A get that the Target holds after its item header meets a revoke
/// before the rest of the item. The get exits 1 with `no_grant`. No
/// protocol violation follows, and no part of the item reaches stdout.
///
/// A hold stops the get on the Target before the hand-over of its first
/// chunk. The Controller already read the header. The revoke removes the
/// grant and ends the stream during the hold. After the release the
/// hand-over finds the end state set, and the end code follows.
///
/// Falsification: take the end code at a data step for a watch only in
/// `relay` (`lptr-daemon/src/clipboard.rs`). The get then reports a
/// protocol violation and the reason of its Session, and the case goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_during_a_revoke() {
    const HELD: &str = "held-after-its-header";
    let sink = LogSink::install_with("info,lptr_daemon=debug");
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item(HELD));
    let hold = fixture
        .target
        .daemon()
        .clipboard()
        .hold_hand_over_for_test(1, HandOverStop::BeforeTheCheck);
    let get = clipboard(&fixture, 0, &["get"]);
    let prefix = prefix_of(&fixture.controllers[0]);
    let args = ["grant", "revoke", prefix.as_str()];
    let revoke_at_the_hold = async {
        let deadline = Instant::now() + FIRST_BOUND;
        while !hold.is_reached() && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(hold.is_reached(), "the get stops after its header");
        let revoke = fixture.target_run(&args);
        let release = async {
            grant_gone(&fixture, 0).await;
            hold.release();
        };
        let (revoked, ()) = tokio::join!(revoke, release);
        revoked
    };
    let (got, revoked) = tokio::join!(get, revoke_at_the_hold);
    assert_eq!(revoked.code, 0, "{}", revoked.stderr);
    assert_eq!(got.code, 1, "the get fails: {}", got.stdout_text());
    assert!(
        squash(&got.stderr).contains(&squash(&english().get("error-no-grant"))),
        "{}",
        got.stderr
    );
    assert!(
        !squash(&got.stderr).contains(&squash(&english().get(LOST_SESSION_KEY))),
        "the get names no lost Session: {}",
        got.stderr
    );
    assert!(
        !got.stdout_text().contains(HELD),
        "no part of the item reaches stdout"
    );
    assert_eq!(
        sink.lines_with(VIOLATION_LINE),
        Vec::<String>::new(),
        "no protocol violation"
    );
}

/// A skip with an unknown code breaks the protocol. The watch ends with
/// exit 1 and the reason of its Session, and the Session closes.
///
/// Falsification: accept every skip code in `relay`
/// (`lptr-daemon/src/clipboard.rs`). The watch then goes on, and the
/// case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_skip_code() {
    const CALLS_PER_READ: u64 = 3;
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("zero"));
    let mut watch = Watch::start(&fixture, 0, &[], false);
    assert_eq!(watch.line(FIRST_BOUND).as_deref(), Some("zero"));
    fixture
        .target
        .daemon()
        .clipboard()
        .answer_fault_for_test(lptr_cap_clipboard::AnswerFault::SkipCode);
    fake.busy_times(4 * CALLS_PER_READ);
    fake.put(text_item("lost"));
    assert_eq!(watch.exit(END_BOUND), Some(1), "the watch ends");
    let text = watch.err_text();
    assert!(
        !squash(&text).contains(&squash(&english().get("msg-clipboard-watch-busy"))),
        "{text}"
    );
    assert!(
        squash(&text).contains(&squash(&english().get(LOST_SESSION_KEY))),
        "the watch names the reason of its Session: {text}"
    );
    assert_eq!(
        session_ids(&fixture, 0).1,
        None,
        "the Controller closes the Session"
    );
}

/// A watch item header can list the image before the text. That header
/// breaks the protocol, also when the runs follow its order. The watch
/// ends with exit 1 and prints nothing of the item. The Session closes
/// on both ends.
///
/// Falsification: take the order of the runs from the header in
/// `Feed::kinds` and drop `Feed::in_order`
/// (`lptr-daemon/src/clipboard.rs`). The item then prints, and the case
/// goes RED. Drop the report of the violation there. The Session then
/// stays, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reversed_header() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("zero"));
    let folder = tempfile::tempdir().expect("a folder");
    let images = folder.path().join("out");
    let mut watch = Watch::start(
        &fixture,
        0,
        &["--image", images.to_str().expect("a UTF-8 path")],
        false,
    );
    assert_eq!(watch.line(FIRST_BOUND).as_deref(), Some("zero"));
    fixture
        .target
        .daemon()
        .clipboard()
        .answer_fault_for_test(lptr_cap_clipboard::AnswerFault::ReversedHeader);
    fake.put(Snapshot {
        text: Some(b"mixed".to_vec()),
        image: Some(png_bytes(100)),
        ..Snapshot::default()
    });
    assert_eq!(watch.exit(END_BOUND), Some(1), "the watch ends");
    assert_eq!(watch.line(QUIET), None, "no text of the item");
    assert!(
        std::fs::read_dir(&images).map_or(true, |mut entries| entries.next().is_none()),
        "no image of the item"
    );
    let deadline = Instant::now() + END_BOUND;
    while session_ids(&fixture, 0) != (None, None) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        session_ids(&fixture, 0),
        (None, None),
        "the Session closes on both ends"
    );
}

/// The variable that names the data folder of the Controller of the
/// four-hour watch. Its Service runs with a Session over the test
/// overlay.
const WATCH_DATA_DIR_VAR: &str = "LPTR_TEST_WATCH_DATA_DIR";

/// The variable that names the Target of the four-hour watch.
const WATCH_POINT_VAR: &str = "LPTR_TEST_WATCH_POINT";

/// The variable that names the log file of the Service of the
/// Controller of the four-hour watch. The Service runs with
/// `RUST_LOG=lptr_daemon=debug`.
const WATCH_SERVICE_LOG_VAR: &str = "LPTR_TEST_WATCH_SERVICE_LOG";

/// The log line of the Service for each new Session.
const SESSION_READY_LINE: &str = "linked session ready";

/// The length of the long watch.
const FOUR_HOURS: Duration = Duration::from_secs(4 * 60 * 60);

/// The time between two changes of the script on the Target.
const SCRIPT_PERIOD: Duration = Duration::from_secs(10);

/// A four-hour watch over the test overlay across key updates reports
/// every change with a rising sequence. No gap and no reconnect occur.
///
/// The watch stream lives on one Session, and the CLI never dials
/// again. A lost Session thus ends the CLI, and the case fails. The
/// Service of the Controller logs each new Session. The count of these
/// lines must stay the same from the first item to the end: a
/// reconnect adds one. A thread reads the error output, so a full pipe
/// never stops the watch. Each error line must be the header of an
/// item.
///
/// The evidence run gives the Controller, its Service log, and the
/// Target through [`WATCH_DATA_DIR_VAR`], [`WATCH_SERVICE_LOG_VAR`], and
/// [`WATCH_POINT_VAR`]. A script on the
/// Target changes the clipboard every 10 s. Each line must raise the
/// sequence by one: a gap shows a lost change. The watch must run for
/// the whole time: the CLI never connects again, so an end shows a
/// lost Session. Without the variables the case fails.
#[test]
#[ignore = "the evidence run executes the four-hour watch over the test overlay"]
fn four_hours() {
    let data_dir = std::env::var_os(WATCH_DATA_DIR_VAR)
        .unwrap_or_else(|| panic!("the evidence run sets {WATCH_DATA_DIR_VAR}"));
    let point = std::env::var(WATCH_POINT_VAR)
        .unwrap_or_else(|_| panic!("the evidence run sets {WATCH_POINT_VAR}"));
    let service_log = std::env::var_os(WATCH_SERVICE_LOG_VAR)
        .unwrap_or_else(|| panic!("the evidence run sets {WATCH_SERVICE_LOG_VAR}"));
    let mut command = Fixture::command(std::path::Path::new(&data_dir), "C");
    command.args(["clipboard", "get", &point, "--watch", "--json"]);
    let mut child = command.spawn().expect("the lptr binary must start");
    let out = child.stdout.take().expect("a piped output");
    let err = child.stderr.take().expect("a piped error output");
    let mut guard = Guard::new(child);
    let (err_tx, err_lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(err).lines() {
            let Ok(line) = line else { break };
            if err_tx.send(line).is_err() {
                break;
            }
        }
    });
    // The count of new Sessions since the Service started. It only
    // rises, so a reconnect between two checks still shows.
    let sessions_started = || {
        std::fs::read_to_string(&service_log)
            .expect("the Service log must read")
            .lines()
            .filter(|line| line.contains(SESSION_READY_LINE))
            .count()
    };
    let (lines_tx, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(out).lines() {
            let Ok(line) = line else { break };
            if lines_tx.send(line).is_err() {
                break;
            }
        }
    });
    let started = Instant::now();
    let mut last = None;
    let mut count = 0u64;
    let mut started_at_first = None;
    while started.elapsed() < FOUR_HOURS {
        let line = lines
            .recv_timeout(SCRIPT_PERIOD * 3)
            .unwrap_or_else(|_| panic!("no line for 30 s after {count} lines"));
        let item: serde_json::Value = serde_json::from_str(&line).expect("one JSON object");
        let seq = seq_of(&item);
        if let Some(last) = last {
            assert_eq!(seq, last + 1, "no gap after {count} lines");
        }
        last = Some(seq);
        count += 1;
        assert_eq!(guard.try_code(), None, "the watch runs on");
        for line in std::iter::from_fn(|| err_lines.try_recv().ok()) {
            assert!(line.starts_with("seq "), "an error line: {line}");
        }
        // One check every 60 lines: about ten minutes. The first line
        // fixes the count: the watch may dial its Session before it.
        if count % 60 == 1 {
            let now = sessions_started();
            let first = *started_at_first.get_or_insert(now);
            assert!(first > 0, "the Service log holds the Session of the watch");
            assert_eq!(now, first, "no new Session after {count} lines");
        }
    }
    assert_eq!(
        Some(sessions_started()),
        started_at_first,
        "no new Session in the run"
    );
    let expected = FOUR_HOURS.as_secs() / SCRIPT_PERIOD.as_secs();
    assert!(
        count + 10 >= expected,
        "{count} lines, about {expected} expected"
    );
}
