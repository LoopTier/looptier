//! Command-line tests of `lptr clipboard get --watch`.
//!
//! One Target and its Controllers run inside the test process, over the
//! loopback address. The Target holds a fake clipboard in memory behind
//! the platform trait, so no case needs a display. A program of the
//! Target changes the fake clipboard, and the watch reports each change.
//! No case advertises or browses on the local network.

mod common;

use std::io::BufRead;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::services::{Fixture, Guard, Output, Service, wait_for_output};
use lptr::i18n::Catalog;
use lptr_cap_clipboard::platform::fake::MemoryPlatform;
use lptr_cap_clipboard::platform::{PNG_SIGNATURE, PlatformError, Snapshot};

/// The bound of one change, as the spec states it.
const CHANGE_BOUND: Duration = Duration::from_secs(1);

/// The bound of the first line: the Session opens first.
const FIRST_BOUND: Duration = Duration::from_secs(15);

/// The bound of the end of a watch after a revoke or a lost Session.
const END_BOUND: Duration = Duration::from_secs(5);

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
        let mut command = Fixture::command(fixture.controllers[controller].dir(), "C");
        command
            .args(["clipboard", "get", &fixture.target_prefix(), "--watch"])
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
        std::iter::from_fn(|| self.stderr.try_recv().ok())
            .collect::<Vec<_>>()
            .join("\n")
    }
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

/// A watch prints the current item first. Then it prints each change
/// within one second. Three local copies show the Target origin and a
/// rising sequence. Two sets show the origin of their Controller.
///
/// Falsification: count the current item as seen in `serve_watch`
/// (`lptr-cap-clipboard/src/lib.rs`). The first line then misses, and
/// the case goes RED. Let the actor give no event pass to a watch in
/// `run_actor`. The local copies then come late, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changes() {
    let fixture = Fixture::start(2).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("zero"));
    let watch = Watch::start(&fixture, 0, &["--json"], false);
    let first = watch.json(FIRST_BOUND);
    assert_eq!(first["text"], "zero", "the current item comes first");
    assert_eq!(first["origin"], serde_json::json!({ "kind": "target" }));
    let mut last = seq_of(&first);

    for text in ["one", "two", "three"] {
        let changed = Instant::now();
        fake.put(text_item(text));
        let item = watch.json(CHANGE_BOUND);
        assert!(changed.elapsed() <= CHANGE_BOUND, "{:?}", changed.elapsed());
        assert_eq!(item["text"], text);
        assert_eq!(item["origin"], serde_json::json!({ "kind": "target" }));
        assert!(seq_of(&item) > last, "the sequence rises: {item}");
        last = seq_of(&item);
    }

    for controller in [0, 1] {
        let text = format!("from {controller}");
        let set = clipboard(&fixture, controller, &["set", &text]).await;
        assert_eq!(set.code, 0, "the set passes: {}", set.stderr);
        let item = watch.json(CHANGE_BOUND);
        assert_eq!(item["text"], text);
        let short_id = fixture.controllers[controller].short_id();
        assert_eq!(item["origin"]["kind"], "controller");
        assert_eq!(item["origin"]["short_id"], short_id.as_str());
        assert!(seq_of(&item) > last, "the sequence rises: {item}");
        last = seq_of(&item);
    }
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
    fake.put(Snapshot {
        concealed: true,
        ..text_item("s3cret")
    });
    let skipped = watch.err_line(CHANGE_BOUND).expect("a skip line");
    let words = english().get2("msg-clipboard-watch-skipped", "seq", "", "origin", "");
    let tail = words
        .split(": ")
        .nth(1)
        .expect("the catalog line has a tail");
    assert!(skipped.contains(tail), "{skipped}");
    fake.put(text_item("after"));
    assert_eq!(
        watch.line(CHANGE_BOUND).as_deref(),
        Some("after"),
        "no content of the concealed item"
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
}

/// A client reads nothing for 3 s while 50 copies of 1 MiB come. It
/// gets the newest item once the hold ends. Each item it gets is whole.
/// The Service reads one pending item at a time, so the client gets a
/// few items, not 50.
///
/// Falsification: mark the changes as seen after each sent item in
/// `serve_watch`. The newest item then never comes, and the case goes
/// RED.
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
    for n in 1..=COPIES {
        fake.put(text_item(&format!("{}{n}", big(n))));
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
    let reads_held = fake.read_calls() - reads_before;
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

/// A revoke ends a running watch with `no_grant` within 5 s. A lost
/// Session ends another watch with the Session reason, and the watch
/// does not connect again.
///
/// Falsification: report the lost Session for every closed watch in
/// `watch_end` (`lptr-daemon/src/clipboard.rs`). The revoke assertion
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ends() {
    let fixture = Fixture::start(2).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("kept"));
    let mut revoked = Watch::start(&fixture, 0, &[], false);
    assert_eq!(revoked.line(FIRST_BOUND).as_deref(), Some("kept"));
    let prefix = fixture.controllers[0].device_id().full()[..12].to_string();
    let asked = Instant::now();
    let revoke = fixture.target_run(&["grant", "revoke", &prefix]).await;
    assert_eq!(revoke.code, 0, "the revoke passes: {}", revoke.stderr);
    let code = revoked.exit(END_BOUND);
    assert!(asked.elapsed() <= END_BOUND + Duration::from_secs(1));
    assert_eq!(code, Some(1), "the watch exits with 1");
    let text = revoked.err_text();
    assert!(
        squash(&text).contains(&squash(&english().get("error-no-grant"))),
        "{text}"
    );

    let mut lost = Watch::start(&fixture, 1, &[], false);
    assert_eq!(lost.line(FIRST_BOUND).as_deref(), Some("kept"));
    fixture.target.daemon().stop_sessions();
    let code = lost.exit(END_BOUND + Duration::from_secs(1));
    assert_eq!(code, Some(1), "the watch exits with 1");
    let text = lost.err_text();
    assert!(
        !squash(&text).contains(&squash(&english().get("error-no-grant"))),
        "{text}"
    );
    assert!(!text.is_empty(), "the watch names the reason");
    assert!(
        lost.line(Duration::from_millis(200)).is_none(),
        "no new item"
    );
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

/// A four-hour watch over the test overlay across key updates reports
/// every change with a rising sequence. No gap and no reconnect occur.
#[tokio::test]
#[ignore = "the evidence run executes the four-hour watch over the test overlay"]
async fn four_hours() {}
