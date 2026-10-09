//! Command-line tests of `lptr clipboard get` and `clipboard set` with a
//! PNG image.
//!
//! One Target and its Controllers run inside the test process, over the
//! loopback address. The Target holds a fake clipboard in memory behind
//! the platform trait, so no case needs a display. No case advertises or
//! browses on the local network.

mod common;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use common::services::{Fixture, Output, Service};
use lptr::client::StreamEnd;
use lptr::i18n::Catalog;
use lptr_cap_clipboard::AnswerFault;
use lptr_cap_clipboard::clip_msg::{self, ClipMsg, ItemType, Want};
use lptr_cap_clipboard::platform::fake::MemoryPlatform;
use lptr_cap_clipboard::platform::{IMAGE_MIME, IMAGE_TYPE_MACOS, PNG_SIGNATURE, Snapshot};
use lptr_daemon::{StreamMsg, decode_stream_msg};
use lptr_ipc::*;
use lptr_secure::mux::{CreditDirection, MuxEvent};
use lptr_secure::session::{FrameReader, Session, write_frame};
use lptr_secure::{ClientPolicy, DialKind, INITIAL_STREAM_CREDIT, MIN_DATA_CHARGE, SessionMode};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};

/// The bound on one message of the raw Controller.
const WAIT_BOUND: Duration = Duration::from_secs(10);

/// The time in which a Target with no credit sends nothing.
const QUIET: Duration = Duration::from_millis(800);

/// The pause of the raw Controller before each credit that it gives.
///
/// The Target then waits for credit up to its last message.
const SLOW: Duration = Duration::from_millis(2);

/// The pause of the raw Controller before the credit of each of the
/// last [`LATE_BODIES`] bodies.
///
/// The Target then sends the end while bodies still wait for credit.
const LATE: Duration = Duration::from_millis(100);

/// The number of last bodies whose credit comes [`LATE`].
///
/// The window holds about 16 bodies. The slow credit therefore starts
/// before the Target sends its last bodies.
const LATE_BODIES: usize = 30;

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

/// A PNG of `size` bytes: the signature, then a pattern.
///
/// The provider and the CLI check the signature only, so the rest needs
/// no PNG structure.
fn png(size: usize, seed: u32) -> Vec<u8> {
    let mut data = PNG_SIGNATURE.to_vec();
    data.extend((0..size - PNG_SIGNATURE.len()).map(|n| {
        let n = u32::try_from(n).expect("a small size");
        (n.wrapping_mul(7919).wrapping_add(seed) % 251) as u8
    }));
    data
}

/// An image item of a program of the Target.
fn image_item(data: &[u8]) -> Snapshot {
    Snapshot {
        image: Some(data.to_vec()),
        ..Snapshot::default()
    }
}

/// Run one `clipboard` command of a Controller against the Target.
///
/// The first argument is the subcommand. The Target prefix follows it.
async fn clipboard(fixture: &Fixture, controller: usize, arguments: &[&str]) -> Output {
    let prefix = fixture.target_prefix();
    let mut all = vec!["clipboard", arguments[0], prefix.as_str()];
    all.extend_from_slice(&arguments[1..]);
    fixture.controller_run(controller, &all).await
}

/// Read a JSON answer of a command that passed.
fn json_of(output: &Output) -> serde_json::Value {
    assert_eq!(output.code, 0, "the command must pass: {}", output.stderr);
    serde_json::from_slice(&output.stdout).expect("the output must be JSON")
}

/// The updates of one `clipboard_get` call, read on the IPC surface.
async fn raw_get(data_dir: &Path, point: &str, want: &str) -> Vec<ClipboardUpdate> {
    let params = encode_body(&ClipboardGetParams {
        point: point.to_string(),
        network: None,
        want: want.to_string(),
    })
    .expect("the params must encode");
    let mut updates = Vec::new();
    let end = lptr::client::call_stream(
        data_dir,
        CMD_CLIPBOARD_GET,
        &params,
        |body| {
            updates.push(decode_body::<ClipboardUpdate>(body).expect("an update must decode"));
            Ok(())
        },
        None,
    )
    .await
    .expect("the raw get must pass");
    assert!(
        matches!(end, StreamEnd::Final(None)),
        "an empty final ends a get"
    );
    updates
}

/// The chunks and the end of the updates of one get.
fn chunks_and_end(updates: Vec<ClipboardUpdate>) -> (Vec<Vec<u8>>, (String, u64, Vec<u8>)) {
    let mut chunks = Vec::new();
    let mut end = None;
    for update in updates {
        match update {
            ClipboardUpdate::Chunk { data } => chunks.push(data),
            ClipboardUpdate::End { kind, size, sha256 } => end = Some((kind, size, sha256)),
            ClipboardUpdate::Item { .. }
            | ClipboardUpdate::Ready
            | ClipboardUpdate::Skip { .. } => {}
        }
    }
    (chunks, end.expect("an end update"))
}

/// `clipboard get --image` writes the PNG to a file and to the standard
/// output, byte for byte. The hash of the end is the hash of the
/// bytes, and the type is `image`. The platform names the type
/// `public.png` on macOS and `image/png` on Linux.
///
/// A Target that sends a wrong hash gets `hash_mismatch`, exit 1, and
/// the catalog line. The file stays as it was, and the standard output
/// stays empty.
///
/// Falsification: drop the image chunks in `serve_get`
/// (`lptr-cap-clipboard/src/lib.rs`) by sending the text slice. The
/// file then differs, and the file assertion goes RED. Pass every item
/// in the hash check of `run_get`. The wrong hash then passes, and the
/// exit assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_image() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    let data = png(2 << 20, 1);
    fake.put(image_item(&data));
    // The fake holds the item type. The platform names its type.
    assert_eq!(IMAGE_TYPE_MACOS, "public.png");
    assert_eq!(IMAGE_MIME, "image/png");

    let folder = tempfile::tempdir().expect("a folder");
    let out = folder.path().join("out.png");
    let out_text = out.to_str().expect("a UTF-8 path");
    let file = clipboard(&fixture, 0, &["get", "--image", out_text]).await;
    assert_eq!(file.code, 0, "get passes: {}", file.stderr);
    assert!(file.stdout.is_empty(), "no text with a file");
    let written = std::fs::read(&out).expect("the image file");
    assert!(written == data, "the file holds the PNG byte for byte");

    let stdout = clipboard(&fixture, 0, &["get", "--image", "-"]).await;
    assert_eq!(stdout.code, 0, "get passes: {}", stdout.stderr);
    assert!(stdout.stdout == data, "the standard output holds the PNG");

    let json = json_of(&clipboard(&fixture, 0, &["get", "--image", out_text, "--json"]).await);
    assert_eq!(json["image"], out_text);
    assert_eq!(
        json["types"],
        serde_json::json!([{ "item_type": "image", "size": data.len() }])
    );
    assert_eq!(json["origin"], serde_json::json!({ "kind": "target" }));

    let updates = raw_get(
        fixture.controllers[0].dir(),
        &fixture.target_prefix(),
        "image",
    )
    .await;
    let (chunks, (kind, size, sha256)) = chunks_and_end(updates);
    assert_eq!(kind, "image", "the type of the item");
    assert_eq!(size, u64::try_from(data.len()).expect("a size"));
    assert!(chunks.concat() == data, "the chunks hold the PNG");
    assert_eq!(
        sha256,
        Sha256::digest(&data).to_vec(),
        "the hash check passes"
    );

    // A Target that sends a wrong hash.
    fixture
        .target
        .daemon()
        .clipboard()
        .answer_fault_for_test(AnswerFault::WrongHash);
    let line = english().get("error-clipboard-hash-mismatch");
    let before = std::fs::read(&out).expect("the image file");
    let wrong = clipboard(&fixture, 0, &["get", "--image", out_text]).await;
    assert_eq!(wrong.code, 1, "a wrong hash fails: {}", wrong.stderr);
    assert!(wrong.stderr.contains(&line), "{}", wrong.stderr);
    assert!(
        std::fs::read(&out).expect("the image file") == before,
        "the file stays as it was"
    );
    let wrong = clipboard(&fixture, 0, &["get", "--image", "-"]).await;
    assert_eq!(wrong.code, 1, "a wrong hash fails: {}", wrong.stderr);
    assert!(wrong.stderr.contains(&line), "{}", wrong.stderr);
    assert!(wrong.stdout.is_empty(), "no image reaches the output");
}

/// A Target that answers a text request with the image of the item
/// breaks the protocol. `get` exits 1 with the typed error `not_text`,
/// and no byte reaches the standard output.
///
/// Falsification: accept every end type in `end_fits`
/// (`lptr-daemon/src/clipboard.rs`). The PNG then reaches the output,
/// and the exit assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_end_type() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(Snapshot {
        text: Some(b"hello".to_vec()),
        image: Some(png(4096, 3)),
        ..Snapshot::default()
    });
    fixture
        .target
        .daemon()
        .clipboard()
        .answer_fault_for_test(AnswerFault::OtherType);
    let got = clipboard(&fixture, 0, &["get"]).await;
    assert_eq!(got.code, 1, "the wrong type fails: {}", got.stderr);
    assert!(
        got.stderr
            .contains(&english().get("error-clipboard-not-text")),
        "{}",
        got.stderr
    );
    assert!(got.stdout.is_empty(), "no byte reaches the output");
}

/// A Target whose end contradicts its header or its chunks breaks the
/// protocol. The header can give another size than the end, or the
/// chunks can hold fewer bytes than the end gives. Each time `get`
/// exits 1 with the typed error `not_text`, and no byte reaches the
/// standard output.
///
/// Falsification: drop the size match of the header in `end_fits`
/// (`lptr-daemon/src/clipboard.rs`). The first fault then passes the
/// relay, and the case goes RED. Drop the check of the received bytes.
/// The second fault then reaches the CLI as a wrong hash, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hostile_end_size() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(Snapshot {
        text: Some(b"hello".to_vec()),
        ..Snapshot::default()
    });
    for fault in [AnswerFault::HeaderSize, AnswerFault::ShortData] {
        fixture
            .target
            .daemon()
            .clipboard()
            .answer_fault_for_test(fault);
        let got = clipboard(&fixture, 0, &["get"]).await;
        assert_eq!(got.code, 1, "{fault:?} fails: {}", got.stderr);
        assert!(
            got.stderr
                .contains(&english().get("error-clipboard-not-text")),
            "{fault:?}: {}",
            got.stderr
        );
        assert!(
            got.stdout.is_empty(),
            "{fault:?}: no byte reaches the output"
        );
    }
}

/// With text and an image, `get` prints the text. `--json` lists both
/// types with their sizes, text first.
///
/// Falsification: let an image win in `choose`
/// (`lptr-cap-clipboard/src/lib.rs`) with `want` set to `any` or
/// `text`. The command then fails with `image_only` or prints the
/// image, and the text assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn text_wins() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    let data = png(4096, 2);
    fake.put(Snapshot {
        text: Some(b"caption".to_vec()),
        ..image_item(&data)
    });
    let plain = clipboard(&fixture, 0, &["get"]).await;
    assert_eq!(plain.code, 0, "get passes: {}", plain.stderr);
    assert_eq!(plain.stdout, b"caption", "the text prints");

    let json = json_of(&clipboard(&fixture, 0, &["get", "--json"]).await);
    assert_eq!(json["text"], "caption");
    assert_eq!(
        json["types"],
        serde_json::json!([
            { "item_type": "text", "size": 7 },
            { "item_type": "image", "size": 4096 },
        ])
    );
}

/// An image and no text: `get` without `--image` exits 1 with
/// `image_only`, and the line names `--image`.
///
/// Falsification: answer `empty` for an image without text in `choose`
/// (`lptr-cap-clipboard/src/lib.rs`). The line assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn image_only() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(image_item(&png(4096, 3)));
    let output = clipboard(&fixture, 0, &["get"]).await;
    assert_eq!(output.code, 1, "an image alone exits with one");
    assert!(output.stdout.is_empty(), "no output");
    let line = english().get("error-clipboard-image-only");
    assert!(line.contains("--image"), "the line names --image: {line}");
    assert!(
        output.stderr.contains(&line),
        "the catalog line: {}",
        output.stderr
    );
    let refused = lptr::client::call_stream(
        fixture.controllers[0].dir(),
        CMD_CLIPBOARD_GET,
        &encode_body(&ClipboardGetParams {
            point: fixture.target_prefix(),
            network: None,
            want: "text".to_string(),
        })
        .expect("the params must encode"),
        |_| Ok(()),
        None,
    )
    .await;
    match refused {
        Err(lptr::client::ClientError::IpcError(error)) => assert_eq!(error.code, "image_only"),
        other => panic!("the get must be refused: {other:?}"),
    }
}

/// `clipboard set --file` with a PNG sets the image with the origin
/// mark of the Controller. A get of it gives the same bytes, and its
/// origin names the Controller. A JPEG file gives `not_png`, exit 1, and
/// the clipboard stays as it was.
///
/// Falsification: send a PNG file as text in `item_of`
/// (`lptr/src/commands/clipboard.rs`). The Target then refuses it as no
/// text, and the exit code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn set_image() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    let controller = &fixture.controllers[0];
    let folder = tempfile::tempdir().expect("a folder");
    let a = folder.path().join("a.png");
    let data = png(300 << 10, 4);
    std::fs::write(&a, &data).expect("the PNG file");

    let set = clipboard(
        &fixture,
        0,
        &["set", "--file", a.to_str().expect("a UTF-8 path"), "--json"],
    )
    .await;
    let seq = json_of(&set)["seq"].as_u64().expect("a sequence");
    let item = fake.item();
    assert!(item.image.as_deref() == Some(&data[..]), "the image is set");
    assert!(item.text.is_none(), "no text beside the image");
    assert_eq!(
        item.origin.as_deref(),
        Some(controller.short_id().as_str()),
        "the origin mark names the Controller"
    );
    assert_eq!(fake.writes(), 1);

    let c = folder.path().join("c.png");
    let c_text = c.to_str().expect("a UTF-8 path");
    let json = json_of(&clipboard(&fixture, 0, &["get", "--image", c_text, "--json"]).await);
    assert!(
        std::fs::read(&c).expect("the copy") == data,
        "cmp a.png c.png shows no difference"
    );
    assert_eq!(json["seq"].as_u64(), Some(seq), "the sequence of the set");
    assert_eq!(json["origin"]["kind"], "controller");
    assert_eq!(json["origin"]["short_id"], controller.short_id());

    let b = folder.path().join("b.jpg");
    std::fs::write(
        &b,
        [0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, b'J', b'F', b'I', b'F'],
    )
    .expect("the JPEG file");
    let before = fake.item();
    let refused = clipboard(
        &fixture,
        0,
        &["set", "--file", b.to_str().expect("a UTF-8 path")],
    )
    .await;
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert!(
        refused
            .stderr
            .contains(&english().get("error-clipboard-not-png")),
        "the catalog line: {}",
        refused.stderr
    );
    assert_eq!(fake.writes(), 1, "the JPEG never reaches the clipboard");
    assert_eq!(fake.item(), before, "the clipboard is unchanged");
}

/// A raw Controller: one Session with the key of a real Controller and
/// one clipboard stream. It grants credit only when the test says so.
struct RawController<S> {
    /// The TLS connection to the Target.
    stream: S,
    /// The reader of the frames of the connection.
    frames: FrameReader,
    /// The Session state of this end: the stream table and the credit.
    session: Session,
    /// The ID of the clipboard stream.
    id: u32,
}

impl<S: AsyncRead + AsyncWrite + Unpin> RawController<S> {
    /// Send one body on the clipboard stream.
    async fn send(&mut self, body: &[u8]) {
        let frame = self
            .session
            .mux_mut()
            .build_data_frame(self.id, body)
            .expect("the data frame must build");
        write_frame(&mut self.stream, &frame)
            .await
            .expect("the body must go out");
    }

    /// Read the next body of the clipboard stream.
    ///
    /// The mux of this end refuses a body past the window. The test then
    /// panics.
    async fn next_body(&mut self) -> Option<Vec<u8>> {
        loop {
            let frame = self.frames.read_frame(&mut self.stream).await.ok()?;
            match self.session.mux_mut().process_frame(&frame) {
                Ok(Some(MuxEvent::Data { stream_id, data })) if stream_id == self.id => {
                    return Some(data);
                }
                Ok(Some(MuxEvent::Ping { token })) => {
                    let pong = self
                        .session
                        .mux()
                        .build_pong(token)
                        .expect("the pong must build");
                    write_frame(&mut self.stream, &pong).await.ok()?;
                }
                Ok(_) => {}
                Err(error) => panic!("the Target must keep the credit rule: {error}"),
            }
        }
    }

    /// Give credit back to the Target.
    async fn grant(&mut self, bytes: u32) {
        let frame = self
            .session
            .mux_mut()
            .build_credit(self.id, bytes)
            .expect("the credit frame must build");
        if let Some(frame) = frame {
            write_frame(&mut self.stream, &frame)
                .await
                .expect("the credit must go out");
        }
    }

    /// The bytes that the Target sent and this end did not give back.
    fn in_flight(&self) -> u32 {
        let left = self
            .session
            .mux()
            .credit_for(self.id, CreditDirection::Receive)
            .expect("a stream under the credit rule");
        INITIAL_STREAM_CREDIT - left
    }
}

/// Dial the Target with the key of one Controller and open a clipboard
/// stream. The answer of the gate takes its credit back.
async fn dial_raw(
    controller: &Service,
    target: &Service,
) -> RawController<impl AsyncRead + AsyncWrite + Unpin> {
    let config = lptr_secure::client_config(
        controller.daemon().identity().signer(),
        ClientPolicy::Target(target.device_id()),
    )
    .expect("the dialer configuration must build");
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", target.port()))
        .await
        .expect("the Target must accept the connection");
    let (mut stream, outcome) = lptr_secure::connect(tcp, config, DialKind::Linked)
        .await
        .expect("the linked dial must complete");
    let mut session = Session::new(outcome.peer_device_id().clone(), SessionMode::Linked, true);
    let id = session
        .mux_mut()
        .open_stream("clipboard")
        .expect("the clipboard stream must open");
    let open = session
        .mux()
        .build_open_stream(id, "clipboard")
        .expect("the open frame must build");
    write_frame(&mut stream, &open)
        .await
        .expect("the open frame must go out");
    let mut raw = RawController {
        stream,
        frames: FrameReader::new(),
        session,
        id,
    };
    let answer = tokio::time::timeout(WAIT_BOUND, raw.next_body())
        .await
        .expect("the gate must answer within the bound")
        .expect("the gate must answer");
    assert!(
        matches!(
            decode_stream_msg(&answer),
            Ok(StreamMsg::StreamAck { ok: true, .. })
        ),
        "the gate admits the stream"
    );
    raw.grant(charge(answer.len())).await;
    raw
}

/// The credit that one body takes.
fn charge(len: usize) -> u32 {
    u32::try_from(len)
        .expect("a body fits the window")
        .max(MIN_DATA_CHARGE)
}

/// A 30 MiB image streams both ways with no cap. Every chunk holds at
/// most 65 000 bytes. The Target stops at 1 MiB in flight until the
/// Controller gives credit back. The files are identical.
///
/// A raw Controller reads the get of the Target on the wire. Its mux
/// refuses every body past the window. It gives no credit back until
/// the window is full, and the Target then sends nothing. Then it gives
/// the credit of each body back, a little late, and reads the rest. The
/// credit of the last 30 bodies comes 100 ms late each. The Target thus
/// sends its end while bodies wait for credit. The end and every chunk
/// still arrive.
///
/// Falsification: close the stream right after the end in `serve_get`
/// (`lptr-cap-clipboard/src/lib.rs`). The close drops the chunks that
/// wait for credit, and the wire read goes RED. Split the item into
/// chunks of 70 000 bytes: the codec refuses the chunk, and the wire
/// read goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_image() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    let data = png(30 << 20, 5);

    // The wire: the raw Controller holds back its credit first.
    fake.put(image_item(&data));
    let mut raw = dial_raw(&fixture.controllers[0], &fixture.target).await;
    raw.send(&clip_msg::encode(&ClipMsg::ClipGet { want: Want::Image }).expect("a request"))
        .await;
    let mut bodies = Vec::new();
    while raw.in_flight() + charge(CLIPBOARD_CHUNK_LIMIT + 20) <= INITIAL_STREAM_CREDIT {
        let body = tokio::time::timeout(WAIT_BOUND, raw.next_body())
            .await
            .expect("the Target sends while it has credit")
            .expect("the stream stays open");
        bodies.push(body);
    }
    let quiet = tokio::time::timeout(QUIET, raw.next_body()).await;
    assert!(quiet.is_err(), "the Target sends no body without credit");
    let held = raw.in_flight();
    let charged: u32 = bodies.iter().map(|body| charge(body.len())).sum();
    eprintln!(
        "credit: the Target sent {} bodies, {charged} bytes of charge, then waited; {held} bytes in flight",
        bodies.len()
    );
    assert!(held <= INITIAL_STREAM_CREDIT, "{held} bytes in flight");
    assert_eq!(held, charged, "every body counts against the window");
    let mut peak = held;
    let mut chunks = Vec::new();
    let mut index = 0;
    // The header, the chunks, and the end.
    let total = data.len().div_ceil(CLIPBOARD_CHUNK_LIMIT) + 2;
    let (kind, size, sha256) = loop {
        if index == bodies.len() {
            let body = tokio::time::timeout(WAIT_BOUND, raw.next_body())
                .await
                .expect("the Target goes on after the credit")
                .expect("the stream stays open up to the end");
            peak = peak.max(raw.in_flight());
            bodies.push(body);
        }
        let body = &bodies[index];
        index += 1;
        match clip_msg::decode(body).expect("a clipboard message") {
            ClipMsg::ClipItem { types, .. } => {
                assert_eq!(types.len(), 1, "an image alone");
                assert_eq!(types[0].kind, ItemType::Image);
            }
            ClipMsg::Chunk { data } => chunks.push(data),
            ClipMsg::ClipEnd { kind, size, sha256 } => break (kind, size, sha256),
            other => panic!("an image answer: {other:?}"),
        }
        let pause = if index + LATE_BODIES > total {
            LATE
        } else {
            SLOW
        };
        tokio::time::sleep(pause).await;
        raw.grant(charge(body.len())).await;
    };
    eprintln!(
        "chunks: {} on the wire, the largest {} bytes; the peak in flight {peak} bytes",
        chunks.len(),
        chunks.iter().map(Vec::len).max().unwrap_or(0)
    );
    assert!(peak <= INITIAL_STREAM_CREDIT, "the peak in flight: {peak}");
    assert!(
        chunks.iter().all(|chunk| chunk.len() <= 65_000),
        "every chunk holds at most 65 000 bytes"
    );
    assert_eq!(kind, Some(ItemType::Image));
    assert_eq!(size, Some(u64::try_from(data.len()).expect("a size")));
    assert!(chunks.concat() == data, "the wire holds the image");
    assert_eq!(sha256, Sha256::digest(&data).to_vec());
    drop(raw);

    // The command line: a set from a file, then a get to a file.
    let folder = tempfile::tempdir().expect("a folder");
    let big = folder.path().join("big.png");
    std::fs::write(&big, &data).expect("the large PNG");
    fake.put(Snapshot::default());
    let writes = fake.writes();
    let set = clipboard(
        &fixture,
        0,
        &["set", "--file", big.to_str().expect("a UTF-8 path")],
    )
    .await;
    assert_eq!(set.code, 0, "the set passes: {}", set.stderr);
    assert_eq!(fake.writes(), writes + 1);
    assert!(
        fake.item().image.as_deref() == Some(&data[..]),
        "the Target holds the image"
    );

    let out = folder.path().join("out.png");
    let get = clipboard(
        &fixture,
        0,
        &["get", "--image", out.to_str().expect("a UTF-8 path")],
    )
    .await;
    assert_eq!(get.code, 0, "the get passes: {}", get.stderr);
    assert!(
        std::fs::read(&out).expect("the image file") == data,
        "the file is identical"
    );
    let updates = raw_get(
        fixture.controllers[0].dir(),
        &fixture.target_prefix(),
        "image",
    )
    .await;
    let (chunks, _) = chunks_and_end(updates);
    eprintln!("chunks: {} through the service", chunks.len());
    assert!(
        chunks
            .iter()
            .all(|chunk| chunk.len() <= CLIPBOARD_CHUNK_LIMIT)
    );
    assert!(chunks.concat() == data, "the service relays the image");
}
