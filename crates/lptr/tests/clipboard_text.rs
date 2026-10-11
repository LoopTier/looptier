//! Command-line tests of `lptr clipboard get` and `clipboard set` with text.
//!
//! One Target and its Controllers run inside the test process, over the
//! loopback address. The Target holds a fake clipboard in memory behind
//! the platform trait, so no case needs a display. No case advertises or
//! browses on the local network.

mod common;

use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::default_point::{CONFIG_DIR_VAR, POINT_VAR, Points};
use common::log_sink::LogSink;
use common::services::{Fixture, Guard, Output, Service, wait_for_output};
use lptr::client::{ClientError, StreamEnd};
use lptr::i18n::Catalog;
use lptr_cap_clipboard::platform::fake::MemoryPlatform;
use lptr_cap_clipboard::platform::{ORIGIN_MIME, ORIGIN_TYPE_MACOS, Snapshot};
use lptr_ipc::*;
use sha2::{Digest, Sha256};

/// The bound of a refusal of the gate, as the case states it.
const REFUSAL_BOUND: Duration = Duration::from_secs(5);

/// The text of the first case: 13 bytes of UTF-8.
const TEXT: &str = "héllo\nwörld";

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

/// Run one `lptr` command of a data directory, with bytes on its input.
async fn run_with_input(
    data_dir: &Path,
    vars: &[(&str, &Path)],
    arguments: &[&str],
    input: &[u8],
) -> Output {
    let mut command = Fixture::command(data_dir, "C");
    command
        .env_remove(POINT_VAR)
        .stdin(std::process::Stdio::piped())
        .args(arguments);
    for (key, value) in vars {
        command.env(key, value);
    }
    let mut child = command.spawn().expect("the lptr binary must start");
    let mut stdin = child.stdin.take().expect("the input must be piped");
    stdin
        .write_all(input)
        .expect("the input must reach the command");
    drop(stdin);
    wait_for_output(Guard::new(child)).await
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
async fn raw_get(data_dir: &Path, point: &str) -> Result<Vec<ClipboardUpdate>, ClientError> {
    let params = encode_body(&ClipboardGetParams {
        point: point.to_string(),
        network: None,
        want: "text".to_string(),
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
    .await?;
    assert!(
        matches!(end, StreamEnd::Final(None)),
        "an empty final ends a get"
    );
    Ok(updates)
}

/// The code of a refused IPC call.
fn refused_code(answer: Result<Vec<ClipboardUpdate>, ClientError>) -> String {
    match answer {
        Err(ClientError::IpcError(error)) => error.code,
        other => panic!("the call must be refused: {other:?}"),
    }
}

/// `clipboard get` prints the text byte for byte, and `--json` holds the
/// header fields and the text. The type list is
/// `[{item_type: text, size: 13}]`.
///
/// The IPC updates show the hash check: the hash of the end is the hash
/// of the chunk bytes. The `ready` update comes first.
///
/// Falsification: send the hash of an empty slice in `serve_get`
/// (`lptr-cap-clipboard/src/lib.rs`). The command then fails with
/// `hash_mismatch`, and the exit code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_text() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item(TEXT));
    assert_eq!(TEXT.len(), 13, "the case text holds 13 bytes");

    let plain = clipboard(&fixture, 0, &["get"]).await;
    assert_eq!(plain.code, 0, "get passes: {}", plain.stderr);
    assert_eq!(plain.stdout, TEXT.as_bytes(), "the text is unchanged");
    assert!(plain.stderr.is_empty(), "no line: {}", plain.stderr);

    let json = json_of(&clipboard(&fixture, 0, &["get", "--json"]).await);
    assert!(json["seq"].as_u64().is_some_and(|seq| seq >= 1), "{json}");
    assert_eq!(json["origin"], serde_json::json!({ "kind": "target" }));
    assert_eq!(
        json["types"],
        serde_json::json!([{ "item_type": "text", "size": 13 }])
    );
    assert_eq!(json["concealed"], false);
    assert_eq!(json["transient"], false);
    assert_eq!(json["text"], TEXT);

    let updates = raw_get(fixture.controllers[0].dir(), &fixture.target_prefix())
        .await
        .expect("the raw get must pass");
    assert!(
        matches!(updates.first(), Some(ClipboardUpdate::Ready)),
        "the ready update comes first: {updates:?}"
    );
    let mut data = Vec::new();
    let mut end = None;
    for update in updates {
        match update {
            ClipboardUpdate::Chunk { data: part } => data.extend(part),
            ClipboardUpdate::End { kind, size, sha256 } => end = Some((kind, size, sha256)),
            ClipboardUpdate::Item { .. }
            | ClipboardUpdate::Ready
            | ClipboardUpdate::Skip { .. } => {}
        }
    }
    let (kind, size, sha256) = end.expect("an end update");
    assert_eq!(kind, "text");
    assert_eq!(size, 13);
    assert_eq!(data, TEXT.as_bytes());
    assert_eq!(
        sha256,
        Sha256::digest(TEXT.as_bytes()).to_vec(),
        "the hash check passes"
    );

    // A Target that sends a wrong hash: exit 1, the line, no text.
    fixture
        .target
        .daemon()
        .clipboard()
        .answer_fault_for_test(lptr_cap_clipboard::AnswerFault::WrongHash);
    let wrong = clipboard(&fixture, 0, &["get"]).await;
    assert_eq!(wrong.code, 1, "a wrong hash fails: {}", wrong.stderr);
    assert!(
        wrong
            .stderr
            .contains(&english().get("error-clipboard-hash-mismatch")),
        "{}",
        wrong.stderr
    );
    assert!(wrong.stdout.is_empty(), "no text reaches the output");
}

/// The three forms of `clipboard set` write the text with the origin
/// mark of the Controller. The sequence rises each time.
///
/// Falsification: write the origin `"target"` in `serve_set`
/// (`lptr-cap-clipboard/src/lib.rs`). The origin assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn set_text_forms() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    let controller = &fixture.controllers[0];
    let prefix = fixture.target_prefix();
    // The fake holds the value of the mark. The platform names the type.
    assert_eq!(ORIGIN_TYPE_MACOS, "com.looptier.origin");
    assert_eq!(ORIGIN_MIME, "application/vnd.looptier.origin");

    let note = tempfile::NamedTempFile::new().expect("a note file");
    std::fs::write(note.path(), "from a file").expect("the note must write");
    let note_path = note.path().to_str().expect("a UTF-8 path").to_string();

    let mut seqs = Vec::new();
    let forms: [(&str, Vec<&str>, &[u8]); 3] = [
        ("hello", vec![prefix.as_str(), "hello"], b""),
        (
            "from stdin",
            vec!["--stdin", prefix.as_str()],
            b"from stdin",
        ),
        (
            "from a file",
            vec!["--file", note_path.as_str(), prefix.as_str()],
            b"",
        ),
    ];
    for (expected, arguments, input) in forms {
        let mut all = vec!["clipboard", "set"];
        all.extend(arguments);
        all.push("--json");
        let output = run_with_input(controller.dir(), &[], &all, input).await;
        let answer = json_of(&output);
        seqs.push(answer["seq"].as_u64().expect("a sequence"));
        let item = fake.item();
        assert_eq!(
            item.text.as_deref(),
            Some(expected.as_bytes()),
            "{expected}"
        );
        assert_eq!(
            item.origin.as_deref(),
            Some(controller.short_id().as_str()),
            "the origin mark names the Controller"
        );
        assert!(item.image.is_none() && !item.concealed && !item.transient);
    }
    assert!(
        seqs.windows(2).all(|two| two[1] > two[0]),
        "the sequence rises: {seqs:?}"
    );
    assert_eq!(fake.writes(), 3);

    let json = json_of(&clipboard(&fixture, 0, &["get", "--json"]).await);
    assert_eq!(json["origin"]["kind"], "controller");
    assert_eq!(json["origin"]["short_id"], controller.short_id());
    assert_eq!(json["origin"]["id"], controller.device_id().full());
    assert_eq!(json["seq"].as_u64(), seqs.last().copied());
}

/// An empty clipboard gives `empty` and its catalog line, exit 1.
///
/// Falsification: answer an empty clipboard with an empty text in
/// `choose` (`lptr-cap-clipboard/src/lib.rs`). The exit code goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn empty() {
    let fixture = Fixture::start(1).await;
    let _fake = fake_clipboard(&fixture.target);
    let output = clipboard(&fixture, 0, &["get"]).await;
    assert_eq!(output.code, 1, "an empty clipboard exits with one");
    assert!(output.stdout.is_empty());
    assert!(
        output
            .stderr
            .contains(&english().get("error-clipboard-empty")),
        "the catalog line: {}",
        output.stderr
    );
    let answer = raw_get(fixture.controllers[0].dir(), &fixture.target_prefix()).await;
    assert_eq!(refused_code(answer), "empty");
}

/// Empty text is a usage error; bytes that are not UTF-8 give
/// `not_text`. The clipboard stays as it was.
///
/// Falsification: drop the UTF-8 check in `item_of`
/// (`lptr/src/commands/clipboard.rs`). The stdin case then reaches the
/// Target, which refuses it too, but the write count stays. Drop the
/// check of the Target in `check_payload` as well: the write count goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn set_refusals() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("keep"));
    let before = fake.item();
    let controller = &fixture.controllers[0];
    let prefix = fixture.target_prefix();
    let not_text = english().get("error-clipboard-not-text");

    let empty = run_with_input(
        controller.dir(),
        &[],
        &["clipboard", "set", &prefix, ""],
        b"",
    )
    .await;
    assert_eq!(
        empty.code, 2,
        "empty text is a usage error: {}",
        empty.stderr
    );

    let stdin = run_with_input(
        controller.dir(),
        &[],
        &["clipboard", "set", "--stdin", &prefix],
        &[0xff, 0xfe],
    )
    .await;
    assert_eq!(stdin.code, 1, "{}", stdin.stderr);
    assert!(stdin.stderr.contains(&not_text), "{}", stdin.stderr);

    let bad = tempfile::NamedTempFile::new().expect("a bad file");
    std::fs::write(bad.path(), [0xff, 0xfe]).expect("the bad file must write");
    let path = bad.path().to_str().expect("a UTF-8 path");
    let file = run_with_input(
        controller.dir(),
        &[],
        &["clipboard", "set", "--file", path, &prefix],
        b"",
    )
    .await;
    assert_eq!(file.code, 1, "{}", file.stderr);
    assert!(file.stderr.contains(&not_text), "{}", file.stderr);

    assert_eq!(fake.writes(), 0, "no refused text reaches the clipboard");
    assert_eq!(fake.item(), before, "the clipboard is unchanged");
}

/// A concealed item and a transient item come back with their marks.
///
/// Falsification: send `concealed: false` in `serve_get`
/// (`lptr-cap-clipboard/src/lib.rs`). The concealed assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concealed_flagged() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);

    fake.put(Snapshot {
        concealed: true,
        ..text_item("s3cret")
    });
    let plain = clipboard(&fixture, 0, &["get"]).await;
    assert_eq!(plain.code, 0, "{}", plain.stderr);
    assert_eq!(plain.stdout, b"s3cret", "the concealed text prints");
    let json = json_of(&clipboard(&fixture, 0, &["get", "--json"]).await);
    assert_eq!(json["concealed"], true);
    assert_eq!(json["transient"], false);
    assert_eq!(json["text"], "s3cret");

    fake.put(Snapshot {
        transient: true,
        ..text_item("passing")
    });
    let plain = clipboard(&fixture, 0, &["get"]).await;
    assert_eq!(plain.stdout, b"passing", "the transient text prints");
    let json = json_of(&clipboard(&fixture, 0, &["get", "--json"]).await);
    assert_eq!(json["transient"], true);
    assert_eq!(json["concealed"], false);
}

/// The positional rule of `clipboard set`, the default Point, and the
/// network flag.
///
/// One value without an input flag is the text, on the default Point B.
/// With `--stdin` the one value is the Point. Without a value `get`
/// reads B, and `--network local` reads B over Local. The help of both
/// commands shows `[<point>]` and `--network`.
///
/// The Controller also holds the profile `et-down` with a hint and no
/// stack. `get --network et-down` then fails and names that network.
/// Every dial of the case names Local, so the get over Local used it.
///
/// Falsification: let `clipboard_set_source` (`lptr/src/main.rs`) take
/// the one value as the Point without an input flag. The first set then
/// fails with no text, and its exit code goes RED. Let the clipboard get
/// flow pass no network to `open_capability_stream`. The `et-down` get
/// then passes over Local, and its exit code goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn positional_rule() {
    let log = LogSink::install();
    let points = Points::start(&["b"]).await;
    let fake = fake_clipboard(&points.targets[0]);
    let prefix = points.prefix(0, 4);
    let used = points.run(&["point", "use", &points.prefix(0, 12)]).await;
    assert_eq!(used.code, 0, "{}", used.stderr);
    let config = points.config();
    let config_var = [(CONFIG_DIR_VAR, config.as_path())];

    let first = run_with_input(
        points.controller.dir(),
        &config_var,
        &["clipboard", "set", &prefix],
        b"",
    )
    .await;
    assert_eq!(first.code, 0, "one value is the text: {}", first.stderr);
    assert_eq!(fake.item().text.as_deref(), Some(prefix.as_bytes()));

    // No config here: the one value must be the Point.
    let empty_config = points.config_dir("none");
    let second = run_with_input(
        points.controller.dir(),
        &[(CONFIG_DIR_VAR, empty_config.as_path())],
        &["clipboard", "set", "--stdin", &prefix],
        b"stdin text",
    )
    .await;
    assert_eq!(second.code, 0, "the value is the Point: {}", second.stderr);
    assert_eq!(fake.item().text.as_deref(), Some(&b"stdin text"[..]));

    fake.put(text_item("from b"));
    let third = points.run(&["clipboard", "get"]).await;
    assert_eq!(third.code, 0, "{}", third.stderr);
    assert_eq!(third.stdout, b"from b", "get reads the default Point");

    let fourth = points
        .run(&["clipboard", "get", "--network", "local", "--json"])
        .await;
    assert_eq!(fourth.code, 0, "{}", fourth.stderr);
    let json: serde_json::Value = serde_json::from_slice(&fourth.stdout).expect("JSON");
    assert_eq!(json["text"], "from b", "get reads B over Local");
    let dials = log.lines_with("session dialed");
    assert!(!dials.is_empty(), "the case dialed");
    assert!(
        dials.iter().all(|line| line.contains("network local)")),
        "every dial used Local: {dials:?}"
    );

    add_down_profile(&points);
    let down = points.run(&["clipboard", "get", "--network", DOWN]).await;
    assert_eq!(down.code, 1, "the named network is used: {}", down.stderr);
    assert!(down.stderr.contains(DOWN), "{}", down.stderr);

    for command in ["get", "set"] {
        let help = points.run(&["clipboard", command, "--help"]).await;
        assert_eq!(help.code, 0);
        let text = help.stdout_text();
        assert!(text.contains("[<point>]"), "{command}: {text}");
        assert!(text.contains("--network"), "{command}: {text}");
    }
}

/// The profile of a network with a hint and no stack.
const DOWN: &str = "et-down";

/// Give the Controller of the case the profile `et-down` with a hint of
/// the Target B. The profile has no stack, so it offers no path.
fn add_down_profile(points: &Points) {
    let data_dir = {
        let mut registry = points
            .controller
            .daemon()
            .network_registry()
            .lock()
            .expect("the registry lock");
        registry
            .add(
                "et-down-id".to_string(),
                lptr_daemon::network::NetworkType::Easytier,
                DOWN.to_string(),
                None,
            )
            .expect("the profile must be added");
        registry.data_dir().to_path_buf()
    };
    let mut hints = lptr_daemon::network::hints::HintStore::load(&data_dir);
    hints.put(
        &points.full_id(0),
        "et-down-id",
        "198.51.100.9",
        47100,
        1000,
        1000,
    );
    hints.save().expect("the hint must be saved");
}

/// The `clipboard_set` command sends `ready` before the client sends
/// any data. The first-reply deadline thus never waits for an upload.
///
/// Falsification: drop the `send_ready` call of `handle_set_flow`
/// (`lptr-daemon/src/clipboard.rs`). No first message comes before the
/// upload, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn set_ready_before_upload() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    let params = encode_body(&ClipboardSetParams {
        point: fixture.target_prefix(),
        network: None,
        kind: "text".to_string(),
        size: 5,
    })
    .expect("the params must encode");
    let socket = fixture.controllers[0].dir().join("lptr.sock");
    let stream = tokio::net::UnixStream::connect(&socket)
        .await
        .expect("the IPC socket must accept");
    let (mut reader, mut writer) = stream.into_split();
    let request = ClientMsg::Request {
        v: PROTOCOL_VERSION,
        cmd: CMD_CLIPBOARD_SET.to_string(),
        params,
    };
    write_msg(&mut writer, &request)
        .await
        .expect("the request must go out");
    let first = tokio::time::timeout(REFUSAL_BOUND * 4, read_msg::<ServerMsg>(&mut reader))
        .await
        .expect("a first message before any data")
        .expect("the first message must decode");
    let ServerMsg::Update { body } = first else {
        panic!("an update first: {first:?}");
    };
    assert!(matches!(
        decode_body::<ClipboardUpdate>(&body),
        Ok(ClipboardUpdate::Ready)
    ));
    assert_eq!(fake.writes(), 0, "no data reached the Target yet");
    for input in [
        ClipboardInput::Chunk {
            data: b"hello".to_vec(),
        },
        ClipboardInput::End {
            sha256: Sha256::digest(b"hello").to_vec(),
        },
    ] {
        let body = encode_body(&input).expect("the input must encode");
        write_msg(&mut writer, &ClientMsg::Input { body })
            .await
            .expect("the input must go out");
    }
    let last = tokio::time::timeout(REFUSAL_BOUND * 4, read_msg::<ServerMsg>(&mut reader))
        .await
        .expect("a final")
        .expect("the final must decode");
    assert!(
        matches!(last, ServerMsg::Final { ok: true, .. }),
        "{last:?}"
    );
    assert_eq!(fake.item().text.as_deref(), Some(&b"hello"[..]));
}

/// A Target that stays silent past the wait bound of one message ends
/// the get. The first-reply deadline of the client plays no part.
///
/// Falsification: let `next_target_body` (`lptr-daemon/src/clipboard.rs`)
/// wait with no bound. The get then passes after the slow read, and
/// the exit code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn silent_target_ends_the_get() {
    let fixture = Fixture::start(1).await;
    let fake = fake_clipboard(&fixture.target);
    fake.put(text_item("late"));
    fake.delay_reads(Duration::from_secs(14));
    let start = Instant::now();
    let output = clipboard(&fixture, 0, &["get"]).await;
    let took = start.elapsed();
    assert_eq!(
        output.code, 1,
        "the silent Target ends the get: {}",
        output.stderr
    );
    assert!(output.stdout.is_empty(), "no text");
    assert!(
        took >= Duration::from_secs(9) && took < Duration::from_secs(14),
        "the wait bound of one message ends the get: {took:?}"
    );
}

/// A Controller without a grant gets `no_grant`. A Target without the
/// provider gives `no_provider`. Each exits 1 within 5 s.
///
/// Falsification: admit the clipboard stream without the grant check in
/// `StreamGate::answer` (`lptr-daemon/src/lib.rs`). The first case then
/// loses its stream with no grant line, and the line assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gate_errors() {
    let english = english();

    // A Target that holds a link record of the Controller and no grant.
    let mut target = Service::start();
    let _fake = fake_clipboard(&target);
    target.listen().await;
    let mut controller = Service::start();
    controller.seed_record(&target, false, true, "target");
    target.seed_record(&controller, false, true, "controller");
    controller.seed_discovery(&target);
    controller.serve_ipc();
    let prefix = target.device_id().full()[..12].to_string();
    let start = Instant::now();
    let refused = run_with_input(controller.dir(), &[], &["clipboard", "get", &prefix], b"").await;
    assert!(start.elapsed() < REFUSAL_BOUND, "{:?}", start.elapsed());
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert!(
        refused.stderr.contains(&english.get("error-no-grant")),
        "{}",
        refused.stderr
    );
    let answer = raw_get(controller.dir(), &prefix).await;
    assert_eq!(refused_code(answer), "no_grant");

    // A Target with the grant and without the clipboard provider.
    let fixture = Fixture::start(1).await;
    fixture
        .target
        .daemon()
        .providers()
        .lock()
        .expect("the registry lock")
        .remove(lptr_daemon::Capability::Clipboard)
        .expect("the provider was registered");
    let start = Instant::now();
    let refused = clipboard(&fixture, 0, &["get"]).await;
    assert!(start.elapsed() < REFUSAL_BOUND, "{:?}", start.elapsed());
    assert_eq!(refused.code, 1, "{}", refused.stderr);
    assert!(
        refused
            .stderr
            .contains(&english.get1("error-no-provider", "capability", "clipboard")),
        "{}",
        refused.stderr
    );
    let answer = raw_get(fixture.controllers[0].dir(), &fixture.target_prefix()).await;
    assert_eq!(refused_code(answer), "no_provider");
}

/// The save and the restore of the general pasteboard around the live
/// case, through the pasteboard seam of the platform.
#[cfg(target_os = "macos")]
mod pasteboard {
    use lptr_cap_clipboard::platform::macos::{GeneralPasteboard, Pasteboard};

    /// The types of the pasteboard content, each with its data.
    pub type Items = Vec<(String, Vec<u8>)>;

    /// Read every type with its data, from the first item that holds it.
    pub fn save() -> Result<Items, String> {
        let board = GeneralPasteboard;
        let types = board
            .types()
            .map_err(|error| error.to_string())?
            .unwrap_or_default();
        let mut items = Vec::new();
        for kind in types {
            if let Some(data) = board
                .data_for_type(&kind)
                .map_err(|error| error.to_string())?
            {
                items.push((kind, data));
            }
        }
        Ok(items)
    }

    /// Put the saved content back, as one new content of the pasteboard.
    pub fn restore(items: &Items) -> Result<(), String> {
        let board = GeneralPasteboard;
        board
            .prepare_for_new_contents()
            .map_err(|error| error.to_string())?;
        let mut refused = Vec::new();
        for (kind, data) in items {
            if !board
                .set_data(data, kind)
                .map_err(|error| error.to_string())?
            {
                refused.push(kind.as_str());
            }
        }
        if refused.is_empty() {
            Ok(())
        } else {
            Err(format!("the pasteboard refused {}", refused.join(", ")))
        }
    }
}

/// The platform has no general pasteboard. The live case returns before
/// it calls this module.
#[cfg(not(target_os = "macos"))]
mod pasteboard {
    /// The types of the pasteboard content, each with its data.
    pub type Items = Vec<(String, Vec<u8>)>;

    /// No general pasteboard exists on this platform.
    pub fn save() -> Result<Items, String> {
        Err("no general pasteboard on this platform".to_string())
    }

    /// No general pasteboard exists on this platform.
    pub fn restore(_items: &Items) -> Result<(), String> {
        Err("no general pasteboard on this platform".to_string())
    }
}

/// Put the saved pasteboard content back at the end of the live case.
///
/// The drop runs on every exit path of the case, also on the unwind of
/// a failed assertion. It prints its result and never panics.
struct RestorePasteboard(pasteboard::Items);

impl Drop for RestorePasteboard {
    fn drop(&mut self) {
        match pasteboard::restore(&self.0) {
            Ok(()) => eprintln!(
                "macos_paths: the pasteboard content is restored ({} types)",
                self.0.len()
            ),
            Err(error) => eprintln!("macos_paths: the restore of the pasteboard failed: {error}"),
        }
    }
}

/// The longest wait for one pasteboard tool.
const TOOL_BOUND: Duration = Duration::from_secs(10);

/// Run one pasteboard tool of macOS with optional input, and read its
/// output as text.
///
/// A tool that still runs at [`TOOL_BOUND`] is killed and reaped, and
/// the call gives `None`. A reader thread drains the output, so a long
/// output never blocks the tool.
fn pasteboard_tool(tool: &str, input: Option<&str>) -> Option<String> {
    let mut child = std::process::Command::new(tool)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut output = Vec::new();
        let _ = stdout.read_to_end(&mut output);
        output
    });
    if let Some(mut stdin) = child.stdin.take() {
        let written = input.map_or(Ok(()), |text| stdin.write_all(text.as_bytes()));
        drop(stdin);
        if written.is_err() {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
    }
    let deadline = Instant::now() + TOOL_BOUND;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(None) | Err(_) => break None,
        }
    };
    if status.is_none() {
        eprintln!("macos_paths: {tool} ran past {TOOL_BOUND:?}: killed");
        let _ = child.kill();
        let _ = child.wait();
    }
    let output = reader.join().ok()?;
    status?
        .success()
        .then(|| String::from_utf8_lossy(&output).into_owned())
}

/// The live write and read paths of the general pasteboard on macOS.
///
/// The Target Service runs in this process. The process is a child of
/// the shell or of the ssh session that started the test, not the
/// LaunchAgent. A set writes the pasteboard through the real platform,
/// and `pbpaste` shows the text. A local copy with `pbcopy` reaches a
/// get as an item of the Target. A refused read names the "Paste from
/// Other Apps" setting. The case passes on both outcomes and prints
/// which one it saw. The case saves the pasteboard content before its
/// first write and puts it back at its end, on every exit path. On
/// another platform the case returns at once.
///
/// Falsification: drop the origin mark from the write in
/// `platform/macos.rs`. The origin assertion of the first get goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "runs in a Mac window only; it writes the general pasteboard of the login session"]
async fn macos_paths() {
    if !cfg!(target_os = "macos") {
        eprintln!("macos_paths: no general pasteboard on this platform; nothing to observe");
        return;
    }
    let saved = pasteboard::save().expect("the pasteboard content before the case");
    eprintln!("macos_paths: saved {} types of the pasteboard", saved.len());
    let _restore = RestorePasteboard(saved);
    let fixture = Fixture::start(1).await;
    let controller = &fixture.controllers[0];
    let denied = english().get("error-clipboard-pasteboard-denied");
    let probe = format!("looptier probe {}", std::process::id());

    let set = clipboard(&fixture, 0, &["set", &probe]).await;
    eprintln!(
        "macos_paths: set exit {} stderr {:?}",
        set.code,
        set.stderr.trim()
    );
    let pasted = pasteboard_tool("pbpaste", None);
    eprintln!("macos_paths: pbpaste after the set {pasted:?}");
    if set.code == 0 {
        assert_eq!(
            pasted.as_deref(),
            Some(probe.as_str()),
            "the local paste shows the set text"
        );
        let get = clipboard(&fixture, 0, &["get", "--json"]).await;
        eprintln!(
            "macos_paths: get after the set exit {} stdout {} stderr {:?}",
            get.code,
            String::from_utf8_lossy(&get.stdout).trim(),
            get.stderr.trim()
        );
        if get.code == 0 {
            let json = json_of(&get);
            assert_eq!(json["text"], probe, "{json}");
            assert_eq!(json["origin"]["kind"], "controller", "{json}");
            assert_eq!(json["origin"]["short_id"], controller.short_id(), "{json}");
            assert_eq!(json["concealed"], false, "{json}");
        } else {
            assert_eq!(get.code, 1, "{}", get.stderr);
            assert!(
                get.stderr.contains(&denied),
                "a refused read names the setting: {}",
                get.stderr
            );
        }
    } else {
        assert_eq!(set.code, 1, "{}", set.stderr);
        assert!(
            set.stderr.contains(&denied),
            "a refused write names the setting: {}",
            set.stderr
        );
    }

    let copied = pasteboard_tool("pbcopy", Some("world"));
    assert_eq!(copied.as_deref(), Some(""), "the local copy passes");
    let get = clipboard(&fixture, 0, &["get", "--json"]).await;
    eprintln!(
        "macos_paths: get after the local copy exit {} stdout {} stderr {:?}",
        get.code,
        String::from_utf8_lossy(&get.stdout).trim(),
        get.stderr.trim()
    );
    if get.code == 0 {
        let json = json_of(&get);
        assert_eq!(json["text"], "world", "{json}");
        assert_eq!(json["origin"], serde_json::json!({ "kind": "target" }));
    } else {
        assert_eq!(get.code, 1, "{}", get.stderr);
        assert!(
            get.stderr.contains(&denied),
            "a refused read names the setting: {}",
            get.stderr
        );
    }
}
