//! Hostile-peer tests of the terminal session path.
//!
//! A test Controller sends what the command line never sends: pane sizes
//! outside the limits, a forged Controller field, bodies that do not
//! decode, and keys from a control client. The Target must refuse each
//! one itself.

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use common::holders::{HolderGuard, wait_until};
use common::services::{Fixture, Service, controller_name};
use lptr::client::{
    ClientError, call_with_params, open_connection, read_server_msg, send_input, send_request,
};
use lptr_cap_terminal::session_msg::{
    ControllerInfo, ERR_CONTROL_CLIENT, ERR_SIZE_TOO_LARGE, HolderState, SessionMsg,
    SessionMsgError, SessionSummary, decode, encode,
};
use lptr_daemon::process::ProcessRow;
use lptr_daemon::{StreamMsg, decode_stream_msg};
use lptr_ipc::{
    CMD_TERMINAL_ATTACH, CMD_TERMINAL_NEW, ServerMsg, TerminalAttachParams, TerminalNewParams,
    encode_body,
};
use lptr_secure::mux::MuxEvent;
use lptr_secure::session::{FrameReader, Session, write_frame};
use lptr_secure::{ClientPolicy, DialKind, SessionMode};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::util::SubscriberInitExt;

/// The bound of every wait of these cases.
const WAIT_BOUND: Duration = Duration::from_secs(20);

/// The number of synthetic sessions of the list answer.
const PADDING: usize = 2000;

/// Start a holder for a data directory, with synthetic list entries.
///
/// The test build of the holder reads the padding variable. The Target
/// then finds this holder and starts none. The answer also holds the facts
/// of the holder for the fixture log.
fn start_padded_holder(data_dir: &Path) -> (std::process::Child, common::fixture_log::Tracked) {
    let mut command = Command::new(assert_cmd::cargo::cargo_bin("lptr"));
    command.env_remove("RUST_LOG");
    common::with_test_history(&mut command)
        .arg("--data-dir")
        .arg(data_dir)
        .arg("holder")
        .env(
            lptr_cap_terminal::holder::PADDING_SESSIONS_VAR,
            PADDING.to_string(),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = command.spawn().expect("the holder must start");
    let tracked = common::fixture_log::Tracked::child(&command, &child);
    tracked.log_start();
    let socket = lptr_cap_terminal::holder::socket::socket_path(data_dir);
    assert!(
        wait_until(WAIT_BOUND, || socket.exists()),
        "the holder must bind its socket"
    );
    (child, tracked)
}

/// Ask for a new session with a size, over the CLI socket.
async fn new_with_size(fixture: &Fixture, name: &str, cols: u16, rows: u16) -> Result<(), String> {
    let params = encode_body(&TerminalNewParams {
        point: fixture.target_prefix(),
        name: Some(name.to_string()),
        cwd: None,
        shell: Some("/bin/sh".to_string()),
        cols,
        rows,
        attach: false,
        network: None,
    })
    .expect("the params must encode");
    match call_with_params(fixture.controllers[0].dir(), CMD_TERMINAL_NEW, &params).await {
        Ok(_) => Ok(()),
        Err(ClientError::IpcError(error)) => Err(error.code),
        Err(other) => Err(format!("{other:?}")),
    }
}

/// The names of the sessions that are no synthetic entry.
async fn real_sessions(fixture: &Fixture) -> Vec<String> {
    let prefix = fixture.target_prefix();
    let output = fixture
        .controller_run(0, &["terminal", "list", &prefix, "--json"])
        .await;
    assert_eq!(output.code, 0, "the list must pass: {}", output.stderr);
    let list: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("the list must be JSON");
    list["sessions"]
        .as_array()
        .expect("the list holds sessions")
        .iter()
        .filter_map(|session| session["name"].as_str())
        .filter(|name| !name.starts_with("padding-"))
        .map(str::to_string)
        .collect()
}

/// Read the next message of an attach stream that is no screen event.
///
/// The pane sends snapshots and output at any time. The test reads the
/// answers to its own messages.
async fn next_event(reader: &mut tokio::net::unix::OwnedReadHalf) -> SessionMsg {
    loop {
        let event = match read_server_msg(reader).await.expect("an answer must come") {
            ServerMsg::Update { body } => decode(&body).expect("the update must decode"),
            other => panic!("an update must come, got {other:?}"),
        };
        match event {
            SessionMsg::Snapshot { .. }
            | SessionMsg::SnapshotMore { .. }
            | SessionMsg::Output { .. } => {}
            other => return other,
        }
    }
}

/// Send one session message as the input of an attach stream.
async fn send_msg(writer: &mut tokio::net::unix::OwnedWriteHalf, msg: &SessionMsg) {
    let body = encode(msg).expect("the message must encode");
    send_input(writer, body)
        .await
        .expect("the input must go out");
}

/// Type one line into the attached pane.
async fn type_line(writer: &mut tokio::net::unix::OwnedWriteHalf, pane: u32, line: &str) {
    let msg = SessionMsg::Input {
        pane,
        data: format!("{line}\n").into_bytes(),
    };
    send_msg(writer, &msg).await;
}

/// Wait until a file holds a text, and return the text.
fn wait_for_text(path: &Path) -> String {
    assert!(
        wait_until(WAIT_BOUND, || std::fs::read_to_string(path)
            .map(|text| !text.trim().is_empty())
            .unwrap_or(false)),
        "{} must be written",
        path.display()
    );
    std::fs::read_to_string(path)
        .expect("the file must read")
        .trim()
        .to_string()
}

/// Pane sizes outside the limits give `size_too_large`, and a long list
/// arrives whole.
///
/// A test Controller asks for sessions of 0 by 24, 10 001 by 24, and 4000
/// by 1000. The last one needs 20 MB at 5 bytes per cell. Each gives
/// `size_too_large`, and no session starts. An attached client asks for a
/// resize to 65535 by 65535 and gets `size_too_large`. The pty keeps 24
/// rows by 80 columns, and the shell sees no SIGWINCH. A legal resize reaches the shell as
/// one SIGWINCH. An attach of 10 000 by 10 000 gives `size_too_large`.
/// The holder lists 2000 synthetic sessions: one message cannot carry
/// them, and the list still arrives whole.
///
/// Falsification: let `check_pane_size` answer `Ok` for every size. The
/// first refused size then starts a session, and its assertion goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversize_pane_refused() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let (mut holder, tracked) = start_padded_holder(fixture.target.dir());

    for (cols, rows) in [(0, 24), (10_001, 24), (4000, 1000)] {
        let refused = new_with_size(&fixture, "big", cols, rows).await;
        assert_eq!(
            refused,
            Err(ERR_SIZE_TOO_LARGE.to_string()),
            "{cols}x{rows} must be refused"
        );
    }
    assert!(
        real_sessions(&fixture).await.is_empty(),
        "no session starts"
    );

    new_with_size(&fixture, "sized", 80, 24)
        .await
        .expect("a legal size must start");
    let work = tempfile::TempDir::new().expect("the work directory must exist");
    let marks = work.path().join("winch");
    let ready = work.path().join("ready");
    let size_before = work.path().join("size-before");
    let size_after = work.path().join("size-after");

    let (mut reader, mut writer) = open_connection(fixture.controllers[0].dir())
        .await
        .expect("the Controller must answer");
    let params = encode_body(&TerminalAttachParams {
        point: fixture.target_prefix(),
        session: "sized".to_string(),
        cols: None,
        rows: None,
        control: false,
        network: None,
    })
    .expect("the params must encode");
    send_request(&mut writer, CMD_TERMINAL_ATTACH, &params)
        .await
        .expect("the request must go out");
    let pane = match next_event(&mut reader).await {
        SessionMsg::Attached { pane, .. } => pane,
        other => panic!("the attach must pass, got {other:?}"),
    };
    type_line(
        &mut writer,
        pane,
        &format!(
            "trap 'echo w >> {}' WINCH; echo ok > {}",
            marks.display(),
            ready.display()
        ),
    )
    .await;
    assert_eq!(wait_for_text(&ready), "ok", "the shell reads keys");

    send_msg(
        &mut writer,
        &SessionMsg::Resize {
            cols: 65535,
            rows: 65535,
        },
    )
    .await;
    match next_event(&mut reader).await {
        SessionMsg::Error { code, .. } => assert_eq!(code, ERR_SIZE_TOO_LARGE),
        other => panic!("the resize must be refused, got {other:?}"),
    }
    type_line(
        &mut writer,
        pane,
        &format!("stty size > {}", size_before.display()),
    )
    .await;
    assert_eq!(
        wait_for_text(&size_before),
        "24 80",
        "the pty keeps its size"
    );
    assert!(!marks.exists(), "the shell sees no SIGWINCH");

    send_msg(
        &mut writer,
        &SessionMsg::Resize {
            cols: 100,
            rows: 30,
        },
    )
    .await;
    match next_event(&mut reader).await {
        SessionMsg::Resized { cols, rows, .. } => assert_eq!((cols, rows), (100, 30)),
        other => panic!("the legal resize must pass, got {other:?}"),
    }
    type_line(
        &mut writer,
        pane,
        &format!("stty size > {}", size_after.display()),
    )
    .await;
    assert_eq!(
        wait_for_text(&size_after),
        "30 100",
        "the pty takes a legal size"
    );
    assert_eq!(wait_for_text(&marks), "w", "the shell sees one SIGWINCH");

    send_msg(&mut writer, &SessionMsg::Detach {}).await;
    match next_event(&mut reader).await {
        SessionMsg::Detached { .. } => {}
        other => panic!("the detach must pass, got {other:?}"),
    }

    let params = encode_body(&TerminalAttachParams {
        point: fixture.target_prefix(),
        session: "sized".to_string(),
        cols: Some(10_000),
        rows: Some(10_000),
        control: false,
        network: None,
    })
    .expect("the params must encode");
    match call_with_params(fixture.controllers[0].dir(), CMD_TERMINAL_ATTACH, &params).await {
        Err(ClientError::IpcError(error)) => assert_eq!(error.code, ERR_SIZE_TOO_LARGE),
        other => panic!("the attach must be refused, got {other:?}"),
    }

    // The synthetic entries of the holder and the real session arrive
    // whole. One message cannot carry them all.
    let prefix = fixture.target_prefix();
    let output = fixture
        .controller_run(0, &["terminal", "list", &prefix, "--json"])
        .await;
    assert_eq!(output.code, 0, "the list must pass: {}", output.stderr);
    let list: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("the list must be JSON");
    let sessions = list["sessions"]
        .as_array()
        .expect("the list holds sessions");
    assert_eq!(sessions.len(), PADDING + 1, "every entry arrives");
    assert_eq!(sessions[0]["name"], "sized", "the real session comes first");
    assert_eq!(
        sessions[PADDING]["name"],
        format!("padding-{}", PADDING - 1)
    );
    let whole = SessionMsg::Sessions {
        holder: HolderState::Running,
        list: (0..PADDING)
            .map(|index| SessionSummary {
                id: format!("{index:08x}"),
                name: format!("padding-{index}"),
                shell: "/bin/sh".to_string(),
                start_dir: "/".to_string(),
                created: 0,
                creator: ControllerInfo {
                    id: String::new(),
                    short_id: String::new(),
                    name: String::new(),
                },
                shell_pid: 0,
                attached: 0,
                state: "running".to_string(),
                kind: "terminal".to_string(),
                agent: None,
                command: None,
            })
            .collect(),
        children: Vec::new(),
        more: false,
    };
    assert!(
        matches!(encode(&whole), Err(SessionMsgError::BodyTooLong { .. })),
        "the answer needs more than one message"
    );

    let _ = holder.kill();
    tracked.log_stop(common::fixture_log::End::of_wait(holder.wait()));
}

/// The messages of one hostile Target, in the order of the stream.
type Script = Box<dyn Iterator<Item = SessionMsg> + Send>;

/// The largest part of a split snapshot in these cases.
const PART_BYTES: usize = 60_000;

/// Serve one hostile Target on the IPC socket of a data directory.
///
/// A fake Service takes one attach request. It answers `attached` of
/// pane 3. It then writes each message of the script as one update,
/// until a write fails. After the last message it keeps the connection
/// open, so only the client can end the attach. The answer of the thread
/// is the number of script messages that it wrote.
fn hostile_service(data_dir: &Path, script: Script) -> std::thread::JoinHandle<usize> {
    use std::io::{Read, Write};
    let listener = std::os::unix::net::UnixListener::bind(data_dir.join("lptr.sock"))
        .expect("the fake Service must bind");
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return 0;
        };
        let _ = stream.set_read_timeout(Some(WAIT_BOUND));
        let mut length = [0u8; 4];
        if stream.read_exact(&mut length).is_err() {
            return 0;
        }
        let mut request = vec![0u8; u32::from_be_bytes(length) as usize];
        if stream.read_exact(&mut request).is_err() {
            return 0;
        }
        let frame = |message: &SessionMsg| {
            let body = encode(message).expect("the message must encode");
            lptr_ipc::encode_frame(&ServerMsg::Update { body }).expect("the frame must encode")
        };
        let attached = SessionMsg::Attached {
            session: "0a1b2c3d".to_string(),
            name: "s".to_string(),
            pane: 3,
            client: 1,
        };
        if stream.write_all(&frame(&attached)).is_err() {
            return 0;
        }
        let mut written = 0;
        for message in script {
            if stream.write_all(&frame(&message)).is_err() {
                return written;
            }
            written += 1;
        }
        // The client ends the attach; the read then meets the end.
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest);
        written
    })
}

/// A snapshot of pane 3 of 10 by 5 whose first part holds `data`.
fn small_snapshot(data: Vec<u8>, more: bool) -> SessionMsg {
    SessionMsg::Snapshot {
        pane: 3,
        cols: 10,
        rows: 5,
        cursor: lptr_cap_terminal::session_msg::Cursor { col: 0, row: 0 },
        modes: 0,
        data,
        more,
    }
}

/// The hostile scripts: a name, the script, and whether the client must
/// end with the protocol error.
fn hostile_scripts() -> Vec<(&'static str, Script)> {
    let part = || SessionMsg::SnapshotMore {
        pane: 3,
        data: vec![b'a'; PART_BYTES],
        more: true,
    };
    let output = |pane| SessionMsg::Output {
        pane,
        data: b"x".to_vec(),
    };
    vec![
        (
            "a snapshot without an end",
            Box::new(
                std::iter::once(small_snapshot(vec![b'a'; PART_BYTES], true))
                    .chain(std::iter::repeat_with(part).take(2000)),
            ),
        ),
        (
            "an event inside a split snapshot",
            Box::new(
                vec![
                    small_snapshot(b"a".to_vec(), true),
                    output(3),
                    SessionMsg::SnapshotMore {
                        pane: 3,
                        data: b"b".to_vec(),
                        more: false,
                    },
                ]
                .into_iter(),
            ),
        ),
        (
            "the answer of a fetch that the client never sent",
            Box::new(std::iter::once(SessionMsg::ScrollbackLines {
                id: 9,
                pane: 3,
                data: b"x\n".to_vec(),
                more: false,
            })),
        ),
        (
            "an event of another pane",
            Box::new(std::iter::once(output(4))),
        ),
    ]
}

/// The messages of a Target that keeps the order, ending with a detach.
fn ordered_script() -> Script {
    Box::new(
        vec![
            small_snapshot(b"\x1b[Hfirst ".to_vec(), true),
            SessionMsg::SnapshotMore {
                pane: 3,
                data: b"second".to_vec(),
                more: false,
            },
            SessionMsg::Output {
                pane: 3,
                data: b"ordered-42".to_vec(),
            },
            SessionMsg::Detached {
                reason: "detach".to_string(),
            },
        ]
        .into_iter(),
    )
}

/// Run one control client against a fake Service and wait for its end.
///
/// The standard input stays open, so the client never detaches by
/// itself. The answer is the exit code, the output, and the error output.
fn run_control(data_dir: &Path) -> (Option<i32>, String, String) {
    use std::io::Read;
    let mut command = Command::new(assert_cmd::cargo::cargo_bin("lptr"));
    command.env_remove("RUST_LOG");
    command
        .args(["terminal", "attach", "--control", "p0000000000", "s"])
        .env("LPTR_DATA_DIR", data_dir)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().expect("the lptr binary must start");
    let tracked = common::fixture_log::Tracked::child(&command, &child);
    tracked.log_start();
    let stdin = child.stdin.take();
    let mut stdout = child.stdout.take().expect("the output must be a pipe");
    let mut stderr = child
        .stderr
        .take()
        .expect("the error output must be a pipe");
    let out = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        text
    });
    let err = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stderr.read_to_string(&mut text);
        text
    });
    let mut status = None;
    let ended = wait_until(WAIT_BOUND, || {
        status = child.try_wait().ok().flatten();
        status.is_some()
    });
    if !ended {
        let _ = child.kill();
        status = child.wait().ok();
    }
    if let Some(status) = status {
        tracked.log_stop(common::fixture_log::End::of(status));
    }
    drop(stdin);
    let code = if ended {
        status.and_then(|status| status.code())
    } else {
        None
    };
    (
        code,
        out.join().unwrap_or_default(),
        err.join().unwrap_or_default(),
    )
}

/// A Target answer out of the order of an attach ends the control client
/// with the protocol error.
///
/// A fake Service plays four hostile Targets. One starts a split
/// snapshot of a 10 by 5 pane and never ends it. One sends an event
/// between two parts of a snapshot. One answers a fetch that the client
/// never sent. One sends an event of another pane. Each time the client
/// ends with exit code 1 and the protocol error. It prints no line of the
/// hostile message. The endless snapshot stops at the bound of its pane
/// size, after a few parts. A Target that keeps the order gives its lines
/// and the detach, with exit code 0.
///
/// Falsification: let the control client take a message of the Target
/// without the order check. The endless snapshot then grows without an
/// end, and the client stays attached; the exit assertion goes RED.
#[test]
fn a_hostile_target_ends_the_control_client() {
    for (case, script) in hostile_scripts() {
        let tmp = tempfile::TempDir::new().expect("the data directory must exist");
        let service = hostile_service(tmp.path(), script);
        let (code, stdout, stderr) = run_control(tmp.path());
        let written = service.join().expect("the fake Service must end");
        assert_eq!(code, Some(1), "{case}: exit code; stderr: {stderr}");
        assert!(
            stderr.contains("protocol error"),
            "{case}: the protocol error: {stderr}"
        );
        for kind in ["\"snapshot\"", "\"scrollback_lines\"", "\"output\""] {
            assert!(
                !stdout.contains(kind),
                "{case}: no line of the hostile message: {stdout}"
            );
        }
        assert!(written < 50, "{case}: the client read {written} messages");
    }

    let tmp = tempfile::TempDir::new().expect("the data directory must exist");
    let service = hostile_service(tmp.path(), ordered_script());
    let (code, stdout, stderr) = run_control(tmp.path());
    assert_eq!(service.join().expect("the fake Service must end"), 4);
    assert_eq!(code, Some(0), "an ordered Target; stderr: {stderr}");
    for kind in ["\"snapshot\"", "\"output\"", "\"detached\""] {
        assert!(stdout.contains(kind), "the line {kind}: {stdout}");
    }
    assert!(stdout.contains("ordered-42"), "the output line: {stdout}");
}

/// A Target answer out of the order of an attach ends the interactive
/// client with the protocol error.
///
/// The interactive client sends no fetch. A fake Service plays two
/// hostile Targets: a split snapshot without an end, and a scrollback
/// answer. Each time the client ends with exit code 1 and the protocol
/// error. The endless snapshot stops after a few parts.
///
/// Falsification: let the interactive loop take a message of the Target
/// without the order check. The endless snapshot then grows without an
/// end, and the client stays attached; the exit assertion goes RED.
#[test]
fn a_hostile_target_ends_the_interactive_client() {
    let scripts: Vec<(&str, Script)> = hostile_scripts()
        .into_iter()
        .filter(|(case, _)| case.contains("without an end") || case.contains("fetch"))
        .collect();
    assert_eq!(scripts.len(), 2);
    for (case, script) in scripts {
        let tmp = tempfile::TempDir::new().expect("the data directory must exist");
        let service = hostile_service(tmp.path(), script);
        let mut client = common::pty::PtyClient::spawn(
            tmp.path(),
            &["terminal", "attach", "p0000000000", "s"],
            &[],
            80,
            24,
        );
        let status = client.wait_exit(WAIT_BOUND);
        let text = client.raw_text();
        drop(client);
        let written = service.join().expect("the fake Service must end");
        assert_eq!(
            status.and_then(|status| status.code()),
            Some(1),
            "{case}: exit code; output: {text}"
        );
        assert!(
            text.contains("protocol error"),
            "{case}: the protocol error: {text}"
        );
        assert!(written < 50, "{case}: the client read {written} messages");
    }
}

/// What the fake Service of a fetch flood saw.
#[derive(Debug)]
struct FloodSeen {
    /// The fetches that came before the first answer.
    before_answer: usize,
    /// The fetches that came after the first answer.
    after_answer: usize,
}

/// Serve a Target that answers no fetch until the flood stops.
///
/// The fake Service answers `attached` of pane 3 and counts each fetch of
/// the client. When no fetch came for one and a half seconds, it answers
/// the first fetch once. It then counts the fetches that come in the next
/// two seconds.
fn withholding_service(data_dir: &Path) -> std::thread::JoinHandle<FloodSeen> {
    use std::io::{Read, Write};
    let listener = std::os::unix::net::UnixListener::bind(data_dir.join("lptr.sock"))
        .expect("the fake Service must bind");
    std::thread::spawn(move || {
        let mut seen = FloodSeen {
            before_answer: 0,
            after_answer: 0,
        };
        let Ok((mut stream, _)) = listener.accept() else {
            return seen;
        };
        let read_frame = |stream: &mut std::os::unix::net::UnixStream| -> Option<Vec<u8>> {
            let mut length = [0u8; 4];
            stream.read_exact(&mut length).ok()?;
            let mut payload = vec![0u8; u32::from_be_bytes(length) as usize];
            stream.read_exact(&mut payload).ok()?;
            Some(payload)
        };
        let _ = stream.set_read_timeout(Some(WAIT_BOUND));
        if read_frame(&mut stream).is_none() {
            return seen;
        }
        let frame = |message: &SessionMsg| {
            let body = encode(message).expect("the message must encode");
            lptr_ipc::encode_frame(&ServerMsg::Update { body }).expect("the frame must encode")
        };
        let attached = SessionMsg::Attached {
            session: "0a1b2c3d".to_string(),
            name: "s".to_string(),
            pane: 3,
            client: 1,
        };
        if stream.write_all(&frame(&attached)).is_err() {
            return seen;
        }
        let fetch = |stream: &mut std::os::unix::net::UnixStream| -> Option<u32> {
            let payload = read_frame(stream)?;
            match lptr_ipc::decode_body::<lptr_ipc::ClientMsg>(&payload).ok()? {
                lptr_ipc::ClientMsg::Input { body } => match decode(&body).ok()? {
                    SessionMsg::Scrollback { id, .. } => Some(id),
                    _ => Some(u32::MAX),
                },
                lptr_ipc::ClientMsg::Request { .. } => Some(u32::MAX),
            }
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
        let mut first = None;
        while let Some(id) = fetch(&mut stream) {
            first.get_or_insert(id);
            seen.before_answer += 1;
        }
        let Some(first) = first else {
            return seen;
        };
        let answer = SessionMsg::ScrollbackLines {
            id: first,
            pane: 3,
            data: b"x\n".to_vec(),
            more: false,
        };
        if stream.write_all(&frame(&answer)).is_err() {
            return seen;
        }
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        while fetch(&mut stream).is_some() {
            seen.after_answer += 1;
        }
        seen
    })
}

/// A flood of fetches waits at the bound of open fetches.
///
/// The control client gets 20 fetch requests on its standard input. The
/// Target answers none of them. The client sends the bound of 8 fetches
/// and reads no further request. The Target then answers the first
/// fetch. The client prints that answer and sends one more fetch.
///
/// Falsification: let the loop read requests with no regard to the open
/// fetches. The Target then sees every fetch of the flood, and the bound
/// assertion goes RED.
#[test]
fn a_fetch_flood_waits_at_the_bound() {
    use std::io::{Read, Write};
    let tmp = tempfile::TempDir::new().expect("the data directory must exist");
    let service = withholding_service(tmp.path());
    let mut command = Command::new(assert_cmd::cargo::cargo_bin("lptr"));
    command.env_remove("RUST_LOG");
    command
        .args(["terminal", "attach", "--control", "p0000000000", "s"])
        .env("LPTR_DATA_DIR", tmp.path())
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().expect("the lptr binary must start");
    let tracked = common::fixture_log::Tracked::child(&command, &child);
    tracked.log_start();
    let mut stdin = child.stdin.take().expect("the input must be a pipe");
    let mut stdout = child.stdout.take().expect("the output must be a pipe");
    let out = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = stdout.read_to_string(&mut text);
        text
    });
    let flood: String = (1..=20)
        .map(|id| format!("{{\"type\":\"scrollback\",\"id\":{id},\"start\":0,\"count\":1}}\n"))
        .collect();
    stdin
        .write_all(flood.as_bytes())
        .expect("the flood must reach the client");
    let seen = service.join().expect("the fake Service must end");
    let _ = child.kill();
    let status = child.wait();
    tracked.log_stop(common::fixture_log::End::of_wait(status));
    drop(stdin);
    let printed = out.join().unwrap_or_default();
    assert_eq!(
        seen.before_answer,
        lptr::attach::control::MAX_OPEN_FETCHES,
        "the client stops at the bound: {seen:?}"
    );
    assert_eq!(
        seen.after_answer, 1,
        "one answer lets one fetch go: {seen:?}"
    );
    assert!(
        printed.contains("\"scrollback_lines\""),
        "the answer line: {printed}"
    );
}

/// A capture of every log line of the test process.
#[derive(Clone, Default)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl LogSink {
    /// The whole capture as text.
    fn text(&self) -> String {
        let bytes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// The number of lines of one message that hold every one of some
    /// fields.
    fn count(&self, message: &str, fields: &[&str]) -> usize {
        let head = format!(": {message} ");
        self.text()
            .lines()
            .filter(|line| line.contains(&head) && fields.iter().all(|field| line.contains(field)))
            .count()
    }

    /// Wait until the capture holds a number of lines of one message, and
    /// return the number within the bound.
    async fn wait_count(&self, message: &str, fields: &[&str], count: usize) -> usize {
        let deadline = Instant::now() + WAIT_BOUND;
        loop {
            let seen = self.count(message, fields);
            if seen >= count || Instant::now() >= deadline {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl std::io::Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One hostile Controller on a linked Session of its own.
///
/// The Controller dials the Target with the key of a real Controller. The
/// Target thus admits the Session. The Controller writes the frames of the
/// Session itself, on one terminal stream. It thus sends bodies that the
/// Service of a Controller never sends. It answers each PING, so the
/// Session never closes as silent.
struct HostileController<S> {
    /// The TLS connection to the Target.
    stream: S,
    /// The reader of the frames of the connection.
    frames: FrameReader,
    /// The Session state of this end: the stream table and the credit.
    session: Session,
    /// The ID of the terminal stream.
    id: u32,
}

/// Dial the Target with the key of one Controller, open a terminal
/// stream, and read the answer of the gate.
async fn dial_hostile(
    controller: &Service,
    target: &Service,
) -> HostileController<impl AsyncRead + AsyncWrite + Unpin> {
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
        .open_stream("terminal")
        .expect("the terminal stream must open");
    let open = session
        .mux()
        .build_open_stream(id, "terminal")
        .expect("the open frame must build");
    write_frame(&mut stream, &open)
        .await
        .expect("the open frame must go out");
    let mut hostile = HostileController {
        stream,
        frames: FrameReader::new(),
        session,
        id,
    };
    let answer = tokio::time::timeout(WAIT_BOUND, hostile.next_body())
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
    hostile
}

impl<S: AsyncRead + AsyncWrite + Unpin> HostileController<S> {
    /// Send one body on the terminal stream.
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

    /// Read the next body of the terminal stream.
    ///
    /// The end of the connection gives nothing.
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
                Err(error) => panic!("the Target must send valid frames: {error}"),
            }
        }
    }

    /// Read the next message that is no screen event, within the bound.
    async fn next_msg(&mut self) -> SessionMsg {
        let read = async {
            loop {
                let body = self.next_body().await.expect("the Session must stay open");
                match decode(&body).expect("the message must decode") {
                    SessionMsg::Snapshot { .. }
                    | SessionMsg::SnapshotMore { .. }
                    | SessionMsg::Output { .. } => {}
                    other => return other,
                }
            }
        };
        tokio::time::timeout(WAIT_BOUND, read)
            .await
            .expect("a message must come within the bound")
    }

    /// Report whether the Target ends the connection within the bound.
    ///
    /// The bodies that come before the end are read and dropped.
    async fn closed_within(&mut self, bound: Duration) -> bool {
        let drain = async { while self.next_body().await.is_some() {} };
        tokio::time::timeout(bound, drain).await.is_ok()
    }
}

/// A body of one CBOR map that holds the `type` text alone.
///
/// A message without fields, such as `detach`, has this form. A type that
/// the protocol does not name gives an unknown message.
fn type_only(kind: &str) -> Vec<u8> {
    let len = u8::try_from(kind.len())
        .ok()
        .filter(|len| *len < 24)
        .expect("the type text must be short");
    // A map of one entry. Its key is a text of four bytes.
    let mut body = vec![0xa1, 0x64];
    body.extend_from_slice(b"type");
    // The value: a text of `len` bytes.
    body.push(0x60 | len);
    body.extend_from_slice(kind.as_bytes());
    body
}

/// A hostile Controller cannot name another Controller. An unknown message
/// and a malformed body each close its Session.
///
/// The hostile Controller dials the Target with the key of Controller 0.
/// It sends `session_new` with the `controller` field of Controller 1. The
/// registry of the Target names Controller 0 for the new session. The
/// Controller then sends a message of an unknown type. The connection ends
/// at the Controller. The Target logs the protocol violation of the stream
/// and the close of the Session for that reason. A new Session attaches to
/// the session with the forged field again. It sends an `input` body that
/// lacks its last byte. That Session closes the same way.
///
/// Falsification: drop the `set_controller` call of `relay` in
/// `process/terminal.rs`. The registry then names Controller 1, and its
/// assertion goes RED. Let the relay skip a body of an unknown type. The
/// first close then does not come, and its assertion goes RED. Let the
/// relay skip every other body that fails the decode. The second close
/// then does not come, and its assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forged_controller_field() {
    let sink = LogSink::default();
    let writer = sink.clone();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("lptr_daemon=debug"))
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish()
        .try_init()
        .expect("the case sets the only log capture of its process");

    let fixture = Fixture::start(2).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let real = &fixture.controllers[0];
    let other = &fixture.controllers[1];
    let forged = ControllerInfo {
        id: other.device_id().full(),
        short_id: other.short_id(),
        name: controller_name(1),
    };
    let peer = format!("peer={}", real.short_id());
    let violation = "the owner of the stream reported a protocol violation";
    let closed = "linked session closed";
    let closed_fields = [peer.as_str(), "protocol_violation"];

    // The first Session: a new session with the field of Controller 1.
    let mut hostile = dial_hostile(real, &fixture.target).await;
    let request = SessionMsg::SessionNew {
        name: Some("forged".to_string()),
        cwd: None,
        shell: Some("/bin/sh".to_string()),
        cols: 80,
        rows: 24,
        attach: true,
        controller: Some(forged.clone()),
        kind: None,
        agent: None,
        program: None,
    };
    hostile
        .send(&encode(&request).expect("the request must encode"))
        .await;
    let session = match hostile.next_msg().await {
        SessionMsg::SessionStarted { session, .. } => session,
        other => panic!("the session must start, got {other:?}"),
    };
    let pane = match hostile.next_msg().await {
        SessionMsg::Attached { pane, .. } => pane,
        other => panic!("the attach must follow, got {other:?}"),
    };
    // The relay settles the registry before `session_started` goes out.
    let entry = fixture
        .target
        .daemon()
        .processes()
        .rows(None)
        .into_iter()
        .map(|row| match row {
            ProcessRow::Holder(entry) => entry,
        })
        .find(|entry| entry.id == session)
        .expect("the registry holds the new session");
    assert_eq!(
        (
            entry.controller_id.as_str(),
            entry.controller_short_id.as_str(),
            entry.controller_name.as_str(),
        ),
        (
            real.device_id().full().as_str(),
            real.short_id().as_str(),
            controller_name(0).as_str(),
        ),
        "the registry names the authenticated Controller"
    );
    assert_ne!(entry.controller_id, forged.id, "the forged ID is replaced");

    // An unknown message closes the Session.
    assert_eq!(
        type_only("detach"),
        encode(&SessionMsg::Detach {}).expect("the detach must encode"),
        "the body form is the form of the codec"
    );
    let unknown = type_only("exec_spawn");
    assert!(decode(&unknown).is_err(), "the codec names no such type");
    hostile.send(&unknown).await;
    assert!(
        hostile.closed_within(WAIT_BOUND).await,
        "the Target ends the connection of an unknown message"
    );
    assert_eq!(
        sink.wait_count(closed, &closed_fields, 1).await,
        1,
        "the Target closes the Session as a protocol violation: {}",
        sink.text()
    );
    assert_eq!(
        sink.count(violation, &[peer.as_str()]),
        1,
        "the relay reports the unknown message"
    );

    // The second Session: a malformed body closes it too.
    let mut hostile = dial_hostile(real, &fixture.target).await;
    let request = SessionMsg::SessionAttach {
        session: "forged".to_string(),
        cols: None,
        rows: None,
        control: false,
        controller: Some(forged),
        rejoin: None,
    };
    hostile
        .send(&encode(&request).expect("the request must encode"))
        .await;
    match hostile.next_msg().await {
        SessionMsg::Attached { pane: attached, .. } => assert_eq!(attached, pane),
        other => panic!("the attach must pass, got {other:?}"),
    }
    let mut cut = encode(&SessionMsg::Input {
        pane,
        data: b"cut".to_vec(),
    })
    .expect("the keys must encode");
    cut.pop();
    assert!(decode(&cut).is_err(), "the cut body does not decode");
    hostile.send(&cut).await;
    assert!(
        hostile.closed_within(WAIT_BOUND).await,
        "the Target ends the connection of a malformed body"
    );
    assert_eq!(
        sink.wait_count(closed, &closed_fields, 2).await,
        2,
        "the Target closes the second Session as a protocol violation: {}",
        sink.text()
    );
    assert_eq!(
        sink.count(violation, &[peer.as_str()]),
        2,
        "the relay reports the malformed body"
    );
}

/// Write a pane program that records every byte that it reads.
///
/// The program puts its pty in raw mode without echo. It then writes the
/// ready mark and copies each byte of its input to the record file.
fn recording_shell(dir: &Path, record: &Path, ready: &Path) -> PathBuf {
    let path = dir.join("record-shell");
    let script = format!(
        "#!/bin/sh\n: > '{}'\nstty raw -echo\necho ok > '{}'\nexec cat -u >> '{}'\n",
        record.display(),
        ready.display(),
        record.display()
    );
    std::fs::write(&path, script).expect("the script must be written");
    let mut mode = std::fs::metadata(&path)
        .expect("the script must exist")
        .permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut mode, 0o700);
    std::fs::set_permissions(&path, mode).expect("the script must run");
    path
}

/// Attach one client to a session over the CLI socket of Controller 0.
///
/// The answer is the connection and the pane of the session.
async fn attach_client(
    fixture: &Fixture,
    session: &str,
    control: bool,
) -> (OwnedReadHalf, OwnedWriteHalf, u32) {
    let (mut reader, mut writer) = open_connection(fixture.controllers[0].dir())
        .await
        .expect("the Controller must answer");
    let params = encode_body(&TerminalAttachParams {
        point: fixture.target_prefix(),
        session: session.to_string(),
        cols: None,
        rows: None,
        control,
        network: None,
    })
    .expect("the params must encode");
    send_request(&mut writer, CMD_TERMINAL_ATTACH, &params)
        .await
        .expect("the request must go out");
    let pane = match tokio::time::timeout(WAIT_BOUND, next_event(&mut reader))
        .await
        .expect("the attach must answer within the bound")
    {
        SessionMsg::Attached { pane, .. } => pane,
        other => panic!("the attach must pass, got {other:?}"),
    };
    (reader, writer, pane)
}

/// Keys from a control client get `control_client`, and the pane reads
/// none of them.
///
/// The pane program of session `rec` records every byte that it reads.
/// A test client attaches with `control` set, over the CLI socket of the
/// Controller. It sends `input`. The Service of the Controller carries
/// that body to the Target, so the holder decides. The client gets
/// `error { code: control_client }`. After one second the record holds no
/// byte. An interactive client then sends keys, and the record holds
/// exactly those keys.
///
/// Falsification: drop the `continue` of the control check in
/// `holder/mod.rs`. The holder then writes the keys of a control client
/// to the pty after its error. The error still comes, and the empty
/// record assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn control_client_input_refused() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let work = tempfile::TempDir::new().expect("the work directory must exist");
    let record = work.path().join("record");
    let ready = work.path().join("ready");
    let shell = recording_shell(work.path(), &record, &ready);
    let shell = shell.display().to_string();
    let prefix = fixture.target_prefix();
    let started = fixture
        .controller_run(
            0,
            &[
                "terminal", "new", &prefix, "-d", "--name", "rec", "--shell", &shell,
            ],
        )
        .await;
    assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    assert_eq!(wait_for_text(&ready), "ok", "the pane program reads keys");

    let (mut reader, mut writer, pane) = attach_client(&fixture, "rec", true).await;
    send_msg(
        &mut writer,
        &SessionMsg::Input {
            pane,
            data: b"control-keys".to_vec(),
        },
    )
    .await;
    match tokio::time::timeout(WAIT_BOUND, next_event(&mut reader))
        .await
        .expect("an answer must come within the bound")
    {
        SessionMsg::Error { code, .. } => assert_eq!(code, ERR_CONTROL_CLIENT),
        other => panic!("the keys must be refused, got {other:?}"),
    }
    // The bounded wait: a byte that reached the pty reaches the record.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        std::fs::read(&record).expect("the record must read"),
        b"",
        "the pane receives no byte of the control client"
    );

    let (_interactive_reader, mut interactive, pane) = attach_client(&fixture, "rec", false).await;
    send_msg(
        &mut interactive,
        &SessionMsg::Input {
            pane,
            data: b"interactive-keys".to_vec(),
        },
    )
    .await;
    let expected = b"interactive-keys";
    assert!(
        wait_until(WAIT_BOUND, || std::fs::read(&record)
            .map(|bytes| bytes.len() >= expected.len())
            .unwrap_or(false)),
        "the record takes the keys of an interactive client"
    );
    assert_eq!(
        std::fs::read(&record).expect("the record must read"),
        expected,
        "the record holds the keys of the interactive client alone"
    );
}

/// A start form on the `terminal` stream starts a plain terminal session.
///
/// A raw Controller sends `session_new` with the start form fields: the
/// kind `agent`, the Agent `codex-work`, and the program `/bin/sleep 600`.
/// The relay strips them. The registry row of the new session reads the
/// kind `terminal`, no Agent, and the shell command `/bin/sh`. A peer of
/// the `terminal` stream thus never runs a program of its own. It never
/// hides a session from `terminal list` either.
///
/// Falsification: drop the `strip_start_form` call of the terminal relay
/// in `process/terminal.rs`. The row then reads the kind `agent` and the
/// command `/bin/sleep 600`, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_form_on_the_terminal_stream_is_stripped() {
    use lptr_cap_terminal::session_msg::PaneProgram;
    use lptr_daemon::process::registry::ProcessKind;
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let real = &fixture.controllers[0];
    let mut hostile = dial_hostile(real, &fixture.target).await;
    let request = SessionMsg::SessionNew {
        name: Some("sneaky".to_string()),
        cwd: None,
        shell: Some("/bin/sh".to_string()),
        cols: 80,
        rows: 24,
        attach: false,
        controller: None,
        kind: Some("agent".to_string()),
        agent: Some("codex-work".to_string()),
        program: Some(PaneProgram {
            path: "/bin/sleep".to_string(),
            args: vec!["600".to_string()],
            env: Vec::new(),
        }),
    };
    hostile
        .send(&encode(&request).expect("the request must encode"))
        .await;
    let session = match hostile.next_msg().await {
        SessionMsg::SessionStarted { session, .. } => session,
        other => panic!("the session must start, got {other:?}"),
    };
    // The relay settles the registry before `session_started` goes out.
    let entry = fixture
        .target
        .daemon()
        .processes()
        .rows(None)
        .into_iter()
        .map(|row| match row {
            ProcessRow::Holder(entry) => entry,
        })
        .find(|entry| entry.id == session)
        .expect("the registry holds the new session");
    assert_eq!(
        entry.kind,
        ProcessKind::Terminal,
        "a terminal stream never starts an Agent session"
    );
    assert_eq!(entry.agent, None);
    assert_eq!(entry.command, "/bin/sh", "the pane runs the shell");
}
