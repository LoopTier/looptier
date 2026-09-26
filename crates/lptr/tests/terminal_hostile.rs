//! Hostile-peer tests of the terminal session path.
//!
//! A test Controller sends what the command line never sends: pane sizes
//! outside the limits. The Target must refuse each one itself.

mod common;

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use common::holders::{HolderGuard, wait_until};
use common::services::Fixture;
use lptr::client::{
    ClientError, call_with_params, open_connection, read_server_msg, send_input, send_request,
};
use lptr_cap_terminal::session_msg::{
    ControllerInfo, ERR_SIZE_TOO_LARGE, HolderState, SessionMsg, SessionMsgError, SessionSummary,
    decode, encode,
};
use lptr_ipc::{
    CMD_TERMINAL_ATTACH, CMD_TERMINAL_NEW, ServerMsg, TerminalAttachParams, TerminalNewParams,
    encode_body,
};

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
    command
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
            })
            .collect(),
        more: false,
    };
    assert!(
        matches!(encode(&whole), Err(SessionMsgError::BodyTooLong { .. })),
        "the answer needs more than one message"
    );

    let _ = holder.kill();
    tracked.log_stop(common::fixture_log::End::of_wait(holder.wait()));
}
