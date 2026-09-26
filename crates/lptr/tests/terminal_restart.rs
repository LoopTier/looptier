//! Command-line tests of the session holder across the end of a Service
//! and the end of the holder itself.
//!
//! A guard ends the holder of each case. The Service processes of these
//! cases run without local discovery, so they advertise nothing on the
//! local network.

mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use common::ServiceProcess;
use common::holders::{HolderGuard, alive, holder_pids, send_signal, wait_until};
use common::pty::{PTY_BOUND, PtyClient};
use common::seeded::{Markers, write_trust};
use common::services::{Fixture, Service};
use common::write_identity;
use lptr::client::{open_connection, read_server_msg, send_input, send_request};
use lptr::i18n::Catalog;
use lptr_cap_terminal::session_msg::{ERR_HOLDER_LOST, MAX_DATA_BYTES, SessionMsg, decode, encode};
use lptr_ipc::{CMD_TERMINAL_ATTACH, ServerMsg, TerminalAttachParams, encode_body};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::util::SubscriberInitExt;

/// The bound of every wait of these cases.
const WAIT_BOUND: Duration = Duration::from_secs(20);

/// Read the English catalog.
fn english() -> Catalog {
    Catalog::load(&["en".parse().expect("a valid language tag")])
}

/// A text without its white space, so a line that the screen wrapped
/// still matches.
fn squash(text: &str) -> String {
    text.split_whitespace().collect()
}

/// Write a shell script that counts once in each fifth of a second.
///
/// The script writes the count into `counter`. The holder runs it as the
/// shell of a pane.
fn counting_shell(dir: &Path, counter: &Path) -> PathBuf {
    let path = dir.join("count-shell");
    let script = format!(
        "#!/bin/sh\nn=0\nwhile :; do n=$((n+1)); echo $n > \"{}\"; echo count $n; sleep 0.2; done\n",
        counter.display()
    );
    std::fs::write(&path, script).expect("the script must be written");
    let mut mode = std::fs::metadata(&path)
        .expect("the script must exist")
        .permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut mode, 0o700);
    std::fs::set_permissions(&path, mode).expect("the script must run");
    path
}

/// Read the count that a counting shell wrote last.
fn count(counter: &Path) -> u64 {
    std::fs::read_to_string(counter)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0)
}

/// Wait until the count passes a value.
fn count_passes(counter: &Path, value: u64) -> bool {
    wait_until(WAIT_BOUND, || count(counter) > value)
}

/// A holder that dies gives `holder_lost`, and the next start makes a
/// new holder.
///
/// A client attaches to a session over the whole path. The path holds the
/// CLI socket of the Controller, the Session, the Target relay, and the
/// holder. A `terminal attach` client on a pty attaches too. The holder
/// then dies by SIGKILL. The first client gets the error `holder_lost` as
/// the final reply. The attach client prints the `holder_lost` line and
/// exits with code 1. A list then shows no session. The next `terminal
/// new -d` starts a new holder with another process ID.
///
/// Falsification: in `relay` of `process/terminal.rs`, drop the
/// `holder_lost` error at the end of the holder connection. The client
/// then gets the lost Session, and the code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn holder_death_is_reported() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let prefix = fixture.target_prefix();
    let started = fixture
        .controller_run(0, &["terminal", "new", &prefix, "-d", "--name", "keep"])
        .await;
    assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    let first_holder = holder_pids(fixture.target.dir());
    assert_eq!(first_holder.len(), 1, "one holder runs");

    let (mut reader, mut writer) = open_connection(fixture.controllers[0].dir())
        .await
        .expect("the Controller must answer");
    let params = encode_body(&TerminalAttachParams {
        point: prefix.clone(),
        session: "keep".to_string(),
        cols: None,
        rows: None,
        control: false,
    })
    .expect("the params must encode");
    send_request(&mut writer, CMD_TERMINAL_ATTACH, &params)
        .await
        .expect("the request must go out");
    match read_server_msg(&mut reader)
        .await
        .expect("an answer must come")
    {
        ServerMsg::Update { body } => match decode(&body) {
            Ok(SessionMsg::Attached { name, .. }) => assert_eq!(name, "keep"),
            other => panic!("the attach must pass, got {other:?}"),
        },
        other => panic!("the attach must pass, got {other:?}"),
    }

    let mut attached = PtyClient::spawn(
        fixture.controllers[0].dir(),
        &["terminal", "attach", &prefix, "keep"],
        &[],
        80,
        24,
    );
    attached.type_bytes(b"echo joined-$((6*7))\r");
    assert!(
        attached.wait_text("joined-42", PTY_BOUND),
        "the attach client joins"
    );

    send_signal(first_holder[0], libc::SIGKILL);
    let status = attached
        .wait_exit(PTY_BOUND)
        .expect("the attach client must end");
    assert_eq!(
        status.code(),
        Some(1),
        "a lost holder gives the exit code 1"
    );
    assert!(
        squash(&attached.screen_text()).contains(&squash(&english().get("error-holder-lost"))),
        "the attach client prints the holder_lost line: {}",
        attached.screen_text()
    );
    // The first client skips the events of the pane up to its final reply.
    let last = loop {
        match read_server_msg(&mut reader)
            .await
            .expect("an answer must come")
        {
            ServerMsg::Update { .. } => continue,
            other => break other,
        }
    };
    match last {
        ServerMsg::Final {
            ok: false,
            error: Some(error),
            ..
        } => {
            assert_eq!(error.code, ERR_HOLDER_LOST);
            assert_eq!(error.key, "error-holder-lost");
        }
        other => panic!("the client must get holder_lost, got {other:?}"),
    }
    assert!(
        wait_until(WAIT_BOUND, || !alive(first_holder[0])),
        "the holder is gone"
    );

    let list = fixture
        .controller_run(0, &["terminal", "list", &prefix])
        .await;
    assert_eq!(list.code, 0, "the list must pass: {}", list.stderr);
    assert_eq!(
        list.stdout_text().trim(),
        english().get("msg-terminal-list-empty"),
        "no session remains"
    );

    let restarted = fixture
        .controller_run(0, &["terminal", "new", &prefix, "-d"])
        .await;
    assert_eq!(
        restarted.code, 0,
        "a new start must pass: {}",
        restarted.stderr
    );
    let second_holder = holder_pids(fixture.target.dir());
    assert_eq!(second_holder.len(), 1, "one new holder runs");
    assert_ne!(second_holder, first_holder, "the holder is new");
}

/// Read the updates of an attach until the output shows a text.
async fn read_output_until(reader: &mut tokio::net::unix::OwnedReadHalf, text: &str) {
    let mut seen = Vec::new();
    while !String::from_utf8_lossy(&seen).contains(text) {
        match read_server_msg(reader).await.expect("an answer must come") {
            ServerMsg::Update { body } => {
                if let Ok(SessionMsg::Output { data, .. }) = decode(&body) {
                    seen.extend_from_slice(&data);
                }
            }
            other => panic!("the output must show {text}, got {other:?}"),
        }
    }
}

/// A holder that dies under a paste gives `holder_lost` within two
/// seconds.
///
/// A client attaches over the whole path. The path holds the CLI socket
/// of the Controller, the Session, the Target relay, and the holder. The
/// shell puts the pty in raw mode and runs `sleep`, so nothing reads the
/// keys. The client sends keys until the Controller takes no more. Every
/// part of the way then waits. The Target relay waits in its write to the
/// holder. The relay of the Controller waits for credit. The client reads
/// nothing in that time. The holder then dies by SIGKILL. Within two seconds the
/// client gets the error `holder_lost` as the final reply.
///
/// Falsification: let the relay of the Controller answer `session_lost`
/// at once after a failed send. The `holder_lost` message then stays
/// unread, and the code assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn holder_death_under_a_paste_is_reported() {
    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    let prefix = fixture.target_prefix();
    let started = fixture
        .controller_run(0, &["terminal", "new", &prefix, "-d", "--name", "stuck"])
        .await;
    assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    let holder = holder_pids(fixture.target.dir());
    assert_eq!(holder.len(), 1, "one holder runs");

    let (mut reader, mut writer) = open_connection(fixture.controllers[0].dir())
        .await
        .expect("the Controller must answer");
    let params = encode_body(&TerminalAttachParams {
        point: prefix.clone(),
        session: "stuck".to_string(),
        cols: None,
        rows: None,
        control: false,
    })
    .expect("the params must encode");
    send_request(&mut writer, CMD_TERMINAL_ATTACH, &params)
        .await
        .expect("the request must go out");
    // The flow takes keys only after `attached`.
    match read_server_msg(&mut reader)
        .await
        .expect("an answer must come")
    {
        ServerMsg::Update { body } => match decode(&body) {
            Ok(SessionMsg::Attached { name, .. }) => assert_eq!(name, "stuck"),
            other => panic!("the attach must pass, got {other:?}"),
        },
        other => panic!("the attach must pass, got {other:?}"),
    }
    let stuck = encode(&SessionMsg::Input {
        pane: 1,
        data: b"stty raw -echo; printf 'stuck-%d' $((6*7)); exec sleep 1000\r".to_vec(),
    })
    .expect("the keys must encode");
    send_input(&mut writer, stuck)
        .await
        .expect("the keys must go out");
    read_output_until(&mut reader, "stuck-42").await;

    let part = encode(&SessionMsg::Input {
        pane: 1,
        data: vec![b'p'; MAX_DATA_BYTES],
    })
    .expect("the keys must encode");
    let mut full = false;
    for _ in 0..1024 {
        match tokio::time::timeout(
            Duration::from_millis(500),
            send_input(&mut writer, part.clone()),
        )
        .await
        {
            Ok(sent) => sent.expect("the connection must stay open"),
            Err(_) => {
                full = true;
                break;
            }
        }
    }
    assert!(full, "the paste must fill the way to the pane");

    send_signal(holder[0], libc::SIGKILL);
    let last = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match read_server_msg(&mut reader).await {
                Ok(ServerMsg::Update { .. }) => continue,
                other => break other,
            }
        }
    })
    .await
    .expect("the final reply must come within two seconds");
    match last {
        Ok(ServerMsg::Final {
            ok: false,
            error: Some(error),
            ..
        }) => {
            assert_eq!(error.code, ERR_HOLDER_LOST);
            assert_eq!(error.key, "error-holder-lost");
        }
        other => panic!("the client must get holder_lost, got {other:?}"),
    }
}

/// The log lines of the Services inside the test process.
#[derive(Clone, Default)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl LogSink {
    /// The captured log as text.
    fn text(&self) -> String {
        let bytes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl Write for LogSink {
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

/// A holder of another protocol range makes the list ask for a restart.
///
/// A test build of the holder offers the range 2 to 2. It runs for the
/// data directory of the Target. The Service offers 1 to 1, so the
/// ranges do not meet. `terminal list` prints the `needs_restart` line
/// and exits with code 0. `terminal new -d` prints the `holder_version`
/// line and exits with code 1. The holder runs on, and the Service starts
/// no second one.
///
/// Falsification: in `answer_without_holder` of `process/terminal.rs`,
/// map a version refusal to the absent holder. The list then prints the
/// line of no session, and its assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn range_mismatch_needs_restart() {
    let fixture = Fixture::start(1).await;
    let data_dir = fixture.target.dir().to_path_buf();
    let _guard = HolderGuard {
        data_dir: data_dir.clone(),
    };
    let mut command = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"));
    command
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("holder")
        .env(lptr_cap_terminal::holder::PROTOCOL_RANGE_VAR, "2-2")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    let mut holder = command.spawn().expect("the holder must start");
    let tracked = common::fixture_log::Tracked::child(&command, &holder);
    tracked.log_start();
    let socket = lptr_cap_terminal::holder::socket::socket_path(&data_dir);
    assert!(
        wait_until(WAIT_BOUND, || socket.exists()),
        "the holder must bind its socket"
    );
    let prefix = fixture.target_prefix();
    let list = fixture
        .controller_run(0, &["terminal", "list", &prefix])
        .await;
    assert_eq!(list.code, 0, "the list passes: {}", list.stderr);
    assert_eq!(
        list.stdout_text().trim(),
        english().get("msg-terminal-holder-needs-restart"),
        "the list asks for a restart"
    );
    let started = fixture
        .controller_run(0, &["terminal", "new", &prefix, "-d"])
        .await;
    assert_eq!(started.code, 1, "a start fails with code 1");
    assert!(
        squash(&started.stderr).contains(&squash(&english().get("error-holder-version"))),
        "the start prints the holder_version line: {}",
        started.stderr
    );
    let pid = i32::try_from(holder.id()).expect("the process ID must fit");
    assert_eq!(
        holder_pids(&data_dir),
        vec![pid],
        "the holder runs on, and no second one starts"
    );
    let _ = holder.kill();
    tracked.log_stop(common::fixture_log::End::of_wait(holder.wait()));
}

/// A holder that cannot start gives `holder_unavailable`.
///
/// The Target starts `/usr/bin/false` in place of the holder binary. That
/// process exits at once, so no holder answers. `terminal new -d` then
/// prints the `holder_unavailable` line and exits with code 1. One warn
/// line of the Target names the cause: the exit of the started process.
/// No holder runs after the attempt.
///
/// Every task of the Services runs on the thread of the test. The log
/// capture of that thread thus holds the lines of the Target.
///
/// Falsification: in `answer_without_holder` of `process/terminal.rs`,
/// answer `holder_lost` for a failed start again. The stderr assertion
/// then goes RED.
#[tokio::test]
async fn holder_start_failure() {
    let sink = LogSink::default();
    let writer = sink.clone();
    let _log = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("warn"))
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .finish()
        .set_default();

    let fixture = Fixture::start(1).await;
    let _guard = HolderGuard {
        data_dir: fixture.target.dir().to_path_buf(),
    };
    fixture
        .target
        .daemon()
        .terminal()
        .set_holder_exe(PathBuf::from("/usr/bin/false"));
    let prefix = fixture.target_prefix();
    let started = fixture
        .controller_run(0, &["terminal", "new", &prefix, "-d"])
        .await;
    assert_eq!(started.code, 1, "a failed start gives the exit code 1");
    assert!(
        squash(&started.stderr).contains(&squash(&english().get("error-holder-unavailable"))),
        "the command prints the holder_unavailable line: {}",
        started.stderr
    );
    assert!(started.stdout.is_empty(), "the command prints no name");

    let log = sink.text();
    let lines: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("session holder unavailable"))
        .collect();
    assert_eq!(lines.len(), 1, "one warn line: {log}");
    assert!(
        lines[0].contains("WARN"),
        "the line is a warning: {}",
        lines[0]
    );
    assert!(
        lines[0].contains("exit status: 1"),
        "the line names the exit of the started process: {}",
        lines[0]
    );
    assert!(
        holder_pids(fixture.target.dir()).is_empty(),
        "no holder runs"
    );
}

/// A terminal session survives a stop and a start of the Service.
///
/// The Target runs as its own `lptr service run` process. A session runs
/// a shell that counts, and a client is attached. SIGINT stops the
/// Service. The client reports the lost Session and exits with code 1.
/// The holder keeps its process ID and the shell keeps counting. After
/// the new start of the Service, a list shows the session again within 5
/// seconds. A new attach within 5 seconds shows the counter with no gap.
///
/// Falsification: set `kill_on_drop(true)` on the holder start in
/// `client::start`. The stop of the Service then drops the child handle
/// and kills the holder with its shell. The count assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_survives_service_restart() {
    let mut controller = Service::start();
    controller.serve_ipc();
    let target_dir = tempfile::TempDir::new().expect("the data directory must exist");
    let _guard = HolderGuard {
        data_dir: target_dir.path().to_path_buf(),
    };
    write_identity(target_dir.path());
    write_trust(
        target_dir.path(),
        &[(
            controller.dir(),
            Markers {
                grant: Some(1_789_000_000),
                link: None,
            },
        )],
    );
    let mut target = ServiceProcess::builder(target_dir.path())
        .without_local_discovery()
        .start();
    controller.seed_peer_process(target_dir.path(), "target", target.port);
    let (target_id, _) = common::seeded::identity_id(target_dir.path());
    let prefix = target_id[..12].to_string();

    let work = tempfile::TempDir::new().expect("the work directory must exist");
    let counter = work.path().join("count");
    let shell = counting_shell(work.path(), &counter);
    let shell_text = shell.display().to_string();
    let started = run(
        &controller,
        &[
            "terminal",
            "new",
            &prefix,
            "-d",
            "--name",
            "count",
            "--shell",
            &shell_text,
        ],
    )
    .await;
    assert_eq!(
        started.status.code(),
        Some(0),
        "the start must pass: {}",
        text(&started.stderr)
    );
    assert!(count_passes(&counter, 0), "the shell counts");
    let holder = holder_pids(target_dir.path());
    assert_eq!(holder.len(), 1, "one holder runs");
    let mut attached = PtyClient::spawn(
        controller.dir(),
        &["terminal", "attach", &prefix, "count"],
        &[],
        80,
        24,
    );
    assert!(
        attached.wait_text("count ", PTY_BOUND),
        "the client shows the counter"
    );

    // The stop of the Service: SIGINT, as Ctrl-C sends it.
    send_signal(target.pid(), libc::SIGINT);
    assert!(
        target.wait(WAIT_BOUND).is_some(),
        "the Service must stop on SIGINT"
    );
    let status = attached.wait_exit(PTY_BOUND).expect("the client must end");
    assert_eq!(
        status.code(),
        Some(1),
        "a lost Session gives the exit code 1"
    );
    assert!(
        squash(&attached.screen_text()).contains(&squash(&english().get("error-session-lost"))),
        "the client reports the lost Session: {}",
        attached.screen_text()
    );
    let at_stop = count(&counter);
    assert!(count_passes(&counter, at_stop + 2), "the shell counts on");
    assert_eq!(holder_pids(target_dir.path()), holder, "the holder runs on");

    let target_again = ServiceProcess::builder(target_dir.path())
        .without_local_discovery()
        .start();
    controller.seed_peer_process(target_dir.path(), "target", target_again.port);
    let back = Instant::now();
    let mut shown = false;
    while back.elapsed() < Duration::from_secs(5) {
        let listed = run(&controller, &["terminal", "list", &prefix, "--json"]).await;
        if listed.status.code() == Some(0) {
            let list: serde_json::Value =
                serde_json::from_slice(&listed.stdout).expect("the list must be JSON");
            let names: Vec<&str> = list["sessions"]
                .as_array()
                .map(|sessions| {
                    sessions
                        .iter()
                        .filter_map(|session| session["name"].as_str())
                        .collect()
                })
                .unwrap_or_default();
            if names == ["count"] {
                assert_eq!(list["sessions"][0]["shell"], shell_text.as_str());
                shown = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(shown, "the list shows the session within 5 seconds");
    let mut again = PtyClient::spawn(
        controller.dir(),
        &["terminal", "attach", &prefix, "count"],
        &[],
        80,
        24,
    );
    let counts = |state: &lptr_grid::testing::State| -> Vec<u64> {
        (0..state.rows)
            .filter_map(|row| state.text(row).strip_prefix("count ")?.trim().parse().ok())
            .collect()
    };
    assert!(
        again.wait_screen(PTY_BOUND, |state| counts(state).len() >= 20),
        "the new attach shows the counter: {}",
        again.screen_text()
    );
    assert!(
        back.elapsed() < Duration::from_secs(5),
        "the attach within 5 seconds"
    );
    let shown_counts = counts(&again.state());
    assert!(
        shown_counts.windows(2).all(|two| two[1] == two[0] + 1),
        "the counter has no gap: {shown_counts:?}"
    );
    assert!(
        shown_counts.last().copied().unwrap_or(0) > at_stop,
        "the counter went on across the stop"
    );
    again.type_bytes(b"\x1cd");
    assert_eq!(again.wait_exit(PTY_BOUND).and_then(|s| s.code()), Some(0));
    assert_eq!(
        holder_pids(target_dir.path()),
        holder,
        "the holder PID stays"
    );
    let now = count(&counter);
    assert!(count_passes(&counter, now), "the shell still counts");
    drop(target_again);
}

/// Run one `lptr` command against the data directory of a service.
async fn run(service: &Service, arguments: &[&str]) -> std::process::Output {
    let mut command = Fixture::command(service.dir(), "C");
    command.args(arguments);
    let child = command.spawn().expect("the lptr binary must start");
    tokio::time::timeout(
        common::services::CLI_BOUND,
        tokio::task::spawn_blocking(move || child.wait_with_output()),
    )
    .await
    .expect("the command must end inside the bound")
    .expect("the reader task must not panic")
    .expect("the output must arrive")
}

/// The text of one output stream.
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
