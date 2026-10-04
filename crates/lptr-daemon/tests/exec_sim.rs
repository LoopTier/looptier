//! Simulation tests of one command on a gated stream.
//!
//! The Target is a real Service with its stream gate, its provider
//! registry, and its process registry. Its session holder runs in this
//! process, and each command is an exec child of that holder without a
//! session. The Controller end is a raw peer that the case drives frame
//! by frame with the messages of the session protocol. No real network
//! takes part, and every command is a real child process of the test.

mod common;

use common::exec::{ExecFixture, STEP, TERMINAL};
use lptr_cap_terminal::session_msg::{FD_STDERR, FD_STDOUT, SessionMsg};
use lptr_secure::mux::MuxEvent;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing_subscriber::EnvFilter;

/// The room that a case gives the scheduler of the host.
///
/// A bound of this feature is a bound of the Service. A case reads it
/// from the outside, so it adds this room and no more.
const MARGIN: Duration = Duration::from_millis(300);

/// The bound of a command that ends on the first signal.
///
/// The revoke ends such a command, reads its last message, and closes
/// the Session inside this bound.
const FIRST_SIGNAL_BOUND: Duration = Duration::from_secs(5);

/// The bound of a command that needs the second signal.
///
/// The second signal comes at the end of the grace. The last message
/// of the command and the close of the Session follow inside this
/// bound.
const SECOND_SIGNAL_BOUND: Duration = Duration::from_secs(6);

/// A log sink that keeps every byte of the captured log.
#[derive(Clone)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl LogSink {
    /// Return an empty sink.
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Vec::new())))
    }

    /// Return the whole captured log as one text.
    fn text(&self) -> String {
        let bytes = self
            .0
            .lock()
            .unwrap_or_else(|held| held.into_inner())
            .clone();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut out = self.0.lock().unwrap_or_else(|held| held.into_inner());
        out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One command carries both outputs and its exit code.
///
/// The Controller reads the identifier of the process. It reads the
/// bytes of each descriptor in order. It reads the exit code of the
/// command. The registry of the Target holds no entry after the exit.
///
/// Falsification: let the error reader of `job::run`
/// (`lptr-cap-terminal/src/holder/job.rs`) mark its blocks as the
/// standard output. The error output then stays empty and the case goes
/// RED.
#[tokio::test]
async fn exec_streams_stdout_and_stderr_in_order() {
    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    fixture
        .start_command(
            stream_id,
            "echo one; echo two; echo first 1>&2; echo second 1>&2; exit 3",
        )
        .await;

    let result = fixture.read_exec(stream_id).await;
    assert!(
        result.id.is_some_and(|id| id.len() == 8),
        "the Target names the process of the command"
    );
    assert_eq!(
        result.stdout, b"one\ntwo\n",
        "the standard output keeps its own order"
    );
    assert_eq!(
        result.stderr, b"first\nsecond\n",
        "the error output keeps its own order"
    );
    assert_eq!(result.code, Some(3), "the exit code of the command crosses");
    assert_eq!(
        result.signal, None,
        "a command that ends alone has no signal"
    );
    assert!(
        fixture.registry_empty_within(STEP).await,
        "the entry must leave the registry after the status"
    );
}

/// Two commands of one Controller run on two streams.
///
/// Each stream carries its own identifier, its own output, and its own
/// exit code. The second command ends first, so its answers come first.
///
/// Falsification: let the session task give every admitted stream the
/// same handle. The two answers then meet on one stream and the case
/// goes RED.
#[tokio::test]
async fn two_execs_run_on_two_streams() {
    let mut fixture = ExecFixture::start().await;
    let slow = fixture.open_exec().await;
    let quick = fixture.open_exec().await;
    assert_ne!(slow, quick, "the two commands take two streams");

    fixture.start_command(slow, "sleep 3; echo a; exit 1").await;
    fixture
        .start_command(quick, "sleep 1; echo b; exit 2")
        .await;

    assert!(
        fixture.wait_for_processes(2).await,
        "the registry must hold one entry per command"
    );

    let quick_result = fixture.read_exec(quick).await;
    assert_eq!(
        quick_result.stdout, b"b\n",
        "the quick command answers first"
    );
    assert_eq!(quick_result.code, Some(2), "each command keeps its code");

    let slow_result = fixture.read_exec(slow).await;
    assert_eq!(
        slow_result.stdout, b"a\n",
        "the slow command keeps its own output"
    );
    assert_eq!(slow_result.code, Some(1), "each command keeps its code");
    assert_ne!(
        quick_result.id, slow_result.id,
        "each command keeps its own registry identifier"
    );
    assert!(
        fixture.registry_empty_within(STEP).await,
        "both entries must leave the registry"
    );
}

/// Every byte of a binary output crosses unchanged.
///
/// The command writes every byte value. The Controller compares the
/// bytes with the reference.
///
/// The case writes the reference into a file. The command is one
/// `cat` of that path in single quotes. The Target runs the login
/// shell of the user, and the shells differ in their escape rules.
/// Single quotes hold the same meaning in every such shell, so each
/// one gives the same bytes.
///
/// Falsification: in `read_blocks` of the holder job
/// (`lptr-cap-terminal/src/holder/job.rs`), map each 0x0d byte of
/// `buffer[..read]` to 0x0a. The case then fails at the first carriage
/// return, with "every byte must cross unchanged".
#[tokio::test]
async fn binary_bytes_unchanged() {
    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    // The reference holds 64 KiB of every byte value, in order.
    let mut reference = Vec::new();
    for _ in 0..256 {
        reference.extend(0u8..=255);
    }
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let source = dir.path().join("bytes.bin");
    std::fs::write(&source, &reference).expect("the reference file must be written");
    // The child of the fixture reads the file as the same user.
    assert!(
        std::fs::read(&source).is_ok_and(|bytes| bytes == reference),
        "the case must read the file back"
    );
    // The single quotes cover a space and every other special
    // character of the shell. An embedded single quote leaves the
    // quotes, takes a backslash, and enters them again.
    let quoted = format!("'{}'", source.display().to_string().replace('\'', "'\\''"));
    fixture
        .start_command(stream_id, &format!("cat {quoted}"))
        .await;

    let result = fixture.read_exec(stream_id).await;
    assert_eq!(result.code, Some(0), "the command must end with zero");
    assert_eq!(
        result.stdout.len(),
        reference.len(),
        "the byte count must match"
    );
    assert_eq!(result.stdout, reference, "every byte must cross unchanged");
    assert_eq!(
        result.stdout.iter().filter(|byte| **byte == 0x0a).count(),
        256,
        "every line feed must cross"
    );
    assert_eq!(
        result.stdout.iter().filter(|byte| **byte == 0x0d).count(),
        256,
        "every carriage return must cross"
    );
}

/// One exec crosses a key update of the channel.
///
/// The Session refreshes its traffic keys under the output of the
/// command. Every byte still arrives, and the exit code follows.
///
/// Falsification: let `update_traffic_keys` (`src/lib.rs`) skip the
/// refresh. The log assertion then finds no key update and the case
/// goes RED.
#[tokio::test]
async fn exec_crosses_key_update() {
    let sink = LogSink::new();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("debug"))
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);

    // The volume trigger of this Session is one block of output.
    let mut fixture =
        ExecFixture::start_with_policy(Some((32 * 1024, lptr_secure::TIME_TRIGGER))).await;
    let stream_id = fixture.open_exec().await;
    fixture
        .start_command(stream_id, "head -c 1048576 /dev/zero; exit 7")
        .await;

    let result = fixture.read_exec(stream_id).await;
    assert_eq!(
        result.stdout.len(),
        1_048_576,
        "every byte of the command must arrive"
    );
    assert!(
        result.stdout.iter().all(|byte| *byte == 0),
        "the bytes must cross unchanged"
    );
    assert_eq!(result.code, Some(7), "the exit code follows the output");

    drop(guard);
    let log = sink.text();
    assert!(
        log.contains("key update sent"),
        "the Session must refresh its keys under the output: {log}"
    );
}

/// A message before the start message closes the Session.
///
/// The Target answers nothing, starts no process, and closes the whole
/// Session of that Controller.
///
/// Falsification: let `TerminalService::serve`
/// (`src/process/terminal.rs`) close a stream with a first message that
/// is no request, without the violation. The Session then stays open
/// and the case goes RED.
#[tokio::test]
async fn exec_before_start_closes_session() {
    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    fixture
        .send(
            stream_id,
            &SessionMsg::ExecOutput {
                fd: FD_STDOUT,
                data: b"from the controller".to_vec(),
            },
        )
        .await;

    assert!(
        fixture.session_ended().await,
        "a message before the start must close the Session"
    );
    assert_eq!(
        fixture.daemon.processes().row_count(),
        0,
        "the Target must start no process"
    );
}

/// A second start message closes the Session.
///
/// The process of the first command ends with that Session, and the
/// registry keeps no entry.
///
/// Falsification: let `Flow::admits` (`src/process/terminal.rs`) admit
/// a second `exec_start` of an exec flow. The Session then stays open
/// and the case goes RED.
#[tokio::test]
async fn second_exec_start_closes_session() {
    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    fixture.start_command(stream_id, "sleep 30").await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );

    fixture.start_command(stream_id, "id").await;
    assert!(
        fixture.session_ended().await,
        "a second start must close the Session"
    );
    assert!(
        fixture.registry_empty_within(STEP).await,
        "the entry must leave the registry within the grace"
    );
}

/// The log of one exec holds no word of the command and no output.
///
/// The Target writes one line at the start and one at the end. The
/// start line holds the peer, the process, and the byte length, and no
/// other field. The end line holds the exit status. No line holds a word
/// of the command, and no line holds one byte of the output.
///
/// A second command starts with a secret assignment, `TOKEN=<marker>`.
/// Its first word also holds an escape sequence and a direction
/// override. No line holds a part of that word.
///
/// Falsification: put the first word of the command back in the start
/// line (`log_exec_start` in `src/process/terminal.rs`). The field
/// assertion and the secret assertion then go RED.
#[tokio::test]
async fn exec_log_lines_redacted() {
    let sink = LogSink::new();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("debug"))
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);

    let mut fixture = ExecFixture::start().await;
    let peer_short = fixture.peer_id().short();
    let stream_id = fixture.open_exec().await;
    let command = "echo MARKER-7f3a";
    fixture.start_command(stream_id, command).await;
    let result = fixture.read_exec(stream_id).await;
    assert_eq!(result.stdout, b"MARKER-7f3a\n", "the command must run");
    let process = result
        .id
        .clone()
        .expect("the Controller must read the registry identifier");

    drop(guard);
    let log = sink.text();
    assert_eq!(
        log.matches("exec start").count(),
        1,
        "one command writes one start line: {log}"
    );
    assert_eq!(
        log.matches("exec end").count(),
        1,
        "one command writes one end line: {log}"
    );
    assert!(
        !log.contains("MARKER-7f3a") && !log.contains("echo"),
        "no line holds a word of the command or the output: {log}"
    );
    let start = line_of(&log, "exec start");
    assert!(
        start.ends_with(&format!(
            "exec start peer={peer_short} process={process} bytes={}",
            command.len()
        )),
        "the start line holds the peer, the process, and the length alone: {start}"
    );
    let end = line_of(&log, "exec end");
    assert!(
        end.ends_with(&format!(
            "exec end peer={peer_short} process={process} status=code 0"
        )),
        "the end line holds the peer, the process, and the status alone: {end}"
    );

    // A secret as the first word. The word also holds an escape
    // sequence, a direction override, and a long tail.
    let secret = format!("TOKEN=SECRET-8b2c\u{1b}[31m\u{202e}{}", "z".repeat(300));
    let hostile_command = format!("{secret} true");
    let sink2 = LogSink::new();
    let writer2 = sink2.clone();
    let subscriber2 = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("debug"))
        .with_writer(move || writer2.clone())
        .with_ansi(false)
        .finish();
    let guard2 = tracing::subscriber::set_default(subscriber2);
    let stream_id = fixture.open_exec().await;
    fixture.start_command(stream_id, &hostile_command).await;
    let hostile = fixture.read_exec(stream_id).await;
    drop(guard2);
    assert_eq!(hostile.code, Some(0), "the command must run");
    let process = hostile
        .id
        .clone()
        .expect("the Controller must read the registry identifier");

    let log = sink2.text();
    let start = line_of(&log, "exec start");
    assert!(
        start.ends_with(&format!(
            "exec start peer={peer_short} process={process} bytes={}",
            hostile_command.len()
        )),
        "the start line holds the peer, the process, and the length alone: {start}"
    );
    for part in ["TOKEN", "SECRET-8b2c", "zzzz"] {
        assert!(!log.contains(part), "no line holds {part}: {log}");
    }
    assert!(!log.contains('\u{1b}'), "no escape reaches the log: {log}");
    assert!(
        !log.contains('\u{202e}'),
        "no override reaches the log: {log}"
    );
}

/// The one line of a log that holds a message.
fn line_of<'a>(log: &'a str, message: &str) -> &'a str {
    log.lines()
        .find(|line| line.contains(message))
        .unwrap_or_else(|| panic!("the Target must write the {message} line: {log}"))
}

/// The stream close ends the process group of the command.
///
/// The Controller closes its stream. The Target signals the group,
/// waits for the status, and drops the entry.
///
/// The case reads the process of the operating system, not the entry
/// alone. The registry holds an entry, and the group holds a process.
///
/// Falsification: let `watch_controller` of the holder job
/// (`lptr-cap-terminal/src/holder/job.rs`) keep the child at the end of
/// its connection. The group then runs on and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_close_ends_group_within_five_seconds() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("group.pid");

    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    fixture
        .start_command(
            stream_id,
            &format!("echo $$ > {}; exec sleep 600", pid_file.display()),
        )
        .await;
    let leader = wait_for_pid(&pid_file).await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );
    assert!(process_lives(leader), "the command must run");

    let frame = fixture
        .session
        .mux()
        .build_close_stream(stream_id)
        .expect("the close frame must build");
    fixture.session.mux_mut().close_stream(stream_id);
    lptr_secure::session::write_frame(&mut fixture.stream, &frame)
        .await
        .expect("the close must reach the Target");

    let gone = process_gone_within(leader, Duration::from_secs(5)).await;
    let entry_gone = fixture.registry_empty_within(Duration::from_secs(5)).await;
    end_process(leader);
    assert!(gone, "the group must end within five seconds");
    assert!(
        entry_gone,
        "the entry must leave the registry within five seconds"
    );
}

/// The drop of the Session ends the group of every command.
///
/// The Session of the Controller goes. The Target ends the process
/// group of each command of that Controller. The Controller then reads
/// the end of its connection.
///
/// Falsification: let `watch_controller` of the holder job
/// (`lptr-cap-terminal/src/holder/job.rs`) keep the child at the end of
/// its connection. The relay of the lost Session closes that
/// connection, the group runs on, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn session_drop_ends_group_and_reports_loss() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("group.pid");

    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    fixture
        .start_command(
            stream_id,
            &format!("echo $$ > {}; exec sleep 600", pid_file.display()),
        )
        .await;
    let leader = wait_for_pid(&pid_file).await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );

    // The Session of the Controller goes from the table of the Target.
    {
        let mut table = fixture
            .daemon
            .sessions()
            .lock()
            .expect("the table lock must hold");
        *table =
            lptr_secure::session::SessionTable::new(fixture.daemon.identity().device_id().clone());
    }

    let gone = process_gone_within(leader, Duration::from_secs(5)).await;
    let entry_gone = fixture.registry_empty_within(Duration::from_secs(5)).await;
    end_process(leader);
    assert!(gone, "the group must end within five seconds");
    assert!(entry_gone, "the entry must leave the registry");
    assert!(
        fixture.session_ended().await,
        "the Session of the Controller must be gone"
    );
    // The Controller reads the end of its connection. The last frames
    // of the command can still stand before that end.
    let deadline = std::time::Instant::now() + STEP;
    let mut lost = false;
    while std::time::Instant::now() < deadline {
        let read =
            tokio::time::timeout(STEP, lptr_secure::session::read_frame(&mut fixture.stream)).await;
        if !matches!(read, Ok(Ok(_))) {
            lost = true;
            break;
        }
    }
    assert!(lost, "the Controller must read the lost connection");
}

/// A revoke ends the process before it closes the Session.
///
/// The Controller reads the exit message of its command, and the
/// Session closes after that message. The registry keeps no entry.
///
/// Falsification: drop the `exec_stop` that the relay sends to the
/// holder at the close of a streamed exec (`src/process/terminal.rs`).
/// The Controller then reads no exit message before the close, and the
/// case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_ends_process_then_closes_session() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("group.pid");

    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    fixture
        .start_command(
            stream_id,
            &format!("echo $$ > {}; exec sleep 600", pid_file.display()),
        )
        .await;
    let leader = wait_for_pid(&pid_file).await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );
    match fixture.next_message(stream_id).await {
        Some(SessionMsg::ExecStarted { .. }) => {}
        other => panic!("the Target must report the start, got {other:?}"),
    }

    // The Session closes after the exit message, so this end writes
    // no credit for that message.
    fixture.auto_credit = false;

    // The Target takes the grant of the Controller back.
    let peer = fixture.peer_id();
    let daemon = Arc::clone(&fixture.daemon);
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: peer.full(),
        network: None,
    })
    .expect("the parameters must encode");
    let revoke = tokio::spawn(async move {
        lptr_daemon::router::route(&daemon, lptr_ipc::CMD_GRANT_REVOKE, &params).await
    });

    // The exit message of the command comes before the close.
    let exit = tokio::time::timeout(Duration::from_secs(10), fixture.next_message(stream_id))
        .await
        .expect("the exit message must arrive inside the bound");
    let gone = process_gone_within(leader, Duration::from_secs(5)).await;
    let entry_gone = fixture.registry_empty_within(Duration::from_secs(5)).await;
    let reply = tokio::time::timeout(Duration::from_secs(20), revoke)
        .await
        .expect("the revoke must end inside the bound")
        .expect("the revoke task must not panic");
    end_process(leader);

    assert_eq!(
        exit,
        Some(SessionMsg::ExecExit {
            code: None,
            signal: Some(15),
        }),
        "the Controller reads the signal of the end before the close"
    );
    assert!(gone, "the group must end within five seconds");
    assert!(entry_gone, "the entry must leave the registry");
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the revoke must answer with its result: {reply:?}"
    );
    assert!(
        fixture.session_ended().await,
        "the Session closes after the exit message"
    );
}

/// The stop of the Service ends every streamed process.
///
/// Two commands run on two streams. The Service stops as `service run`
/// does and drops every Session. The relay of each stream ends, and the
/// holder ends each group by the group rule. No command of any
/// Controller survives the stop, and the registry holds no row.
///
/// Falsification: let `watch_controller` of the holder job
/// (`lptr-cap-terminal/src/holder/job.rs`) keep the child at the end of
/// its connection. The groups then run on, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn service_stop_ends_every_process() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let first_file = dir.path().join("first.pid");
    let second_file = dir.path().join("second.pid");

    let mut fixture = ExecFixture::start().await;
    let first = fixture.open_exec().await;
    fixture
        .start_command(
            first,
            &format!("echo $$ > {}; exec sleep 600", first_file.display()),
        )
        .await;
    let second = fixture.open_exec().await;
    fixture
        .start_command(
            second,
            &format!("echo $$ > {}; exec sleep 600", second_file.display()),
        )
        .await;
    let first_pid = wait_for_pid(&first_file).await;
    let second_pid = wait_for_pid(&second_file).await;
    assert!(
        fixture.wait_for_processes(2).await,
        "both commands must start"
    );

    fixture.stop_the_service().await;
    let first_gone = process_gone_within(first_pid, FIRST_SIGNAL_BOUND).await;
    let second_gone = process_gone_within(second_pid, FIRST_SIGNAL_BOUND).await;
    let empty = fixture.registry_empty_within(FIRST_SIGNAL_BOUND).await;
    end_process(first_pid);
    end_process(second_pid);

    assert!(first_gone, "the first command must not survive the stop");
    assert!(second_gone, "the second command must not survive the stop");
    assert!(empty, "the registry must hold no row after the stop");
}

/// Every end path drops the entry within five seconds.
///
/// The stop message, the close of the stream, and the drop of the
/// Session all end the command. The registry holds no entry after each
/// of them.
///
/// Falsification: let `watch_controller` of the holder job
/// (`lptr-cap-terminal/src/holder/job.rs`) never ask for the end. The
/// first step then holds its row and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn entry_gone_within_five_seconds_on_each_end() {
    let mut fixture = ExecFixture::start().await;

    // 1. The stop message of the Controller.
    let first = fixture.open_exec().await;
    fixture.start_command(first, "sleep 600").await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the first command must start"
    );
    fixture.send(first, &SessionMsg::ExecStop {}).await;
    assert!(
        fixture.registry_empty_within(Duration::from_secs(5)).await,
        "the stop must drop the entry within five seconds"
    );
    while fixture.next_message(first).await.is_some() {}

    // 2. The close of the stream.
    let second = fixture.open_exec().await;
    fixture.start_command(second, "sleep 600").await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the second command must start"
    );
    let frame = fixture
        .session
        .mux()
        .build_close_stream(second)
        .expect("the close frame must build");
    // The close reaches the Target. This end keeps the stream open, so
    // the last message of the command still reads here.
    lptr_secure::session::write_frame(&mut fixture.stream, &frame)
        .await
        .expect("the close must reach the Target");
    assert!(
        fixture.registry_empty_within(Duration::from_secs(5)).await,
        "the close must drop the entry within five seconds"
    );
    while fixture
        .try_next_message(second, Duration::from_millis(500))
        .await
        .is_some()
    {}

    // 3. The drop of the Session.
    let third = fixture.open_exec().await;
    fixture.start_command(third, "sleep 600").await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the third command must start"
    );
    {
        let mut table = fixture
            .daemon
            .sessions()
            .lock()
            .expect("the table lock must hold");
        *table =
            lptr_secure::session::SessionTable::new(fixture.daemon.identity().device_id().clone());
    }
    assert!(
        fixture.registry_empty_within(Duration::from_secs(5)).await,
        "the drop of the Session must drop the entry within five seconds"
    );
}

/// A stream of a peer without a grant starts no command.
///
/// The gate refuses the stream before the provider reads one message.
/// The Target starts no process and keeps no entry.
///
/// Falsification: admit every stream in `StreamGate::answer`
/// (`src/lib.rs`). The refusal assertion then goes RED.
#[tokio::test]
async fn no_grant_refused_within_five_seconds_no_entry() {
    let mut fixture = ExecFixture::start().await;
    // The Target takes the grant of the Controller back.
    {
        let mut store = fixture
            .daemon
            .trust_store()
            .lock()
            .expect("the trust store lock must hold");
        store
            .remove_grant(&fixture.peer_id())
            .expect("the grant must leave the store");
    }

    let stream_id = fixture.open(TERMINAL).await;
    let refusal = tokio::time::timeout(Duration::from_secs(5), fixture.gate_answer(stream_id))
        .await
        .expect("the refusal must come inside five seconds");
    assert_eq!(
        refusal.as_deref(),
        Some(lptr_ipc::ERR_NO_GRANT),
        "a Controller without a grant reads the grant refusal"
    );

    // The refused stream carries no command.
    assert!(
        matches!(
            fixture.next_event().await,
            MuxEvent::StreamClosed { stream_id: id } if id == stream_id
        ),
        "the Target must close the refused stream"
    );
    assert_eq!(
        fixture.daemon.processes().row_count(),
        0,
        "the refusal starts no process"
    );
    assert_eq!(
        fixture.admitted_streams(),
        0,
        "the refused stream never reaches the provider"
    );
}

/// A Controller whose grant went reads the grant refusal.
///
/// The Controller holds a grant and a control link, and it runs one
/// command. The Target then runs its own revoke. The record of that
/// Controller stays, because the link of the other direction stands.
/// The next Session of that Controller therefore passes the handshake,
/// and its stream meets the gate.
///
/// Falsification: read the grant once at the start of the Session in
/// `StreamGate::answer` (`src/lib.rs`). The second stream then passes
/// the gate and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoked_grant_refused_no_entry() {
    let mut fixture = ExecFixture::start_with_control_link().await;
    let first = fixture.open_exec().await;
    fixture.start_command(first, "echo ok").await;
    let result = fixture.read_exec(first).await;
    assert_eq!(result.stdout, b"ok\n", "the grant carries the command");
    assert_eq!(result.code, Some(0), "the command ends with zero");
    assert_eq!(
        fixture.admitted_streams(),
        1,
        "the granted stream reaches the provider"
    );
    assert!(
        fixture.next_message(first).await.is_none(),
        "the Target closes the stream of the command"
    );

    // The Target runs its own revoke, the path of the command line.
    revoke_the_grant(&fixture).await;
    // The record of the Controller stands, so its next Session comes
    // up. The Session of the revoke is gone.
    fixture
        .redial()
        .await
        .expect("the handshake must admit a Point with a record");

    let second = fixture.open(TERMINAL).await;
    let refusal = tokio::time::timeout(Duration::from_secs(5), fixture.gate_answer(second))
        .await
        .expect("the refusal must come inside five seconds");
    assert_eq!(
        refusal.as_deref(),
        Some(lptr_ipc::ERR_NO_GRANT),
        "a Controller whose grant went reads the grant refusal"
    );
    assert!(
        matches!(
            fixture.next_event().await,
            MuxEvent::StreamClosed { stream_id: id } if id == second
        ),
        "the Target must close the refused stream"
    );
    assert!(
        fixture.registry_empty_within(Duration::from_secs(5)).await,
        "the refusal leaves no entry"
    );
    assert_eq!(
        fixture.admitted_streams(),
        1,
        "the refused stream never reaches the provider"
    );
    assert_eq!(
        fixture.daemon.processes().row_count(),
        0,
        "the refusal starts no process"
    );
}

/// A revoke of a first contact grant leaves a stranger.
///
/// The record of that Controller holds the grant alone. The revoke
/// drops the record with it, so the Point is a stranger of the Target.
/// The next Session of that Controller meets the handshake, and no
/// stream and no process follow.
///
/// Falsification: keep the record of the peer in `remove_grant`
/// (`lptr-trust/src/store.rs`). The handshake then admits the peer and
/// the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_first_contact_grant_refuses_the_handshake() {
    let mut fixture = ExecFixture::start().await;
    let first = fixture.open_exec().await;
    fixture.start_command(first, "echo ok").await;
    let result = fixture.read_exec(first).await;
    assert_eq!(result.code, Some(0), "the grant carries the command");

    // The Target runs its own revoke, the path of the command line.
    revoke_the_grant(&fixture).await;

    let answer = fixture.redial().await;
    assert!(
        answer.is_err(),
        "the handshake must refuse a Point without a record: {answer:?}"
    );
    assert!(
        fixture.registry_empty_within(Duration::from_secs(5)).await,
        "the refusal leaves no entry"
    );
    assert_eq!(
        fixture.daemon.processes().row_count(),
        0,
        "the refusal starts no process"
    );
    assert_eq!(
        fixture.admitted_streams(),
        1,
        "no stream of the stranger reaches a provider"
    );
}

/// Take the grant of the Controller back, through the Service.
///
/// The call drives the command of the Service, not the store. The
/// revoke therefore ends the processes, drops the marker, and closes
/// the Sessions of that Controller.
async fn revoke_the_grant(fixture: &ExecFixture) {
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: fixture.peer_id().full(),
        network: None,
    })
    .expect("the parameters must encode");
    let reply = tokio::time::timeout(
        STEP,
        lptr_daemon::router::route(&fixture.daemon, lptr_ipc::CMD_GRANT_REVOKE, &params),
    )
    .await
    .expect("the revoke must end inside the bound");
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the revoke must answer with its result: {reply:?}"
    );
}

/// A command that writes to the error output alone still ends.
///
/// The case covers the descriptor of the error output on its own. A
/// reader that ends early cannot hide the exit status.
///
/// Falsification: let the error reader of `job::run`
/// (`lptr-cap-terminal/src/holder/job.rs`) mark its blocks as the
/// standard output. The error output then stays empty and the case goes
/// RED.
#[tokio::test]
async fn stderr_only_command_ends() {
    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    fixture
        .start_command(stream_id, "echo only 1>&2; exit 4")
        .await;
    let result = fixture.read_exec(stream_id).await;
    assert!(result.stdout.is_empty(), "the command writes no output");
    assert_eq!(result.stderr, b"only\n", "the error output crosses");
    assert_eq!(result.code, Some(4), "the exit code crosses");
    assert_eq!(
        result.stderr.iter().filter(|byte| **byte == b'\n').count(),
        1,
        "the descriptor of the error output keeps its bytes"
    );
    let _ = FD_STDERR;
}

/// Whether the operating system still holds one process.
///
/// The probe signal reaches no process. It reports the state of the
/// process only.
fn process_lives(pid: i32) -> bool {
    // SAFETY: `kill` takes two numbers and touches no memory of this
    // process. Signal zero reaches no process.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// End one process of the operating system.
///
/// A case calls this after its assertions, so a failed case leaves no
/// process on the host.
fn end_process(pid: i32) {
    // SAFETY: the same rule as `process_lives` covers this call.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
}

/// Wait until one process of the operating system is gone.
async fn process_gone_within(pid: i32, bound: Duration) -> bool {
    let deadline = std::time::Instant::now() + bound;
    while std::time::Instant::now() < deadline {
        if !process_lives(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    !process_lives(pid)
}

/// Read the number that one command wrote into a file.
async fn wait_for_pid(path: &std::path::Path) -> i32 {
    let deadline = std::time::Instant::now() + STEP;
    while std::time::Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(path)
            && let Ok(pid) = text.trim().parse::<i32>()
        {
            return pid;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the command must write its process number to {path:?}");
}

/// A group member that keeps SIGTERM meets SIGKILL.
///
/// The command starts a second shell that ignores SIGTERM. The first
/// shell then ends at once on the first signal, and the second one
/// runs on. The Target holds the timer of the second signal until the
/// group is gone. No member of the group survives the command.
///
/// Falsification: let `EndState::kill` (`lptr-cap-terminal/src/spawn.rs`)
/// and the last SIGKILL of `job::run` send nothing. The member then
/// keeps running, and the case goes RED at the end of the group.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_ignored_gets_sigkill() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let script = dir.path().join("keep.sh");
    let pid_file = dir.path().join("member.pid");
    std::fs::write(
        &script,
        format!(
            "trap '' TERM\necho $$ > {}\nwhile true; do sleep 1; done\n",
            pid_file.display()
        ),
    )
    .expect("the script must be written");

    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    fixture
        .start_command(
            stream_id,
            &format!("sh {} & exec sleep 600", script.display()),
        )
        .await;
    let member = wait_for_pid(&pid_file).await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );

    // The Controller closes its stream. The Target signals the group.
    let frame = fixture
        .session
        .mux()
        .build_close_stream(stream_id)
        .expect("the close frame must build");
    fixture.session.mux_mut().close_stream(stream_id);
    lptr_secure::session::write_frame(&mut fixture.stream, &frame)
        .await
        .expect("the close must reach the Target");

    // The member keeps the first signal, so it still runs.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let alive_after_sigterm = process_lives(member);
    // The second signal is due five seconds after the first one.
    let gone = process_gone_within(member, Duration::from_secs(12)).await;
    let entry_gone = fixture.registry_empty_within(Duration::from_secs(5)).await;
    end_process(member);

    assert!(
        alive_after_sigterm,
        "the member of the group must keep the first signal"
    );
    assert!(gone, "the second signal must end the member of the group");
    assert!(entry_gone, "the entry must leave the registry");
}

/// The last line of a command that traps the signal still arrives.
///
/// The command holds the signal, writes one line, and ends with zero.
/// The Controller therefore reads that line and the exit code, not the
/// exit alone.
///
/// Falsification: let the stop arm of `job::run`
/// (`lptr-cap-terminal/src/holder/job.rs`) end the reads of the pipes.
/// The line then never arrives, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn output_after_the_stop_reaches_the_controller() {
    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    fixture
        .start_command(stream_id, "trap 'echo goodbye; exit 0' TERM; sleep 5")
        .await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );
    // The command reaches its `sleep` before the stop.
    tokio::time::sleep(Duration::from_millis(300)).await;
    fixture.send(stream_id, &SessionMsg::ExecStop {}).await;

    let result = fixture.read_exec(stream_id).await;
    assert_eq!(
        result.stdout, b"goodbye\n",
        "the last line of the command must reach the Controller"
    );
    assert_eq!(result.code, Some(0), "the command ends with its own code");
    assert_eq!(result.signal, None, "the command ends on its own");
    assert!(
        fixture.registry_empty_within(Duration::from_secs(5)).await,
        "the entry must leave the registry"
    );
}

/// A revoke keeps one bound when the Controller holds its credit.
///
/// The revoke takes one deadline at its start. The end of the process,
/// the last message of the command, and the ends of the connections
/// share that deadline. A Controller that grants no credit therefore
/// holds the revoke for one bound, and no stage adds a second one.
///
/// Falsification: let `EndState::kill` (`lptr-cap-terminal/src/spawn.rs`)
/// and the last SIGKILL of `job::run` send nothing. The group then keeps
/// the first signal. The row stays past the deadline of the revoke, and
/// the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_holds_its_bound_against_a_controller_without_credit() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("group.pid");

    let mut fixture = ExecFixture::start().await;
    // The Controller grants no credit and reads no frame. The window
    // of the Target runs out, so its last message waits.
    fixture.auto_credit = false;
    let stream_id = fixture.open_exec().await;
    // The command keeps the first signal, so the group meets the
    // second one after the grace.
    fixture
        .start_command(
            stream_id,
            &format!(
                "trap '' TERM; echo $$ > {}; head -c 2000000 /dev/zero; sleep 600",
                pid_file.display()
            ),
        )
        .await;
    let leader = wait_for_pid(&pid_file).await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );
    // The Controller reads nothing and grants nothing. The output of
    // the command fills every buffer of the Target. The last message
    // of the command then waits for room.
    tokio::time::sleep(Duration::from_secs(1)).await;

    let peer = fixture.peer_id();
    let daemon = Arc::clone(&fixture.daemon);
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: peer.full(),
        network: None,
    })
    .expect("the parameters must encode");
    let started = std::time::Instant::now();
    let revoke = tokio::spawn(async move {
        lptr_daemon::router::route(&daemon, lptr_ipc::CMD_GRANT_REVOKE, &params).await
    });

    let entry_gone = fixture
        .registry_empty_within(SECOND_SIGNAL_BOUND + MARGIN)
        .await;
    let entry_took = started.elapsed();
    let reply = tokio::time::timeout(Duration::from_secs(20), revoke)
        .await
        .expect("the revoke must end inside the bound")
        .expect("the revoke task must not panic");
    let took = started.elapsed();
    // The product ends this group with the second signal. The case
    // reads that end before it ends anything of its own.
    let gone = process_gone_within(leader, Duration::from_secs(2)).await;
    end_process(leader);

    assert!(entry_gone, "the entry must leave inside the deadline");
    assert!(
        entry_took < SECOND_SIGNAL_BOUND + MARGIN,
        "the entry of a command without credit leaves at the deadline: {entry_took:?}"
    );
    assert!(
        took < SECOND_SIGNAL_BOUND + MARGIN,
        "the revoke keeps the one deadline of its start: {took:?}"
    );
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the revoke must answer with its result: {reply:?}"
    );
    assert!(gone, "the second signal must end the group");
}

/// A revoke of a command that ends on the first signal holds five
/// seconds.
///
/// The Controller grants no credit after the start of its command.
/// The command ends on the first signal, so its whole end holds the
/// first bound of the revoke. The entry leaves the registry, the
/// Session closes, and the revoke answers inside that bound. The case
/// measures every clause from one ask time and adds the room of the
/// scheduler.
///
/// Falsification: drop the `exec_stop` that the relay sends to the
/// holder at the close of a streamed exec (`src/process/terminal.rs`).
/// The child then runs until the drain bound of the relay, and the case
/// goes RED at the row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_on_the_first_signal_holds_five_seconds() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("group.pid");

    let mut fixture = ExecFixture::start().await;
    // The Controller grants no credit from here. The command writes
    // nothing, so the window of its start carries the last message.
    fixture.auto_credit = false;
    let stream_id = fixture.open_exec().await;
    // The command takes the first signal and ends with it.
    fixture
        .start_command(
            stream_id,
            &format!("echo $$ > {}; exec sleep 600", pid_file.display()),
        )
        .await;
    let leader = wait_for_pid(&pid_file).await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );

    let peer = fixture.peer_id();
    let daemon = Arc::clone(&fixture.daemon);
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: peer.full(),
        network: None,
    })
    .expect("the parameters must encode");
    let started = std::time::Instant::now();
    let revoke = tokio::spawn(async move {
        lptr_daemon::router::route(&daemon, lptr_ipc::CMD_GRANT_REVOKE, &params).await
    });

    let entry_gone = fixture
        .registry_empty_within(FIRST_SIGNAL_BOUND + MARGIN)
        .await;
    let entry_took = started.elapsed();
    let reply = tokio::time::timeout(STEP, revoke)
        .await
        .expect("the revoke must end inside the bound")
        .expect("the revoke task must not panic");
    let took = started.elapsed();
    let closed = fixture.session_ended().await;
    let gone = process_gone_within(leader, MARGIN).await;
    end_process(leader);

    assert!(entry_gone, "the entry must leave inside the bound");
    assert!(
        entry_took < FIRST_SIGNAL_BOUND + MARGIN,
        "the entry of a command that takes the first signal leaves inside five seconds: {entry_took:?}"
    );
    assert!(
        took < FIRST_SIGNAL_BOUND + MARGIN,
        "the whole revoke holds five seconds: {took:?}"
    );
    assert!(closed, "the Session of the Controller closes");
    assert!(gone, "the first signal ends the group");
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the revoke must answer with its result: {reply:?}"
    );
}

/// A revoke carries the last message of a slow end.
///
/// The revoke asks the processes to end and waits for them before it
/// closes the Sessions. The end of a command can take seconds. The
/// shell of the command answers the first signal with work of its own.
/// The Controller still reads the exit status of that command, and the
/// Session closes after it.
///
/// Falsification: let the process wait of `revoke_grant_by_prefix`
/// (`crates/lptr-daemon/src/session_lifecycle.rs`) end at once. The
/// Session then closes before the exit message and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoke_waits_for_a_slow_end_before_it_closes() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("group.pid");

    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    // The shell answers the first signal with two seconds of work and
    // then ends with its own code.
    fixture
        .start_command(
            stream_id,
            &format!(
                "trap 'sleep 2; exit 7' TERM; echo $$ > {}; while true; do sleep 1; done",
                pid_file.display()
            ),
        )
        .await;
    let leader = wait_for_pid(&pid_file).await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );
    match fixture.next_message(stream_id).await {
        Some(SessionMsg::ExecStarted { .. }) => {}
        other => panic!("the Target must report the start, got {other:?}"),
    }

    // The Session closes after the exit message, so this end writes no
    // credit for the last messages of the command.
    fixture.auto_credit = false;

    let peer = fixture.peer_id();
    let daemon = Arc::clone(&fixture.daemon);
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: peer.full(),
        network: None,
    })
    .expect("the parameters must encode");
    let started = std::time::Instant::now();
    let revoke = tokio::spawn(async move {
        lptr_daemon::router::route(&daemon, lptr_ipc::CMD_GRANT_REVOKE, &params).await
    });

    // The shell reports the signal of its child on its error output.
    // The exit message follows that line.
    let exit = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match fixture.next_message(stream_id).await {
                Some(SessionMsg::ExecOutput { .. }) => continue,
                other => return other,
            }
        }
    })
    .await
    .expect("the exit message must arrive inside the bound");
    let took = started.elapsed();
    let reply = tokio::time::timeout(Duration::from_secs(20), revoke)
        .await
        .expect("the revoke must end inside the bound")
        .expect("the revoke task must not panic");
    end_process(leader);

    assert_eq!(
        exit,
        Some(SessionMsg::ExecExit {
            code: Some(7),
            signal: None,
        }),
        "the Controller reads the status of the slow end"
    );
    assert!(
        took >= Duration::from_secs(1),
        "the end of this command takes its own time: {took:?}"
    );
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the revoke must answer with its result: {reply:?}"
    );
    assert!(
        fixture.session_ended().await,
        "the Session closes after the exit message"
    );
}

/// A Controller that stops reading loses its Session.
///
/// The Session task of the Target writes one frame and then reads the
/// next frame of the peer. A Controller that takes no byte holds that
/// write, so its own stop message never reaches the Target. The bound
/// of the write ends the Session. The command of that Controller then
/// meets the end sequence, and its entry leaves the registry.
///
/// Falsification: drop the timeout of `write_session_frame`
/// (`lptr-daemon/src/lib.rs`). The Session then holds the write with
/// no bound, the command keeps running, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_that_stops_reading_loses_its_session() {
    /// The write bound of the Session of this case.
    const STALL: Duration = Duration::from_secs(2);

    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("group.pid");

    let mut fixture = ExecFixture::start_with_write_stall(STALL).await;
    let stream_id = fixture.open_exec().await;
    // The command writes without an end. The Controller reads no
    // frame of it, so every buffer between the two ends fills up.
    fixture
        .start_command(
            stream_id,
            &format!("echo $$ > {}; exec yes", pid_file.display()),
        )
        .await;
    let leader = wait_for_pid(&pid_file).await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );

    let started = std::time::Instant::now();
    let closed = fixture.session_ended().await;
    let took = started.elapsed();
    let entry_gone = fixture
        .registry_empty_within(SECOND_SIGNAL_BOUND + MARGIN)
        .await;
    let gone = process_gone_within(leader, MARGIN).await;
    end_process(leader);

    assert!(closed, "the Target must close the Session of that peer");
    assert!(
        took < STALL + SECOND_SIGNAL_BOUND,
        "the Session closes at the bound of its write: {took:?}"
    );
    assert!(entry_gone, "the entry must leave the registry");
    assert!(gone, "the process group of the command must end");
}

/// A held write never delays the end of a revoked Session.
///
/// The Controller opened the only stream of the Session, so the Target
/// holds no stream of its own. The command writes without an end, and
/// the Controller reads no frame. The Session task of the Target then
/// holds one write up to its long bound. A grant revoke comes during
/// that write. The Session ends inside the deadline of the revoke, long
/// before the bound of the write.
///
/// Falsification: let the end arm of `run_session`
/// (`lptr-daemon/src/lib.rs`) hand every revoke to the main loop. That
/// loop holds the write, so the Session ends only at the bound of the
/// write. The case then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_write_never_delays_the_end_of_a_revoked_session() {
    /// The write bound of the Session of this case.
    ///
    /// The bound stands far above the deadline of the revoke and above
    /// the step bound of the case.
    const STALL: Duration = Duration::from_secs(40);

    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("group.pid");

    let mut fixture = ExecFixture::start_with_write_stall(STALL).await;
    let stream_id = fixture.open_exec().await;
    // The command writes without an end. The Controller reads no
    // frame of it, so every buffer between the two ends fills up.
    fixture
        .start_command(
            stream_id,
            &format!("echo $$ > {}; exec yes", pid_file.display()),
        )
        .await;
    let leader = wait_for_pid(&pid_file).await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );
    // The Session task now holds a write that the Controller never
    // takes.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        fixture
            .daemon
            .sessions()
            .lock()
            .expect("the table lock must hold")
            .get(&fixture.peer_id())
            .is_some(),
        "the Session stands before the revoke"
    );

    let peer = fixture.peer_id();
    let daemon = Arc::clone(&fixture.daemon);
    let params = lptr_ipc::encode_body(&lptr_ipc::PointParams {
        point: peer.full(),
        network: None,
    })
    .expect("the parameters must encode");
    let started = std::time::Instant::now();
    let revoke = tokio::spawn(async move {
        lptr_daemon::router::route(&daemon, lptr_ipc::CMD_GRANT_REVOKE, &params).await
    });
    let closed = fixture.session_ended().await;
    let took = started.elapsed();
    let reply = tokio::time::timeout(STEP, revoke)
        .await
        .expect("the revoke must end inside the bound")
        .expect("the revoke task must not panic");
    let gone = process_gone_within(leader, MARGIN).await;
    end_process(leader);

    assert!(closed, "the revoke must end the Session: {took:?}");
    assert!(
        took < SECOND_SIGNAL_BOUND + MARGIN,
        "the held write adds no wait to the end of the Session: {took:?}"
    );
    assert!(
        matches!(reply, lptr_ipc::ServerMsg::Final { ok: true, .. }),
        "the revoke must answer with its result: {reply:?}"
    );
    assert!(gone, "the process group of the command must end");
}

/// A slow reader inside the bound loses no output.
///
/// The Controller of this case stops reading for less than the write
/// bound. The Target holds its output, and the Controller reads every
/// byte of it after the pause. The command ends with its own code.
///
/// Falsification: lower the bound of `write_session_frame`
/// (`lptr-daemon/src/lib.rs`) to one moment. The Session then closes
/// under an honest reader and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_reader_inside_the_bound_loses_no_output() {
    /// The write bound of the Session of this case.
    const STALL: Duration = Duration::from_secs(4);

    /// How long the Controller of this case reads nothing.
    const PAUSE: Duration = Duration::from_secs(1);

    /// How many bytes the command of this case writes.
    ///
    /// The count passes the credit window of the stream and every buffer
    /// between the child and the Controller. The child thus still runs
    /// when the case looks for its row.
    const BYTES: usize = 4 * 1024 * 1024;

    let mut fixture = ExecFixture::start_with_write_stall(STALL).await;
    let stream_id = fixture.open_exec().await;
    // The output of this command passes the buffers between the two
    // ends, so the Target waits for the reader.
    fixture
        .start_command(stream_id, &format!("head -c {BYTES} /dev/zero"))
        .await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );

    // The honest reader pauses inside the bound and then takes every
    // byte of the command.
    tokio::time::sleep(PAUSE).await;
    let result = fixture.read_exec(stream_id).await;

    assert_eq!(result.stdout.len(), BYTES, "every byte must arrive");
    assert!(
        result.stdout.iter().all(|byte| *byte == 0),
        "the bytes of the command pass unchanged"
    );
    assert_eq!(result.code, Some(0), "the command ends with its own code");
    assert!(
        fixture.registry_empty_within(FIRST_SIGNAL_BOUND).await,
        "the entry must leave the registry"
    );
}

/// A key update on a stalled reader closes the Session.
///
/// The Session refreshes its traffic keys on a timer. The refresh
/// writes one record and flushes the stream. A Controller that takes
/// no byte holds that flush, and the timer path carries no frame of
/// its own. The bound of one write covers the refresh. The Session
/// closes, and the command of that Controller meets the end sequence.
///
/// The Controller of this case takes every byte until the key update.
/// The adapter of the stream holds the flush from the refresh on.
///
/// Falsification: drop the bound of the refresh on the timer path of
/// `run_session` (`lptr-daemon/src/lib.rs`), so the arm calls
/// `update_traffic_keys` again. The flush then holds the Session task
/// with no bound, and the case goes RED at the bound of
/// `session_ended`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_update_on_a_stalled_reader_closes_the_session() {
    /// The write bound of the Session of this case.
    const STALL: Duration = Duration::from_secs(2);

    /// The time trigger of the key update of this case.
    ///
    /// The value stands well above the start of the command, so the
    /// refresh comes after it.
    const TRIGGER: Duration = Duration::from_secs(4);

    /// The volume trigger of this case.
    ///
    /// The value is the trigger of the protocol. The short output of
    /// this command never reaches it, so the time trigger alone fires.
    const NO_VOLUME: u64 = 1 << 30;

    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("group.pid");

    let mut fixture = ExecFixture::start_with_key_update_stall((NO_VOLUME, TRIGGER), STALL).await;
    let stream_id = fixture.open_exec().await;
    // The command writes its process number and then holds the group.
    // It sends nothing to the Controller. The refresh of the keys is
    // the one write that meets the stalled reader.
    fixture
        .start_command(
            stream_id,
            &format!("echo $$ > {}; exec sleep 600", pid_file.display()),
        )
        .await;
    let leader = wait_for_pid(&pid_file).await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );

    let started = std::time::Instant::now();
    let closed = fixture.session_ended().await;
    let took = started.elapsed();
    let refreshed = fixture.key_update_started();
    let entry_gone = fixture
        .registry_empty_within(SECOND_SIGNAL_BOUND + MARGIN)
        .await;
    let gone = process_gone_within(leader, MARGIN).await;
    end_process(leader);

    assert!(refreshed, "the Session must refresh its traffic keys");
    assert!(closed, "the Target must close the Session of that peer");
    assert!(
        took < TRIGGER + STALL + MARGIN,
        "the Session closes at the bound of its write: {took:?}"
    );
    assert!(entry_gone, "the entry must leave the registry");
    assert!(gone, "the process group of the command must end");
}

/// A key update that comes due inside a write turn keeps the bound of
/// that turn.
///
/// The command writes without end, and the Controller reads nothing. One
/// write of the Session therefore waits for room. The time trigger of the
/// key update passes during that wait, so the refresh comes in the same
/// turn. The Controller then reads again, and the write ends. The refresh
/// writes its record, and the adapter holds its flush: the peer takes no
/// more bytes.
///
/// The turn started before the trigger. The Session closes one write bound
/// after that start: one bound, not two. The command then meets the end
/// sequence.
///
/// Falsification: give the refresh of `write_session_frame`
/// (`lptr-daemon/src/lib.rs`) a deadline of its own. The Session then
/// closes one bound after the resumed read, and the bound assertion goes
/// RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_update_due_inside_a_write_turn_keeps_one_bound() {
    /// The write bound of the Session of this case.
    const STALL: Duration = Duration::from_secs(4);

    /// The time trigger of the key update of this case.
    ///
    /// The value stands well above the start of the command. The write
    /// of the Session thus waits for room before the trigger passes.
    const TRIGGER: Duration = Duration::from_secs(2);

    /// How long after the trigger the Controller reads again.
    ///
    /// The trigger and this wait stay one second under the write bound.
    /// The waiting write thus ends before its bound.
    const RESUME_AFTER: Duration = Duration::from_secs(1);

    /// The volume trigger of this case.
    ///
    /// The value is the trigger of the protocol. The bytes of this case
    /// never reach it, so the time trigger alone fires.
    const NO_VOLUME: u64 = 1 << 30;

    let mut fixture = ExecFixture::start_with_key_update_stall((NO_VOLUME, TRIGGER), STALL).await;
    // The key state of the Session started before this moment.
    let opened = std::time::Instant::now();
    let stream_id = fixture.open_exec().await;
    fixture.start_command(stream_id, "exec cat /dev/zero").await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );

    let resume_at = opened + TRIGGER + RESUME_AFTER;
    tokio::time::sleep_until(resume_at.into()).await;
    // The trigger passed while the write waited. A Session between two
    // turns would refresh on its timer, and the flag would stand now.
    assert!(
        !fixture.key_update_started(),
        "the write of the Session waits over the trigger"
    );

    // The Controller reads until the Target sends no more.
    let mut output = 0usize;
    while let Some(message) = fixture
        .try_next_message(stream_id, Duration::from_millis(300))
        .await
    {
        if let SessionMsg::ExecOutput { data, .. } = message {
            output += data.len();
        }
    }
    let closed = fixture.session_ended().await;
    let closed_at = std::time::Instant::now();
    let refreshed = fixture.key_update_started();
    let entry_gone = fixture
        .registry_empty_within(SECOND_SIGNAL_BOUND + MARGIN)
        .await;

    assert!(output > 0, "the Controller reads the output of the write");
    assert!(refreshed, "the turn must refresh the traffic keys");
    assert!(closed, "the Target must close the Session of that peer");
    // The turn started before the trigger, so one bound from the trigger
    // covers it.
    assert!(
        closed_at < opened + TRIGGER + STALL + MARGIN,
        "the Session closes one bound after the start of the turn: {:?} after the resumed read",
        closed_at.duration_since(resume_at)
    );
    assert!(entry_gone, "the entry must leave the registry");
}

/// How many characters of a visible stream purpose a log line holds.
///
/// The value is the bound of `PURPOSE_LOG_LIMIT` in
/// `lptr-daemon/src/lib.rs`. The case names it here, so a change of
/// the bound reaches this case.
const PURPOSE_LOG_CHARACTERS: usize = 32;

/// A stream purpose of a peer never reaches a log line raw.
///
/// The peer names the purpose of every stream that it opens. Two
/// lines of the Service print that name. One line reports a purpose
/// outside the table, and one line reports a refusal of the gate.
///
/// The purpose of this case holds the escape character of a terminal.
/// It also holds a line break and an override of the writing
/// direction. It is over 300 characters long.
///
/// Each line holds the visible form of that name, on one line. The
/// form ends after the bound with the cut mark, so one peer never
/// fills the log of the operator.
///
/// Falsification: pass `purpose` itself to the two lines in
/// `answer_stream_open` and `log_stream_refusal`
/// (`lptr-daemon/src/lib.rs`). Each assertion on the field then goes
/// RED. Drop the bound in `bounded_purpose`: the assertions on the
/// cut mark then go RED.
#[tokio::test]
async fn a_hostile_stream_purpose_never_reaches_a_log_line() {
    let sink = LogSink::new();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("debug"))
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);

    // The visible form of the purpose below, at the bound of the log.
    // The escape of one character stands for that character. The
    // count of the form is therefore not the count of the purpose.
    let shown = "li\\x1b[31mnk \\u{202e}aaaaaaaaaaa";
    assert_eq!(
        shown.chars().count(),
        PURPOSE_LOG_CHARACTERS,
        "the case names the bound of the field"
    );
    let hostile = format!("li\u{1b}[31mnk\n\u{202e}{}", "a".repeat(300));

    let mut fixture = ExecFixture::start().await;
    let peer = fixture.peer_id();
    let _stream_id = fixture.open(&hostile).await;

    // The Target reads the open frame and closes the stream. The line
    // of that close carries the purpose.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !sink.text().contains("the purpose is outside the table") {
        assert!(
            std::time::Instant::now() < deadline,
            "the Target must write the line of the unknown purpose: {}",
            sink.text()
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // The second line comes from the gate of a known purpose. The
    // call carries the name of the peer, so the case drives it.
    lptr_daemon::log_stream_refusal(&peer, &hostile, "no_grant");

    drop(guard);
    let log = sink.text();
    let unknown = log
        .lines()
        .find(|line| line.contains("the purpose is outside the table"))
        .unwrap_or_else(|| panic!("the log must hold the line of the unknown purpose: {log}"));
    let refused = log
        .lines()
        .find(|line| line.contains("link refused"))
        .unwrap_or_else(|| panic!("the log must hold the line of the refusal: {log}"));

    // The first line writes the field with the debug form, so every
    // backslash of the visible form stands twice.
    let debug_form = format!("{shown}\u{2026}");
    assert!(
        unknown.contains(&format!("purpose={:?}", debug_form)),
        "the line of the unknown purpose holds the bounded visible name: {unknown}"
    );
    assert!(
        refused.contains(&format!("purpose={shown}\u{2026} code=no_grant")),
        "the line of the refusal holds the bounded visible name: {refused}"
    );

    for line in [unknown, refused] {
        assert_eq!(line.lines().count(), 1, "the line stays one line: {line}");
        assert!(
            !line.contains('\u{1b}'),
            "no escape reaches the line: {line}"
        );
        assert!(
            !line.contains('\u{202e}'),
            "no override reaches the line: {line}"
        );
        assert!(
            !line.contains(&hostile),
            "the whole purpose never stands in the line: {line}"
        );
    }
}
