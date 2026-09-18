//! Tests of the terminal provider with in-memory ports.
//!
//! The two ports stand for the stream and for the process registry of
//! the Service. Each case drives the provider through them, so the case
//! reads exactly what a Controller would read.

use lptr_cap_terminal::port::{ExecEvent, ExecStream, ProcessPort, ProcessRefused, StreamGone};
use lptr_cap_terminal::spawn::{ExecEnd, FALLBACK_SHELL, LoginShell, group_lives};
use lptr_cap_terminal::wire::{ExecMsg, FD_STDERR, FD_STDOUT, decode, encode};
use lptr_cap_terminal::{CODE_SPAWN_FAILED, TerminalProvider};
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};

/// The bound of one step of a case.
const STEP: Duration = Duration::from_secs(15);

/// Wait until no process of a group stands.
///
/// The shell of a command can leave a child that the first process of
/// the system reaps. The probe therefore polls to its bound.
async fn group_ended(pgid: i32) -> bool {
    let deadline = std::time::Instant::now() + STEP;
    while std::time::Instant::now() < deadline {
        if !group_lives(pgid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

// ---------------------------------------------------------------------------
// The stream port
// ---------------------------------------------------------------------------

/// What the provider wrote on its stream.
#[derive(Debug, Default)]
struct StreamLog {
    /// Every message that the provider sent, in order.
    sent: Mutex<Vec<ExecMsg>>,
    /// The bytes that the provider reported as taken.
    consumed: AtomicU32,
    /// Whether the provider closed the stream.
    closed: AtomicBool,
    /// Whether the provider reported a protocol violation.
    violation: AtomicBool,
}

impl StreamLog {
    /// Every message that the provider sent.
    fn messages(&self) -> Vec<ExecMsg> {
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The output of one descriptor, in order.
    fn output(&self, want: u8) -> Vec<u8> {
        let mut bytes = Vec::new();
        for message in self.messages() {
            if let ExecMsg::Output { fd, data } = message
                && fd == want
            {
                bytes.extend_from_slice(&data);
            }
        }
        bytes
    }

    /// The exit message, when the provider sent one.
    fn exit(&self) -> Option<ExecMsg> {
        self.messages()
            .into_iter()
            .find(|message| matches!(message, ExecMsg::Exit { .. }))
    }

    /// The registry identifier of the started message.
    fn started_id(&self) -> Option<String> {
        self.messages()
            .into_iter()
            .find_map(|message| match message {
                ExecMsg::Started { id } => Some(id),
                _ => None,
            })
    }
}

/// A stream that a case drives.
struct FakeStream {
    /// The events that the case sends to the provider.
    inbound: mpsc::Receiver<ExecEvent>,
    /// What the provider wrote.
    log: Arc<StreamLog>,
}

impl ExecStream for FakeStream {
    fn recv(&mut self) -> impl Future<Output = Option<ExecEvent>> + Send {
        self.inbound.recv()
    }

    fn send(&self, body: Vec<u8>) -> impl Future<Output = Result<(), StreamGone>> + Send {
        let log = Arc::clone(&self.log);
        async move {
            if log.closed.load(Ordering::SeqCst) {
                return Err(StreamGone);
            }
            let message = decode(&body).expect("the provider must send a valid body");
            log.sent
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(message);
            Ok(())
        }
    }

    fn consumed(&self, bytes: u32) -> impl Future<Output = Result<(), StreamGone>> + Send {
        let log = Arc::clone(&self.log);
        async move {
            log.consumed.fetch_add(bytes, Ordering::SeqCst);
            Ok(())
        }
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        let log = Arc::clone(&self.log);
        async move {
            log.closed.store(true, Ordering::SeqCst);
        }
    }

    fn violation(&self) -> impl Future<Output = ()> + Send {
        let log = Arc::clone(&self.log);
        async move {
            log.violation.store(true, Ordering::SeqCst);
        }
    }
}

// ---------------------------------------------------------------------------
// The registry port
// ---------------------------------------------------------------------------

/// One entry of the fake registry.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    /// The working directory of the command.
    cwd: PathBuf,
    /// The joined command text.
    command: String,
    /// The process number, after the spawn.
    pid: Option<u32>,
    /// The process group, after the spawn.
    pgid: Option<i32>,
    /// Whether the end of the process runs.
    ending: bool,
}

/// The table of a fake registry.
#[derive(Debug, Default)]
struct RegistryState {
    /// The entries, keyed by their identifier.
    entries: Mutex<HashMap<String, Entry>>,
    /// The entries that left the table, with their end.
    removed: Mutex<Vec<(String, Option<ExecEnd>)>>,
    /// Whether the Service asked the processes to end.
    asked: AtomicBool,
    /// The wake-up of the provider that waits for that ask.
    wake: Notify,
    /// Whether the registry refuses every entry.
    full: AtomicBool,
}

impl RegistryState {
    /// The one entry of the table, when it stands.
    fn entry(&self) -> Option<Entry> {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .next()
            .cloned()
    }

    /// The number of entries.
    fn len(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// The end of the entry that left the table.
    fn removed_end(&self) -> Option<Option<ExecEnd>> {
        self.removed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .first()
            .map(|(_, end)| *end)
    }

    /// Ask every process of this registry to end.
    fn ask_end(&self) {
        self.asked.store(true, Ordering::SeqCst);
        self.wake.notify_waiters();
    }
}

/// A registry that a case reads.
#[derive(Clone)]
struct FakeRegistry {
    /// The shared table.
    state: Arc<RegistryState>,
}

impl ProcessPort for FakeRegistry {
    fn register(&self, cwd: &Path, command: &str) -> Result<String, ProcessRefused> {
        if self.state.full.load(Ordering::SeqCst) {
            return Err(ProcessRefused {
                detail: "the registry is full".to_string(),
            });
        }
        let id = format!("{:08x}", self.state.len() + 1);
        self.state
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                id.clone(),
                Entry {
                    cwd: cwd.to_path_buf(),
                    command: command.to_string(),
                    pid: None,
                    pgid: None,
                    ending: false,
                },
            );
        Ok(id)
    }

    fn mark_running(&self, id: &str, pid: u32, pgid: i32) {
        if let Some(entry) = self
            .state
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(id)
        {
            entry.pid = Some(pid);
            entry.pgid = Some(pgid);
        }
    }

    fn finish(&self, id: &str) {
        if let Some(entry) = self
            .state
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(id)
        {
            entry.ending = true;
        }
    }

    fn remove(&self, id: &str, end: Option<ExecEnd>) {
        self.state
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id);
        self.state
            .removed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((id.to_string(), end));
    }

    fn wait_for_end(&self, _id: &str) -> impl Future<Output = ()> + Send {
        let state = Arc::clone(&self.state);
        async move {
            loop {
                let waiting = state.wake.notified();
                if state.asked.load(Ordering::SeqCst) {
                    return;
                }
                waiting.await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The fixture
// ---------------------------------------------------------------------------

/// One provider with its two ports.
struct Fixture {
    /// The events that the case sends to the provider.
    events: mpsc::Sender<ExecEvent>,
    /// What the provider wrote.
    log: Arc<StreamLog>,
    /// The table of the registry.
    registry: Arc<RegistryState>,
    /// The task of the provider.
    task: tokio::task::JoinHandle<()>,
    /// The home of the commands of this case.
    _home: tempfile::TempDir,
}

impl Fixture {
    /// Start a provider that runs the standard shell.
    fn start() -> Self {
        let home = tempfile::TempDir::new().expect("the home must exist");
        let user = LoginShell {
            shell: PathBuf::from(FALLBACK_SHELL),
            home: home.path().to_path_buf(),
            name: "tester".to_string(),
        };
        let (events, inbound) = mpsc::channel(16);
        let log = Arc::new(StreamLog::default());
        let registry = Arc::new(RegistryState::default());
        let stream = FakeStream {
            inbound,
            log: Arc::clone(&log),
        };
        let port = FakeRegistry {
            state: Arc::clone(&registry),
        };
        let task = tokio::spawn(async move {
            TerminalProvider::new(user).handle(stream, port).await;
        });
        Self {
            events,
            log,
            registry,
            task,
            _home: home,
        }
    }

    /// Send one message of the Controller.
    async fn send(&self, message: &ExecMsg) {
        let body = encode(message).expect("the message must encode");
        self.events
            .send(ExecEvent::Data(body))
            .await
            .expect("the provider must read the message");
    }

    /// Send one start message with the given command.
    async fn start_command(&self, command: &str) {
        self.send(&ExecMsg::Start {
            words: command.split(' ').map(str::to_string).collect(),
            cwd: None,
        })
        .await;
    }

    /// Wait until the provider ends its work.
    async fn finish(self) {
        tokio::time::timeout(STEP, self.task)
            .await
            .expect("the provider must end inside the bound")
            .expect("the provider task must not panic");
    }

    /// Wait for the entry of the registry to carry a process group.
    async fn wait_for_group(&self) -> i32 {
        let deadline = std::time::Instant::now() + STEP;
        loop {
            if let Some(entry) = self.registry.entry()
                && let Some(pgid) = entry.pgid
            {
                return pgid;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the entry must carry a process group"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

/// One command runs and reports both outputs and its exit code.
///
/// The provider registers the entry before the spawn, marks it with the
/// process number, and drops it after the status. The Controller reads
/// the started message, the output of both descriptors, and the exit.
///
/// Falsification: drop the `remove` call at the end of
/// `TerminalProvider::handle` (`src/provider.rs`). The entry then stays
/// in the registry and the last assertions go RED.
#[tokio::test]
async fn start_runs_the_command_and_reports_the_exit() {
    let fixture = Fixture::start();
    fixture
        .send(&ExecMsg::Start {
            words: vec!["echo out; echo err 1>&2; exit 3".to_string()],
            cwd: None,
        })
        .await;

    let log = Arc::clone(&fixture.log);
    let registry = Arc::clone(&fixture.registry);
    fixture.finish().await;

    assert!(
        log.started_id().is_some(),
        "the Controller must read the identifier of the process"
    );
    assert_eq!(
        log.output(FD_STDOUT),
        b"out\n",
        "the standard output crosses unchanged"
    );
    assert_eq!(
        log.output(FD_STDERR),
        b"err\n",
        "the error output crosses unchanged"
    );
    assert_eq!(
        log.exit(),
        Some(ExecMsg::Exit {
            code: Some(3),
            signal: None,
        }),
        "the Controller reads the exit code of the command"
    );
    assert!(log.closed.load(Ordering::SeqCst), "the stream must close");
    assert!(
        !log.violation.load(Ordering::SeqCst),
        "a valid flow reports no violation"
    );
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
    assert_eq!(
        registry.removed_end(),
        Some(Some(ExecEnd::Code(3))),
        "the entry leaves with the status of the command"
    );
}

/// The registry entry carries the process while the command runs.
///
/// The entry stands before the spawn and takes the process number after
/// it. It leaves the table after the status.
///
/// Falsification: drop the `mark_running` call in
/// `TerminalProvider::handle` (`src/provider.rs`). The process number
/// assertion then goes RED.
#[tokio::test]
async fn the_entry_carries_the_running_process() {
    let fixture = Fixture::start();
    fixture.start_command("sleep 30").await;
    let pgid = fixture.wait_for_group().await;
    assert!(pgid > 1, "the entry names a process group");

    let entry = fixture.registry.entry().expect("the entry must stand");
    assert_eq!(entry.command, "sleep 30", "the entry holds the joined text");
    assert!(entry.pid.is_some(), "the entry holds the process number");
    assert!(!entry.ending, "the entry runs while the command runs");
    assert_eq!(
        entry.pgid,
        Some(pgid),
        "the entry holds the group of the command"
    );

    fixture.send(&ExecMsg::Stop {}).await;
    let registry = Arc::clone(&fixture.registry);
    fixture.finish().await;
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
    assert!(group_ended(pgid).await, "the command must end");
}

/// A message before the start message closes the Session.
///
/// The provider reads one start message first. Every other message is a
/// protocol violation, and the Service closes the Session.
///
/// Falsification: let `read_start` (`src/provider.rs`) ignore a message
/// that is not the start. The violation assertion then goes RED.
#[tokio::test]
async fn message_before_start_closes_the_session() {
    let fixture = Fixture::start();
    fixture
        .send(&ExecMsg::Output {
            fd: FD_STDOUT,
            data: b"from the controller".to_vec(),
        })
        .await;
    let log = Arc::clone(&fixture.log);
    let registry = Arc::clone(&fixture.registry);
    fixture.finish().await;

    assert!(
        log.violation.load(Ordering::SeqCst),
        "a message before the start breaks the protocol"
    );
    assert!(log.messages().is_empty(), "the Target answers nothing");
    assert_eq!(registry.len(), 0, "the Target starts no process");
    assert_eq!(
        registry.removed_end(),
        None,
        "the Target registers no entry at all"
    );
}

/// A second start message closes the Session.
///
/// Falsification: let the data arm of `inbound` (`src/provider.rs`)
/// ignore a second start. The violation assertion then goes RED.
#[tokio::test]
async fn second_start_closes_the_session() {
    let fixture = Fixture::start();
    fixture.start_command("sleep 30").await;
    let pgid = fixture.wait_for_group().await;

    fixture.start_command("id").await;
    let log = Arc::clone(&fixture.log);
    let registry = Arc::clone(&fixture.registry);
    fixture.finish().await;

    assert!(
        log.violation.load(Ordering::SeqCst),
        "a second start breaks the protocol"
    );
    assert!(
        group_ended(pgid).await,
        "the process group of the exec must end with the Session"
    );
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
}

/// The stop message ends the process group.
///
/// The Controller asks for the end. The Target signals the group, waits
/// for the status, and reports it.
///
/// Falsification: let the stop arm of `inbound` (`src/provider.rs`)
/// answer `Inbound::Continue`. The case then waits for a command of 30
/// seconds and goes RED at the bound.
#[tokio::test]
async fn stop_ends_the_process_group() {
    let fixture = Fixture::start();
    fixture.start_command("sleep 30").await;
    let pgid = fixture.wait_for_group().await;
    assert!(group_lives(pgid), "the command runs");

    fixture.send(&ExecMsg::Stop {}).await;
    let log = Arc::clone(&fixture.log);
    let registry = Arc::clone(&fixture.registry);
    fixture.finish().await;

    assert!(
        group_ended(pgid).await,
        "the stop must end the process group"
    );
    assert_eq!(
        log.exit(),
        Some(ExecMsg::Exit {
            code: None,
            signal: Some(libc::SIGTERM),
        }),
        "the Controller reads the signal of the end"
    );
    assert!(log.closed.load(Ordering::SeqCst), "the stream must close");
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
}

/// The close of the stream ends the process group.
///
/// Falsification: let the closed arm of `inbound` (`src/provider.rs`)
/// answer `Inbound::Continue`. The case then waits for a command of 30
/// seconds and goes RED at the bound.
#[tokio::test]
async fn stream_close_ends_the_process_group() {
    let fixture = Fixture::start();
    fixture.start_command("sleep 30").await;
    let pgid = fixture.wait_for_group().await;

    fixture
        .events
        .send(ExecEvent::Closed)
        .await
        .expect("the provider must read the close");
    let registry = Arc::clone(&fixture.registry);
    fixture.finish().await;

    assert!(
        group_ended(pgid).await,
        "the close must end the process group"
    );
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
}

/// The ask of the Service ends the process group.
///
/// A revoke and the stop of the Service raise that ask through the
/// registry. The provider ends its group and reports the signal.
///
/// Falsification: drop the `wait_for_end` arm of `relay`
/// (`src/provider.rs`). The case then waits for a command of 30 seconds
/// and goes RED at the bound.
#[tokio::test]
async fn service_ask_ends_the_process_group() {
    let fixture = Fixture::start();
    fixture.start_command("sleep 30").await;
    let pgid = fixture.wait_for_group().await;

    fixture.registry.ask_end();
    let log = Arc::clone(&fixture.log);
    let registry = Arc::clone(&fixture.registry);
    fixture.finish().await;

    assert!(
        group_ended(pgid).await,
        "the ask must end the process group"
    );
    assert_eq!(
        log.exit(),
        Some(ExecMsg::Exit {
            code: None,
            signal: Some(libc::SIGTERM),
        }),
        "the Controller reads the signal before the stream closes"
    );
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
}

/// A working directory that does not exist starts no process.
///
/// The Controller reads the code of the refusal. The registry stays
/// empty, so no entry and no process exist.
///
/// Falsification: let `TerminalProvider::handle` (`src/provider.rs`)
/// register the entry before the check of the directory. The registry
/// assertion then goes RED.
#[tokio::test]
async fn cwd_error_starts_no_process() {
    let fixture = Fixture::start();
    fixture
        .send(&ExecMsg::Start {
            words: vec!["pwd".to_string()],
            cwd: Some("/no-such-directory-of-a-test".to_string()),
        })
        .await;
    let log = Arc::clone(&fixture.log);
    let registry = Arc::clone(&fixture.registry);
    fixture.finish().await;

    assert_eq!(
        log.messages(),
        vec![ExecMsg::Error {
            code: "cwd_missing".to_string(),
        }],
        "the Controller reads the code of the refusal"
    );
    assert!(log.closed.load(Ordering::SeqCst), "the stream must close");
    assert!(
        !log.violation.load(Ordering::SeqCst),
        "a bad directory is no protocol violation"
    );
    assert_eq!(registry.len(), 0, "the Target starts no process");
    assert_eq!(registry.removed_end(), None, "the Target registers nothing");
}

/// A registry that takes no entry starts no process.
///
/// The Controller reads the spawn refusal. No process starts.
///
/// Falsification: let `TerminalProvider::handle` (`src/provider.rs`)
/// spawn the command when the registry refuses. The refusal assertion
/// then reads a started message and goes RED.
#[tokio::test]
async fn full_registry_starts_no_process() {
    let fixture = Fixture::start();
    fixture.registry.full.store(true, Ordering::SeqCst);
    fixture.start_command("echo hello").await;
    let log = Arc::clone(&fixture.log);
    let registry = Arc::clone(&fixture.registry);
    fixture.finish().await;

    assert_eq!(
        log.messages(),
        vec![ExecMsg::Error {
            code: CODE_SPAWN_FAILED.to_string(),
        }],
        "the Controller reads the code of the refusal"
    );
    assert_eq!(registry.len(), 0, "the Target starts no process");
}

/// Every message of the peer returns its bytes as credit.
///
/// The provider reports the bytes of each message that it took, so the
/// Controller can send again.
///
/// Falsification: drop the `consumed` call of `read_start`
/// (`src/provider.rs`). The count then stays under the length of the
/// start message and the case goes RED.
#[tokio::test]
async fn every_inbound_message_returns_its_credit() {
    let fixture = Fixture::start();
    let start = ExecMsg::Start {
        words: vec!["echo hello".to_string()],
        cwd: None,
    };
    let start_len = encode(&start).expect("the message must encode").len();
    fixture.send(&start).await;
    let log = Arc::clone(&fixture.log);
    fixture.finish().await;

    assert_eq!(
        log.consumed.load(Ordering::SeqCst) as usize,
        start_len,
        "the provider reports the bytes of the start message"
    );
}
