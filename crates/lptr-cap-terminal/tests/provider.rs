//! Tests of the terminal provider with in-memory ports.
//!
//! The two ports stand for the stream and for the process registry of
//! the Service. Each case drives the provider through them, so the case
//! reads exactly what a Controller would read.

use lptr_cap_terminal::port::{
    ExecEvent, ExecEvents, ExecStream, ProcessPort, ProcessRefused, StreamGone,
};
use lptr_cap_terminal::spawn::{
    END_BOUND, END_GRACE, END_LAST_STEP, ExecEnd, FALLBACK_SHELL, LoginShell, SpawnError,
    group_lives,
};
use lptr_cap_terminal::wire::{ExecMsg, FD_STDERR, FD_STDOUT, decode, encode};
use lptr_cap_terminal::{CODE_SPAWN_FAILED, TerminalProvider};
use std::collections::HashMap;
use std::future::Future;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::sync::{Notify, mpsc};

/// The bound of one step of a case.
const STEP: Duration = Duration::from_secs(15);

/// The wait of a case for one step of the Target.
///
/// The step is the exit of a shell and the read of its process group.
/// Both take milliseconds.
const STEP_SHORT: Duration = Duration::from_millis(500);

/// The room that a case gives the scheduler of the host.
///
/// A bound of this feature is a bound of the Target. The case reads it
/// from the outside, so it adds this room and no more.
const MARGIN: Duration = Duration::from_millis(300);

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
    /// Whether every output message of the provider waits.
    ///
    /// A Controller that grants no credit holds the output of the
    /// Target this way. The other messages still pass, so a case
    /// reads the start and the end of the command.
    holding_output: AtomicBool,
    /// How many output sends met the hold.
    held: AtomicU32,
    /// Whether the exit message of the provider waits.
    ///
    /// A Controller that grants no credit holds the last message of a
    /// command this way.
    holding_exit: AtomicBool,
    /// Whether the start message of the provider waits.
    ///
    /// A case holds that message and ends the stream while it waits.
    /// The send then fails, as it does for a Session that is gone.
    holding_start: AtomicBool,
    /// The wake-up of a send that waits.
    release: Notify,
    /// A flag that never stands. Every other message passes at once.
    never_holds: AtomicBool,
}

impl StreamLog {
    /// Hold every output message of the provider.
    fn hold_output(&self) {
        self.holding_output.store(true, Ordering::SeqCst);
    }

    /// End the stream of the Controller.
    ///
    /// Every send of the provider fails after this call. The Session
    /// of the Controller is gone.
    fn drop_stream(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }

    /// Hold the exit message of the provider.
    fn hold_exit(&self) {
        self.holding_exit.store(true, Ordering::SeqCst);
    }

    /// Hold the start message of the provider.
    fn hold_start(&self) {
        self.holding_start.store(true, Ordering::SeqCst);
    }

    /// Let every held message of the provider pass.
    fn release(&self) {
        self.holding_output.store(false, Ordering::SeqCst);
        self.holding_exit.store(false, Ordering::SeqCst);
        self.holding_start.store(false, Ordering::SeqCst);
        self.release.notify_waiters();
    }

    /// Wait until one output send met the hold.
    async fn wait_for_a_held_send(&self) {
        let deadline = std::time::Instant::now() + STEP;
        while std::time::Instant::now() < deadline {
            if self.held.load(Ordering::SeqCst) > 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("one output of the command must meet the hold");
    }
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

/// The events that a case sends to the provider.
///
/// The port follows the rule of the Service: no event follows a close.
struct FakeEvents {
    /// The events that the case sends to the provider.
    inbound: mpsc::Receiver<ExecEvent>,
    /// Whether the stream closed.
    closed: bool,
    /// How many times the provider read this port.
    reads: Arc<AtomicU32>,
}

impl ExecEvents for FakeEvents {
    fn recv(&mut self) -> impl Future<Output = Option<ExecEvent>> + Send {
        self.reads.fetch_add(1, Ordering::SeqCst);
        async move {
            if self.closed {
                return None;
            }
            let event = self.inbound.recv().await;
            if matches!(event, None | Some(ExecEvent::Closed)) {
                self.closed = true;
            }
            event
        }
    }
}

/// A stream that a case drives.
struct FakeStream {
    /// What the provider wrote.
    log: Arc<StreamLog>,
}

impl ExecStream for FakeStream {
    fn send(&self, body: Vec<u8>) -> impl Future<Output = Result<(), StreamGone>> + Send {
        let log = Arc::clone(&self.log);
        async move {
            let message = decode(&body).expect("the provider must send a valid body");
            // A Controller without credit holds the output here. The
            // call is cancel safe: a dropped call writes nothing.
            let holds = match message {
                ExecMsg::Output { .. } => &log.holding_output,
                ExecMsg::Exit { .. } => &log.holding_exit,
                ExecMsg::Started { .. } => &log.holding_start,
                _ => &log.never_holds,
            };
            loop {
                let waiting = log.release.notified();
                if !holds.load(Ordering::SeqCst) {
                    break;
                }
                log.held.fetch_add(1, Ordering::SeqCst);
                waiting.await;
            }
            if log.closed.load(Ordering::SeqCst) {
                return Err(StreamGone);
            }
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
    /// When the end of the process is due, after the first ask.
    deadline: Mutex<Option<tokio::time::Instant>>,
    /// The wake-up of the provider that waits for that ask.
    wake: Notify,
    /// Whether the registry refuses every entry.
    full: AtomicBool,
    /// The reasons of the commands that did not start.
    refused: Mutex<Vec<String>>,
    /// The file that the command of a case writes at its start.
    ///
    /// A case of the spawn order names one. The registration then
    /// holds for one step and watches that file.
    marker: Mutex<Option<PathBuf>>,
    /// Whether the marker stood while the registration ran.
    marker_at_register: AtomicBool,
    /// Whether one registration watched the marker.
    watched: AtomicBool,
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

    /// Watch one marker file at the next registration.
    ///
    /// The command of the case writes that file at its start. The
    /// registration holds for one step and reads the file.
    fn watch_marker(&self, path: &Path) {
        *self.marker.lock().unwrap_or_else(PoisonError::into_inner) = Some(path.to_path_buf());
    }

    /// Hold one registration and watch the marker of the case.
    ///
    /// The call returns after one step. It records whether the
    /// command wrote its marker inside that step. The Service spawns
    /// the command after the registration, so no marker may stand.
    fn hold_for_marker(&self) {
        let Some(path) = self
            .marker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
        else {
            return;
        };
        self.watched.store(true, Ordering::SeqCst);
        let deadline = std::time::Instant::now() + STEP_SHORT;
        while std::time::Instant::now() < deadline {
            if path.exists() {
                self.marker_at_register.store(true, Ordering::SeqCst);
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Whether the command ran before its entry stood.
    fn marker_at_register(&self) -> bool {
        self.marker_at_register.load(Ordering::SeqCst)
    }

    /// Whether one registration watched the marker of the case.
    fn watched(&self) -> bool {
        self.watched.load(Ordering::SeqCst)
    }

    /// The reason of the first command that did not start.
    fn refusal(&self) -> Option<String> {
        self.refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .first()
            .cloned()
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
    ///
    /// The ask takes the standard bound of one end.
    fn ask_end(&self) {
        self.ask_end_by(tokio::time::Instant::now() + END_BOUND);
    }

    /// Ask every process of this registry to end before one deadline.
    ///
    /// The Service records one deadline per end. The provider reads it
    /// and builds every step of the end from it.
    fn ask_end_by(&self, deadline: tokio::time::Instant) {
        self.record(deadline);
        self.asked.store(true, Ordering::SeqCst);
        self.wake.notify_waiters();
    }

    /// Record the deadline of the end, when no caller recorded one.
    ///
    /// The call returns the deadline that stands after it.
    fn record(&self, deadline: tokio::time::Instant) -> tokio::time::Instant {
        let mut due = self.deadline.lock().unwrap_or_else(PoisonError::into_inner);
        *due.get_or_insert(deadline)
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
        // A case of the spawn order holds the registration here. The
        // command of this entry must not run before the call.
        self.state.hold_for_marker();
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

    fn finish(&self, id: &str) -> tokio::time::Instant {
        if let Some(entry) = self
            .state
            .entries
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(id)
        {
            entry.ending = true;
        }
        self.state.record(tokio::time::Instant::now() + END_BOUND)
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

    fn refused(&self, reason: &str) {
        self.state
            .refused
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(reason.to_string());
    }

    fn wait_for_end(&self, _id: &str) -> impl Future<Output = tokio::time::Instant> + Send {
        let state = Arc::clone(&self.state);
        async move {
            loop {
                let waiting = state.wake.notified();
                if state.asked.load(Ordering::SeqCst) {
                    return state.record(tokio::time::Instant::now() + END_BOUND);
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
    /// How many times the provider read the events of the stream.
    reads: Arc<AtomicU32>,
    /// The task of the provider.
    task: tokio::task::JoinHandle<()>,
    /// The home of the commands of this case.
    _home: tempfile::TempDir,
}

impl Fixture {
    /// Start a provider that runs the standard shell.
    fn start() -> Self {
        Self::start_with_shell(PathBuf::from(FALLBACK_SHELL))
    }

    /// Start a provider that runs one shell.
    fn start_with_shell(shell: PathBuf) -> Self {
        let home = tempfile::TempDir::new().expect("the home must exist");
        let user = LoginShell {
            shell,
            home: home.path().to_path_buf(),
            name: "tester".to_string(),
        };
        let (events, inbound) = mpsc::channel(16);
        let log = Arc::new(StreamLog::default());
        let registry = Arc::new(RegistryState::default());
        let stream = FakeStream {
            log: Arc::clone(&log),
        };
        let reads = Arc::new(AtomicU32::new(0));
        let source = FakeEvents {
            inbound,
            closed: false,
            reads: Arc::clone(&reads),
        };
        let port = FakeRegistry {
            state: Arc::clone(&registry),
        };
        let task = tokio::spawn(async move {
            TerminalProvider::new(user)
                .handle(stream, source, port)
                .await;
        });
        Self {
            events,
            log,
            registry,
            reads,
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

    /// Send one start message that carries the command as one word.
    ///
    /// The provider joins the words of a command with one space. A
    /// command with quotation of its own therefore reaches the shell
    /// unchanged.
    async fn start_one_word(&self, command: &str) {
        self.send(&ExecMsg::Start {
            words: vec![command.to_string()],
            cwd: None,
        })
        .await;
    }

    /// Send one start message with the given command.
    async fn start_command(&self, command: &str) {
        self.send(&ExecMsg::Start {
            words: command.split(' ').map(str::to_string).collect(),
            cwd: None,
        })
        .await;
    }

    /// End the task of the provider where it stands.
    ///
    /// The Service drops that task when the Session of the command
    /// ends. The call returns after the drop is complete.
    async fn abort(self) {
        let task = self.task;
        task.abort();
        let _ = task.await;
    }

    /// Wait until the provider ends its work.
    async fn finish(self) {
        tokio::time::timeout(STEP, self.task)
            .await
            .expect("the provider must end inside the bound")
            .expect("the provider task must not panic");
    }

    /// Wait until the provider sent the exit message of its command.
    ///
    /// The call returns the time that the wait took. It panics at the
    /// bound, so no case waits without an end.
    async fn wait_for_exit(&self, bound: Duration) -> Duration {
        let started = std::time::Instant::now();
        while started.elapsed() < bound {
            if self.log.exit().is_some() {
                return started.elapsed();
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the command must report its end inside {bound:?}");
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

/// The entry of a command stands before the spawn of that command.
///
/// The Service registers the entry first. A revoke and a Service stop
/// therefore reach every process, and the table never misses a
/// running command.
///
/// The case holds the registration for one step. The command writes a
/// marker file at its start, and no marker may stand inside that
/// step. The marker appears after the registration, so the command of
/// the entry really ran.
///
/// Falsification: spawn the command before the `registry.register`
/// call in `TerminalProvider::handle` (`src/provider.rs`). The marker
/// then stands while the registration runs, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_entry_stands_before_the_spawn() {
    let files = tempfile::TempDir::new().expect("the directory must exist");
    let marker = files.path().join("started");
    let fixture = Fixture::start();
    fixture.registry.watch_marker(&marker);

    fixture
        .start_one_word(&format!("touch {}; sleep 30", marker.display()))
        .await;
    let pgid = fixture.wait_for_group().await;

    assert!(
        fixture.registry.watched(),
        "the registration must watch the marker"
    );
    assert!(
        !fixture.registry.marker_at_register(),
        "the command must not run before its entry stands"
    );
    assert!(
        marker_within(&marker, STEP).await,
        "the command of the entry must run"
    );
    let entry = fixture.registry.entry().expect("the entry must stand");
    assert!(entry.pid.is_some(), "the entry holds the process number");

    fixture.send(&ExecMsg::Stop {}).await;
    let registry = Arc::clone(&fixture.registry);
    fixture.finish().await;
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
    assert!(group_ended(pgid).await, "the command must end");
}

/// Wait until one file of a command stands.
async fn marker_within(path: &Path, bound: Duration) -> bool {
    let deadline = std::time::Instant::now() + bound;
    while std::time::Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    path.exists()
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

/// A stalled send still takes the stop of the Controller.
///
/// The Controller grants no credit, so the output of the command waits.
/// It then asks for the end. The provider reads that message while the
/// send waits, and it ends the process group.
///
/// Falsification: send the waiting body outside the `select!` of
/// `relay` (`src/provider.rs`), the shape before this fix. The stop
/// then waits for the credit and the group runs on. The case goes RED
/// at the end of the group.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_send_takes_the_stop_of_the_controller() {
    let fixture = Fixture::start();
    // The output of the Target waits from the first byte.
    fixture.log.hold_output();
    fixture.start_command("echo hold; sleep 600").await;
    let pgid = fixture.wait_for_group().await;
    fixture.log.wait_for_a_held_send().await;

    fixture.send(&ExecMsg::Stop {}).await;

    let ended = group_ended(pgid).await;
    // The last message of the command needs the stream again.
    fixture.log.release();
    let log = Arc::clone(&fixture.log);
    let registry = Arc::clone(&fixture.registry);
    fixture.finish().await;

    assert!(ended, "the stop must end the group while a send waits");
    assert_eq!(
        log.exit(),
        Some(ExecMsg::Exit {
            code: None,
            signal: Some(15),
        }),
        "the Controller reads the signal of the end"
    );
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
}

/// A stalled send still takes the end ask of the Service.
///
/// A revoke and the stop of the Service raise the end ask. The
/// Controller grants no credit at that moment, so the output of the
/// command waits. The provider reads the ask and ends the group.
///
/// Falsification: send the waiting body outside the `select!` of
/// `relay` (`src/provider.rs`). The ask then waits for the credit and
/// the case goes RED at the end of the group.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_send_takes_the_end_ask_of_the_service() {
    let fixture = Fixture::start();
    fixture.log.hold_output();
    fixture.start_command("echo hold; sleep 600").await;
    let pgid = fixture.wait_for_group().await;
    fixture.log.wait_for_a_held_send().await;

    fixture.registry.ask_end();

    let ended = group_ended(pgid).await;
    fixture.log.release();
    let log = Arc::clone(&fixture.log);
    let registry = Arc::clone(&fixture.registry);
    fixture.finish().await;

    assert!(ended, "the ask must end the group while a send waits");
    assert_eq!(
        log.exit(),
        Some(ExecMsg::Exit {
            code: None,
            signal: Some(15),
        }),
        "the Controller reads the signal of the end"
    );
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
}

/// A Controller that holds the exit message keeps no entry.
///
/// The last message of a command needs credit of the peer. A peer that
/// grants none would hold the entry of the registry. The send carries
/// its own bound, so the entry leaves after that bound.
///
/// Falsification: drop the `timeout` around the send of the exit
/// message in `TerminalProvider::handle` (`src/provider.rs`). The entry
/// then stays and the case goes RED at its bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_exit_message_still_drops_the_entry() {
    let fixture = Fixture::start();
    // The exit message of the Target waits from the start.
    fixture.log.hold_exit();
    fixture.start_command("sleep 0.2").await;
    fixture.wait_for_group().await;

    let registry = Arc::clone(&fixture.registry);
    let started = std::time::Instant::now();
    // One deadline covers the send of the exit message, the close of
    // the stream, and the entry. The registry records it when the
    // command ends.
    let deadline = started + END_BOUND + MARGIN;
    while registry.len() > 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the entry must leave the registry after the bound of the send"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let took = started.elapsed();
    assert!(
        took >= END_GRACE,
        "the send of the exit message must hold its whole bound: {took:?}"
    );

    fixture.log.release();
    fixture.finish().await;
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
}

/// The end of a command follows the deadline of the registry.
///
/// The Service records one deadline for one end. The provider reads
/// that deadline through its port. The second signal comes one last
/// step before it. A shorter deadline therefore gives a shorter end,
/// and no stage of the provider adds a bound of its own.
///
/// Falsification: build the deadline of `begin_end` from
/// `tokio::time::Instant::now() + END_BOUND` in `src/provider.rs`. The
/// second signal then comes five seconds after the ask. The case goes
/// RED at the deadline of this end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_follows_the_deadline_of_the_registry() {
    /// The whole end of this case, from the ask.
    const SHORT_END: Duration = Duration::from_secs(2);

    let fixture = Fixture::start();
    // The command keeps the first signal. The second signal ends it.
    fixture.start_command("trap '' TERM; sleep 30").await;
    let pgid = fixture.wait_for_group().await;

    let registry = Arc::clone(&fixture.registry);
    let asked = std::time::Instant::now();
    fixture
        .registry
        .ask_end_by(tokio::time::Instant::now() + SHORT_END);
    while registry.len() > 0 {
        assert!(
            asked.elapsed() < SHORT_END + MARGIN,
            "the entry must leave inside the deadline of this end"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let took = asked.elapsed();

    assert!(
        took >= SHORT_END - END_LAST_STEP,
        "the second signal waits for its step of the deadline: {took:?}"
    );
    assert_eq!(
        fixture.log.exit(),
        Some(ExecMsg::Exit {
            code: None,
            signal: Some(libc::SIGKILL),
        }),
        "the Controller reads the signal of the second step"
    );

    fixture.finish().await;
    assert!(group_ended(pgid).await, "the command must end");
}

/// A member that closed the pipes of the command meets the end.
///
/// The shell can start a member that writes nowhere. The pipes of the
/// command then end with the shell. The end of the pipes is therefore
/// no report about the process group. The relay reads that group in
/// the operating system.
///
/// Falsification: let `group_member_lives` (`src/spawn.rs`) answer
/// false for every group. The member then survives the command and the
/// case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_with_closed_pipes_meets_the_end() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("member.pid");
    let fixture = Fixture::start();
    // The member holds no pipe of the command. The shell writes the
    // number of that member and exits with the code 0. That order
    // holds on every host: the number stands before the end starts.
    fixture
        .start_one_word(&format!(
            "sh -c 'sleep 30' >/dev/null 2>&1 & echo $! > {}; exit 0",
            pid_file.display()
        ))
        .await;
    let pgid = fixture.wait_for_group().await;
    let member = member_pid(&pid_file).await;

    let log = Arc::clone(&fixture.log);
    let registry = Arc::clone(&fixture.registry);
    let took = fixture.wait_for_exit(END_BOUND).await;
    let gone = process_gone_within(member, END_GRACE).await;
    end_process(member);
    fixture.finish().await;

    assert!(gone, "the member of the group must meet the end sequence");
    assert!(
        took < END_GRACE,
        "the member takes the first signal, so the command ends inside the grace: {took:?}"
    );
    assert_eq!(
        log.exit(),
        Some(ExecMsg::Exit {
            code: Some(0),
            signal: None,
        }),
        "the command carries the status of its shell"
    );
    assert!(
        group_ended(pgid).await,
        "no member of the group outlives the command"
    );
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
}

/// A member that keeps the first signal meets the second one.
///
/// The member holds no pipe of the command and it ignores SIGTERM.
/// The relay therefore reads the process group until the last step of
/// the deadline. The second signal ends the member there.
///
/// Falsification: let `group_member_lives` (`src/spawn.rs`) answer
/// false for every group. The relay then ends with the pipes, the
/// member keeps its own life, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deaf_member_with_closed_pipes_meets_the_second_signal() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("member.pid");
    let fixture = Fixture::start();
    // The member keeps the first signal and holds no pipe. The shell
    // writes the number of that member and exits with the code 0.
    fixture
        .start_one_word(&format!(
            "(trap '' TERM; while true; do sleep 1; done) </dev/null >/dev/null 2>&1 &              echo $! > {}; exit 0",
            pid_file.display()
        ))
        .await;
    let pgid = fixture.wait_for_group().await;
    let member = member_pid(&pid_file).await;

    let registry = Arc::clone(&fixture.registry);
    let took = fixture.wait_for_exit(END_BOUND + MARGIN).await;
    let gone = process_gone_within(member, END_LAST_STEP).await;
    end_process(member);
    fixture.finish().await;

    assert!(gone, "the second signal must end the member");
    assert!(
        took >= END_GRACE,
        "the second signal comes at the last step of the deadline: {took:?}"
    );
    assert!(
        group_ended(pgid).await,
        "no member of the group outlives the command"
    );
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
}

/// The second signal comes on time when no read of the group answers.
///
/// The relay reads the process group between the steps of the end.
/// This case holds every place of that read, so each one waits for a
/// place and answers at its bound. The relay keeps its schedule. The
/// deaf member of the group meets the second signal one last step
/// before the deadline.
///
/// Falsification: drop the bound of `scan_group` (`src/spawn.rs`). The
/// read of the group then waits for a place with no end. The relay
/// starts no end sequence, the member lives on, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_second_signal_comes_on_time_without_a_read_of_the_group() {
    let places = lptr_cap_terminal::spawn::hold_the_table_reads()
        .await
        .expect("the places of the read must stand");

    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("member.pid");
    let fixture = Fixture::start();
    // The member keeps the first signal and holds no pipe. The shell
    // writes the number of that member and exits with the code 0.
    fixture
        .start_one_word(&format!(
            "(trap '' TERM; while true; do sleep 1; done) </dev/null >/dev/null 2>&1 &              echo $! > {}; exit 0",
            pid_file.display()
        ))
        .await;
    let pgid = fixture.wait_for_group().await;
    let member = member_pid(&pid_file).await;
    let watched = u32::try_from(member).expect("the number of the member must fit");

    // The end starts at the exit of the shell, which follows the
    // number of the member at once.
    let started = std::time::Instant::now();
    let mut gone_at = None;
    while started.elapsed() < END_BOUND + MARGIN {
        if !process_lives(watched) {
            gone_at = Some(started.elapsed());
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    end_process(member);
    let registry = Arc::clone(&fixture.registry);
    places.release();

    let gone_at = gone_at.expect("the second signal must end the member");
    assert!(
        gone_at >= END_GRACE - MARGIN,
        "the second signal waits for its step of the deadline: {gone_at:?}"
    );
    assert!(
        gone_at < END_GRACE + MARGIN,
        "the second signal comes one last step before the deadline: {gone_at:?}"
    );
    fixture.finish().await;
    assert!(
        group_ended(pgid).await,
        "no member of the group outlives the command"
    );
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
}

/// A member that holds the pipes and keeps the first signal.
///
/// The member of the group writes into the pipes of the command and
/// ignores SIGTERM. The Controller grants no credit for that output,
/// so the pipes report no end. The relay stops that wait at the last
/// step of the deadline. It sends the second signal and reports the
/// end of the command before the deadline.
///
/// Falsification: drop `drain_at = drain_at.or(end.kill_at)` in the
/// branch of the shell in the relay (`src/provider.rs`). The relay
/// then holds its wait for the pipes to the deadline. The end of the
/// command comes one second later, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deaf_member_that_holds_the_pipes_meets_the_second_signal() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("member.pid");
    let fixture = Fixture::start();
    // The Controller grants no credit for the output of the command.
    fixture.log.hold_output();
    // The member writes into the pipes of the command, keeps the
    // first signal, and outlives its shell.
    fixture
        .start_one_word(&format!(
            "(trap '' TERM; while true; do echo tick; sleep 1; done) & echo $! > {}; exit 0",
            pid_file.display()
        ))
        .await;
    let pgid = fixture.wait_for_group().await;
    let member = member_pid(&pid_file).await;
    // The shell wrote that number and then exited.
    let started = std::time::Instant::now();
    fixture.log.wait_for_a_held_send().await;

    let registry = Arc::clone(&fixture.registry);
    let _ = fixture.wait_for_exit(END_BOUND + MARGIN).await;
    let took = started.elapsed();
    let gone = process_gone_within(member, END_LAST_STEP).await;
    end_process(member);
    fixture.log.release();
    fixture.finish().await;

    assert!(gone, "the second signal must end the member");
    assert!(
        took >= END_GRACE - MARGIN,
        "the second signal comes at the last step of the deadline: {took:?}"
    );
    assert!(
        took < END_BOUND - MARGIN,
        "the command reports its end before the deadline: {took:?}"
    );
    assert!(
        group_ended(pgid).await,
        "no member of the group outlives the command"
    );
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
}

/// A command without a member ends with no wait.
///
/// The shell of this command starts no other process. The read of the
/// process group answers at the exit of the shell, and the command
/// ends there. The end sequence of a group never runs.
///
/// Falsification: let `group_member_lives` (`src/spawn.rs`) answer
/// true for every group. The relay then runs its end sequence to the
/// deadline and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_command_without_a_member_ends_at_once() {
    /// The bound of the end of a command that leaves no member.
    const AT_ONCE: Duration = Duration::from_millis(500);

    let fixture = Fixture::start();
    fixture.start_command("echo done").await;
    let pgid = fixture.wait_for_group().await;

    let log = Arc::clone(&fixture.log);
    let took = fixture.wait_for_exit(END_BOUND).await;
    fixture.finish().await;

    assert!(
        took < AT_ONCE,
        "a command without a member ends with no wait: {took:?}"
    );
    assert_eq!(
        log.exit(),
        Some(ExecMsg::Exit {
            code: Some(0),
            signal: None,
        }),
        "the command carries the status of its shell"
    );
    assert_eq!(log.output(FD_STDOUT), b"done\n", "the output must arrive");
    assert!(group_ended(pgid).await, "the command must end");
}

/// A member that joins the group after the last read meets the last
/// signal.
///
/// The relay reads the process group at the exit of the shell. A
/// member can start after that read. A process of the group forks a
/// successor and ends between the two steps. The relay therefore
/// signals the whole group one last time before it reaps the shell.
///
/// The Controller of this case holds the output of the command. The
/// relay therefore stays in its loop after the read of the group. The
/// case then puts one process into that group and releases the
/// output.
///
/// Falsification: drop the last `signal_group` call before the reap in
/// `relay` (`src/provider.rs`). The joined process then keeps its own
/// life and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_joins_after_the_last_read_meets_the_last_signal() {
    let fixture = Fixture::start();
    // The Controller grants no credit for the output of the command.
    fixture.log.hold_output();
    fixture.start_command("echo hi").await;
    let pgid = fixture.wait_for_group().await;
    fixture.log.wait_for_a_held_send().await;
    // The shell wrote its line and ended. The relay read the group
    // once and found no member.
    tokio::time::sleep(STEP_SHORT).await;
    let ending = fixture.registry.entry().is_some_and(|entry| entry.ending);

    // The process joins the group of the command. The group ID still
    // stands, because the relay holds the shell unreaped.
    let mut member = std::process::Command::new("sleep")
        .arg("30")
        .process_group(pgid)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the process must join the group of the command");

    // The output passes now. The relay leaves its loop and signals the
    // group one last time.
    fixture.log.release();
    let log = Arc::clone(&fixture.log);
    let registry = Arc::clone(&fixture.registry);
    let _ = fixture.wait_for_exit(END_BOUND).await;
    let end = end_of_child(&mut member, END_GRACE).await;
    let _ = member.kill();
    let _ = member.wait();
    fixture.finish().await;

    assert!(
        !ending,
        "the command takes the path of a group without a member"
    );
    let end = end.expect("the last signal must end the joined process");
    assert_eq!(
        end.signal(),
        Some(libc::SIGKILL),
        "the last signal of the relay ends the member: {end:?}"
    );
    assert_eq!(
        log.exit(),
        Some(ExecMsg::Exit {
            code: Some(0),
            signal: None,
        }),
        "the command carries the status of its shell"
    );
    assert!(group_ended(pgid).await, "the group of the command must end");
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
}

/// Wait until one child of this process ends, to a bound.
///
/// The call returns nothing at the bound. A child that a signal ended
/// carries that number in its status.
async fn end_of_child(
    child: &mut std::process::Child,
    bound: Duration,
) -> Option<std::process::ExitStatus> {
    let deadline = std::time::Instant::now() + bound;
    while std::time::Instant::now() < deadline {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    None
}

/// A command that does not start names its reason to the Service.
///
/// The Controller reads one code. The Service writes the reason of
/// the refusal to its log. The person who runs the Service then reads
/// what stopped the command. No line of that path holds the
/// command.
///
/// Falsification: drop the `refused` call of
/// `TerminalProvider::handle` (`src/provider.rs`). The Service then
/// holds no reason and the case goes RED.
#[tokio::test]
async fn a_command_that_does_not_start_names_its_reason() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    // No shell stands at this path, so the spawn fails.
    let fixture = Fixture::start_with_shell(dir.path().join("no-shell"));
    fixture.start_command("echo hi").await;

    let log = Arc::clone(&fixture.log);
    let registry = Arc::clone(&fixture.registry);
    fixture.finish().await;

    let reason = registry.refusal().expect("the Service must hold a reason");
    assert_eq!(
        reason, "the shell did not start",
        "the reason names the fault of the Service: {reason}"
    );
    assert!(
        !reason.contains("echo"),
        "no reason holds the command: {reason}"
    );
    assert_eq!(
        log.messages(),
        vec![ExecMsg::Error {
            code: CODE_SPAWN_FAILED.to_string(),
        }],
        "the Controller reads the code of the refusal"
    );
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
}

/// The reason of a descriptor bound names the two numbers.
///
/// The bound of the open descriptors of the Service can pass the
/// sweep limit. The log of the Service then names both numbers, so
/// the person can raise or lower the bound.
///
/// Falsification: let `SpawnError::reason` answer one word for every
/// fault (`src/spawn.rs`). The case then finds no number and goes
/// RED.
#[test]
fn the_reason_of_a_descriptor_bound_names_the_two_numbers() {
    let error = SpawnError::DescriptorBound {
        bound: 2_000_000,
        limit: 1_048_576,
    };
    let reason = error.reason();
    assert!(
        reason.contains("2000000") && reason.contains("1048576"),
        "the reason names the bound and the limit: {reason}"
    );
}

/// A lost start message ends the command on the recorded deadline.
///
/// The send of the start message fails when the Session of the
/// Controller is gone. The command then ends through the normal
/// sequence. The deadline of the registry bounds the two signals, the
/// status of the shell, and the entry.
///
/// Falsification: give that path its own grace with `end_group` in
/// `TerminalProvider::handle` (`src/provider.rs`). The deaf member
/// then holds the command for five seconds and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_start_message_ends_the_command_on_the_deadline() {
    /// The deadline that the registry of this case records.
    const SHORT_END: Duration = Duration::from_secs(2);

    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("member.pid");
    let fixture = Fixture::start();
    // The start message of the provider waits here.
    fixture.log.hold_start();
    // The member keeps the first signal and holds no pipe.
    fixture
        .start_one_word(&format!(
            "(trap '' TERM; while true; do sleep 1; done) </dev/null >/dev/null 2>&1 &              echo $! > {}; exit 0",
            pid_file.display()
        ))
        .await;
    let pgid = fixture.wait_for_group().await;
    let member = member_pid(&pid_file).await;
    fixture.log.wait_for_a_held_send().await;

    // The Session of the Controller ends while the start message
    // waits. The Service records the deadline of the end.
    fixture.log.drop_stream();
    fixture
        .registry
        .record(tokio::time::Instant::now() + SHORT_END);
    let registry = Arc::clone(&fixture.registry);
    let started = std::time::Instant::now();
    fixture.log.release();
    fixture.finish().await;
    let took = started.elapsed();
    let gone = process_gone_within(member, MARGIN).await;
    end_process(member);

    assert!(gone, "the second signal must end the member");
    assert!(
        took < SHORT_END + MARGIN,
        "the command keeps the deadline of the registry: {took:?}"
    );
    assert!(
        group_ended(pgid).await,
        "no member of the group outlives the command"
    );
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
    assert!(
        registry.removed_end().is_some(),
        "the entry carries the status of its shell"
    );
}

/// A dropped provider leaves no process and no entry.
///
/// The task of a provider can go at any time. The Session of the
/// command ends, or the Service drops the task. The guard of the
/// command then signals the whole group, and the entry leaves the
/// registry.
///
/// Falsification: return at the start of `Drop for GroupGuard`
/// (`src/spawn.rs`). The child handle then ends the shell alone, the
/// member of the group survives, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_provider_leaves_no_process() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("member.pid");
    let fixture = Fixture::start();
    // The command holds one member of its group and waits.
    fixture
        .start_command(&format!(
            "sh -c 'echo $$ > {}; sleep 30' & sleep 30",
            pid_file.display()
        ))
        .await;
    let pgid = fixture.wait_for_group().await;
    let member = member_pid(&pid_file).await;
    let registry = Arc::clone(&fixture.registry);

    fixture.abort().await;
    let gone = process_gone_within(member, END_GRACE).await;
    end_process(member);

    assert!(gone, "the guard of the command must end its group");
    assert!(
        group_ended(pgid).await,
        "no member of the group outlives the task of the provider"
    );
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
}

/// Wait until one process of the operating system is gone.
async fn process_gone_within(pid: i32, bound: Duration) -> bool {
    let deadline = std::time::Instant::now() + bound;
    while std::time::Instant::now() < deadline {
        // SAFETY: `kill` takes two numbers and touches no memory of
        // this process. The signal number 0 sends nothing.
        if unsafe { libc::kill(pid, 0) } != 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// End one process of a case.
///
/// A case calls this before its assertions. A failed assertion
/// therefore leaves no process of this case on the host.
fn end_process(pid: i32) {
    // SAFETY: `kill` takes two numbers and touches no memory of this
    // process.
    unsafe { libc::kill(pid, libc::SIGKILL) };
}

/// Read the process number that a member of a group wrote.
async fn member_pid(path: &Path) -> i32 {
    let deadline = std::time::Instant::now() + STEP;
    while std::time::Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(path)
            && let Ok(pid) = text.trim().parse::<i32>()
        {
            return pid;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the member of the group must write its process number");
}

/// Report whether one process still stands.
///
/// A process that ended and waits for its owner still stands. The
/// probe signal reaches no process.
fn process_lives(pid: u32) -> bool {
    let Ok(id) = i32::try_from(pid) else {
        return false;
    };
    // SAFETY: `kill` takes two numbers and touches no memory of this
    // process. The signal number 0 sends nothing.
    unsafe { libc::kill(id, 0) == 0 }
}

/// The shell of a command stays a process until the last signal.
///
/// The shell leads the process group. The operating system frees the
/// group number after the owner reads the end of the shell. The relay
/// therefore leaves the shell for later, and it reads the end after
/// the last signal of the group. No signal of the command can reach a
/// group of another owner.
///
/// Falsification: read the end of the shell with `child.wait()` in the
/// relay of `src/provider.rs`. The shell then leaves the process table
/// at once and the first assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_shell_stays_a_process_until_the_last_signal() {
    let fixture = Fixture::start();
    // The shell exits at once. Its member keeps the first signal and
    // holds the pipes of the command.
    fixture
        .start_command("trap '' TERM; sleep 30 & exit 0")
        .await;
    let pgid = fixture.wait_for_group().await;
    let pid = fixture
        .registry
        .entry()
        .and_then(|entry| entry.pid)
        .expect("the entry must hold the process number");

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        process_lives(pid),
        "the shell must stand while the group can meet a signal"
    );
    // The shell ended, and a member of its group still runs. The
    // command therefore stands, and so does its entry.
    assert_eq!(
        fixture.registry.len(),
        1,
        "the entry stands while a member of the group lives"
    );
    // The stop starts the end of the group on every branch of this
    // feature.
    fixture.send(&ExecMsg::Stop {}).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        process_lives(pid),
        "the shell must stand while the second signal waits"
    );

    let registry = Arc::clone(&fixture.registry);
    fixture.finish().await;
    assert!(
        !process_lives(pid),
        "the relay must read the end of the shell after the last signal"
    );
    assert!(group_ended(pgid).await, "the command must end");
    assert_eq!(
        registry.len(),
        0,
        "the entry leaves after the group of the command is gone"
    );
}

/// A member that outlives the shell meets the end of the command.
///
/// A command is its process group. The shell can start a member and
/// exit. The relay then runs the end sequence on the group, and it
/// reports the status of the shell. No member of the group outlives
/// the command, and the entry of the registry leaves with it.
///
/// Falsification: drop the `begin_end` call of the shell branch in the
/// relay of `src/provider.rs`. The member then holds the pipes of the
/// command. The relay never ends, and the case goes RED at its bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_outlives_the_shell_meets_the_end() {
    let fixture = Fixture::start();
    // The shell starts one member and exits with the code 0.
    fixture.start_command("sleep 30 & exit 0").await;
    let pgid = fixture.wait_for_group().await;

    let log = Arc::clone(&fixture.log);
    let registry = Arc::clone(&fixture.registry);
    let took = fixture.wait_for_exit(END_BOUND).await;
    fixture.finish().await;

    assert!(
        took < END_GRACE,
        "the member takes the first signal, so the command ends inside the grace: {took:?}"
    );
    assert_eq!(
        log.exit(),
        Some(ExecMsg::Exit {
            code: Some(0),
            signal: None,
        }),
        "the command carries the status of its shell"
    );
    assert!(
        group_ended(pgid).await,
        "no member of the group outlives the command"
    );
    assert_eq!(registry.len(), 0, "the entry must leave the registry");
}

/// The end ask of the Service bounds the last message of a command.
///
/// One deadline covers the whole end: the two signals, the last
/// message, and the entry of the registry. A Controller that grants no
/// credit therefore holds the entry to that one deadline and no
/// longer.
///
/// Falsification: give the send of the exit message and the wait for
/// the events their own bounds in `TerminalProvider::handle`
/// (`src/provider.rs`). The entry then leaves after two bounds and the
/// case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_ask_bounds_the_last_message_of_the_command() {
    let fixture = Fixture::start();
    // The Controller holds the last message of the command.
    fixture.log.hold_exit();
    fixture.start_command("sleep 600").await;
    let pgid = fixture.wait_for_group().await;

    let registry = Arc::clone(&fixture.registry);
    let asked = std::time::Instant::now();
    fixture.registry.ask_end();
    while registry.len() > 0 {
        assert!(
            asked.elapsed() < END_BOUND + Duration::from_millis(500),
            "the entry must leave inside the deadline of the end ask"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let took = asked.elapsed();
    assert!(
        took >= END_GRACE,
        "the last message must hold its part of the deadline: {took:?}"
    );

    fixture.log.release();
    fixture.finish().await;
    assert!(group_ended(pgid).await, "the command must end");
}

/// A closed stream makes no busy loop in the relay.
///
/// The stream of a command reports one close and nothing after it. The
/// relay reads that close once and then leaves the branch. It waits
/// for the end of the group without work of its own.
///
/// Falsification: drop the `if !events_done` guard of the event branch
/// in the relay of `src/provider.rs`. The relay then reads the closed
/// stream in a loop and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_stream_makes_no_busy_loop() {
    let fixture = Fixture::start();
    // The command keeps the first signal, so the relay waits the whole
    // grace after the close.
    fixture.start_command("trap '' TERM; sleep 30").await;
    let pgid = fixture.wait_for_group().await;

    let before = fixture.reads.load(Ordering::SeqCst);
    fixture
        .events
        .send(ExecEvent::Closed)
        .await
        .expect("the provider must read the close");
    tokio::time::sleep(Duration::from_secs(2)).await;
    let after = fixture.reads.load(Ordering::SeqCst);
    assert!(
        after - before <= 4,
        "the relay must read the closed stream once: {} reads",
        after - before
    );

    fixture.finish().await;
    assert!(group_ended(pgid).await, "the command must end");
}
