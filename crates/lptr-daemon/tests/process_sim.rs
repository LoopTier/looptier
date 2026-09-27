//! Simulation tests of the stop of one process of the Service.
//!
//! The Target is a real Service with its process registry and its
//! terminal capability. The Controller end is a raw peer that the case
//! drives frame by frame. No real network takes part, and every
//! command is a real child process of the test.

mod common;

use common::exec::{ExecFixture, STEP};
use lptr_cap_terminal::spawn::{END_BOUND, group_lives};
use lptr_daemon::ProcessEntry;
use lptr_ipc::ProcessEnd;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The command of a case that runs until the Target ends it.
const RUNNING_COMMAND: &str = "sleep 600";

/// The command of a case that keeps the first signal.
///
/// The shell ignores SIGTERM. Its loop starts a new command after
/// every signal, so the process group stays alive. Only the second
/// signal ends the group.
const TRAPPED_COMMAND: &str = "trap '' TERM; while true; do sleep 600; done";

/// The command of a case whose shell ends before its group.
///
/// The shell starts one member in the background. It then ends with
/// the code 0. The member ignores SIGTERM and holds the output of the
/// command. Only the second signal ends the group.
const DETACHED_COMMAND: &str = "(trap '' TERM; while true; do sleep 600; done) & exit 0";

/// How long a case waits for the shell of a command to end.
///
/// The shell starts its member and ends at once. The bound covers
/// that work on a busy host.
const SHELL_EXIT_WAIT: Duration = Duration::from_secs(2);

/// How long a case waits for the end of one process group.
///
/// The entry of the command leaves the table after the group released
/// the output of the command. The last process of that group leaves
/// the process table of the system a moment later.
const GROUP_REAP: Duration = Duration::from_secs(2);

/// The number of the signal that asks a process to end.
const SIGTERM_NUMBER: i32 = 15;

/// The number of the signal that ends a process.
const SIGKILL_NUMBER: i32 = 9;

/// The grace between the two signals of one end.
const END_GRACE: Duration = Duration::from_secs(5);

/// Wait until one process group of the operating system is gone.
async fn group_gone_within(pgid: i32, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if !group_lives(pgid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    !group_lives(pgid)
}

/// Every running entry of the registry of the Target.
///
/// An entry stands before the spawn, and it carries its process group
/// after it. The call waits until `count` entries carry one.
async fn running_entries(fixture: &ExecFixture, count: usize) -> Vec<ProcessEntry> {
    let deadline = Instant::now() + STEP;
    loop {
        let entries = fixture.daemon.processes().list(None);
        let running: Vec<ProcessEntry> = entries
            .into_iter()
            .filter(|entry| entry.pgid.is_some())
            .collect();
        if running.len() == count {
            return running;
        }
        assert!(
            Instant::now() < deadline,
            "the registry must hold {count} running entries"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The one running entry of the registry of the Target.
async fn only_entry(fixture: &ExecFixture) -> ProcessEntry {
    running_entries(fixture, 1)
        .await
        .into_iter()
        .next()
        .expect("the registry must hold one running entry")
}

/// The process group of one running entry.
fn group_of(entry: &ProcessEntry) -> i32 {
    entry.pgid.expect("the running entry must carry its group")
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

/// The stop ends the process and the Controller reads the signal.
///
/// The Controller runs one command. The owner of the Target stops it
/// by its registry identifier. The stop answers the number of the
/// first signal. The exec of the Controller reads the same number,
/// and the process group of the command is gone.
///
/// Falsification: drop the `self.finish(id)` call of
/// `ProcessRegistry::stop` (`src/process/registry.rs`). The Target
/// then signals nothing, the stop waits to its bound, and the case
/// goes RED at the exit message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the Service refuses the earlier exec form on the wire; this test leaves with that form"]
async fn stop_delivers_signal_to_controller_exec() {
    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    fixture.start_command(stream_id, RUNNING_COMMAND).await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );
    let entry = only_entry(&fixture).await;
    let group = group_of(&entry);
    assert!(group_lives(group), "the process group of the command runs");

    // The stop runs beside the Controller. The Controller reads the
    // messages of its command while the Target ends the process.
    let daemon = Arc::clone(&fixture.daemon);
    let id = entry.id.clone();
    let started = Instant::now();
    let stop = tokio::spawn(async move { daemon.stop_process(&id).await });

    let answer = tokio::time::timeout(STEP, stop)
        .await
        .expect("the stop must answer inside the bound")
        .expect("the stop task must not panic");
    let took = started.elapsed();
    // The read below runs after the answer of the stop. The entry is
    // therefore gone when the stop answers.
    let entry_stands = fixture.daemon.processes().get(&entry.id).is_some();
    let result = fixture.read_exec(stream_id).await;

    assert_eq!(
        answer,
        Ok(ProcessEnd::Signal {
            number: SIGTERM_NUMBER
        }),
        "the stop answers the signal that ended the process"
    );
    assert!(
        took < END_GRACE,
        "a command that ends on the first signal needs no second one: {took:?}"
    );
    assert_eq!(
        result.signal,
        Some(SIGTERM_NUMBER),
        "the exec of the Controller carries the same signal"
    );
    assert_eq!(result.code, None, "a signal ended the command");
    assert!(
        !entry_stands,
        "the entry leaves the table before the answer"
    );
    assert!(
        group_gone_within(group, GROUP_REAP).await,
        "no process of the group survives the stop"
    );
}

/// A process that keeps the first signal meets the second one.
///
/// The command ignores SIGTERM. The Target sends the second signal
/// five seconds later. The stop answers that number, and the Controller
/// reads it too.
///
/// This case measures the operation of the Service alone. The start of
/// a command line takes no part in it. The answer of the stop
/// therefore stands against the end bound itself, with no margin.
///
/// Falsification: pass the end `Signal { number: 15 }` to
/// `remove_ended` in `RegistryPort::remove` (`src/process/terminal.rs`). The stop then
/// answers the first signal and the case goes RED.
///
/// Second falsification: wait one more second before the answer of
/// `ProcessRegistry::stop` (`src/process/registry.rs`). The bound
/// assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the Service refuses the earlier exec form on the wire; this test leaves with that form"]
async fn stop_trapped_process_sigkill_after_five_seconds() {
    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    fixture.start_command(stream_id, TRAPPED_COMMAND).await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );
    // The shell installs its trap before the case asks for the end.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let entry = only_entry(&fixture).await;
    let group = group_of(&entry);

    let daemon = Arc::clone(&fixture.daemon);
    let id = entry.id.clone();
    let started = Instant::now();
    let stop = tokio::spawn(async move { daemon.stop_process(&id).await });

    let answer = tokio::time::timeout(STEP, stop)
        .await
        .expect("the stop must answer inside the bound")
        .expect("the stop task must not panic");
    let took = started.elapsed();
    // The read below runs after the answer of the stop. The entry is
    // therefore gone when the stop answers.
    let entry_stands = fixture.daemon.processes().get(&entry.id).is_some();
    let result = fixture.read_exec(stream_id).await;

    assert_eq!(
        answer,
        Ok(ProcessEnd::Signal {
            number: SIGKILL_NUMBER
        }),
        "the stop answers the second signal"
    );
    assert!(
        took >= END_GRACE,
        "the second signal comes after the grace: {took:?}"
    );
    assert!(
        took < END_BOUND,
        "the stop of a trapped process keeps the end bound: {took:?}"
    );
    assert_eq!(
        result.signal,
        Some(SIGKILL_NUMBER),
        "the exec of the Controller carries the second signal"
    );
    assert!(
        !entry_stands,
        "the entry leaves the table before the answer"
    );
    assert!(
        group_gone_within(group, GROUP_REAP).await,
        "no process of the group survives the second signal"
    );
}

/// The stop ends the group of a command whose shell already ended.
///
/// The shell of the command starts one member and ends with the code
/// 0. The member ignores SIGTERM and holds the output of the command.
/// A command is its process group, so the entry stands until that
/// member is gone.
///
/// The list of this Point holds that entry while the group lives.
/// The stop of the entry answers after the second signal ended the
/// group. The stop and the Controller both read the own code of the
/// shell: no signal ended the shell.
///
/// Falsification: answer `Signal { number: 15 }` for an end without a
/// signal in `ProcessRegistry::stop_owned`
/// (`src/process/registry.rs`), the fallback before the three ends. The
/// answer of the stop then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the Service refuses the earlier exec form on the wire; this test leaves with that form"]
async fn stop_ends_the_group_of_an_ended_shell() {
    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    fixture.start_command(stream_id, DETACHED_COMMAND).await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );
    let entry = only_entry(&fixture).await;
    let group = group_of(&entry);

    // The shell ends inside this wait. Its member keeps the process
    // group and the output of the command.
    tokio::time::sleep(SHELL_EXIT_WAIT).await;
    assert!(group_lives(group), "a member of the group runs");
    assert!(
        fixture.daemon.processes().get(&entry.id).is_some(),
        "the entry stands while the group holds the output"
    );
    // The list of the Point reads this table. The row of the command
    // therefore stands while the group of that command lives.
    assert!(
        fixture
            .daemon
            .processes()
            .list(None)
            .iter()
            .any(|listed| listed.id == entry.id),
        "the list holds the entry while the group lives"
    );

    let daemon = Arc::clone(&fixture.daemon);
    let id = entry.id.clone();
    let started = Instant::now();
    let stop = tokio::spawn(async move { daemon.stop_process(&id).await });

    let answer = tokio::time::timeout(STEP, stop)
        .await
        .expect("the stop must answer inside the bound")
        .expect("the stop task must not panic");
    let took = started.elapsed();
    // The read below runs after the answer of the stop. The entry is
    // therefore gone when the stop answers.
    let entry_stands = fixture.daemon.processes().get(&entry.id).is_some();
    let result = fixture.read_exec(stream_id).await;

    assert_eq!(
        answer,
        Ok(ProcessEnd::Exited { code: 0 }),
        "the shell ended with its own code, so the stop names that code"
    );
    assert!(
        took < END_BOUND,
        "the whole end of the command keeps one bound: {took:?}"
    );
    assert_eq!(result.code, Some(0), "the shell ended with its own code");
    assert_eq!(result.signal, None, "no signal ended the shell");
    assert!(
        !entry_stands,
        "the entry leaves the table before the answer"
    );
    assert!(
        group_gone_within(group, GROUP_REAP).await,
        "no member of the group survives the stop"
    );
}

/// The stop of an unknown identifier changes nothing.
///
/// The Target holds one running command. A stop of another identifier
/// answers the error, sends no signal, and leaves the entry in the
/// registry.
///
/// Falsification: answer `Ok(15)` for a missing entry in
/// `ProcessRegistry::stop` (`src/process/registry.rs`). The first
/// assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the Service refuses the earlier exec form on the wire; this test leaves with that form"]
async fn stop_unknown_id_not_found() {
    let mut fixture = ExecFixture::start().await;
    let stream_id = fixture.open_exec().await;
    fixture.start_command(stream_id, RUNNING_COMMAND).await;
    assert!(
        fixture.wait_for_processes(1).await,
        "the command must start"
    );
    let entry = only_entry(&fixture).await;
    let group = group_of(&entry);

    let answer = fixture.daemon.stop_process("00000000").await;
    assert!(answer.is_err(), "no entry holds that identifier");

    // The running command keeps its entry and its process group.
    assert!(
        fixture.daemon.processes().get(&entry.id).is_some(),
        "the running entry must stand"
    );
    assert_eq!(
        fixture.daemon.processes().len(),
        1,
        "the registry holds the one entry"
    );
    assert!(group_lives(group), "the stop must send no signal");

    // The case ends its command and leaves no process behind.
    fixture
        .daemon
        .stop_process(&entry.id)
        .await
        .expect("the stop of the running entry must pass");
    assert!(
        group_gone_within(group, GROUP_REAP).await,
        "no process of the case survives it"
    );
}

/// The stop of the Service ends every entry of the registry.
///
/// Two commands of one Controller run, and one of them keeps the first
/// signal. The stop of the Service ends both groups inside its bound,
/// and the registry is empty after it.
///
/// Falsification: return zero before the wait in
/// `Daemon::end_all_processes` (`src/lib.rs`). The call then answers
/// before the ends and the case goes RED at the group of the trapped
/// command.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "the Service refuses the earlier exec form on the wire; this test leaves with that form"]
async fn service_stop_ends_every_entry() {
    let mut fixture = ExecFixture::start().await;
    // The two streams open before the first command. The answer of
    // the gate then carries no message of a running command.
    let first_stream = fixture.open_exec().await;
    let second_stream = fixture.open_exec().await;
    fixture.start_command(first_stream, RUNNING_COMMAND).await;
    fixture.start_command(second_stream, TRAPPED_COMMAND).await;
    assert!(
        fixture.wait_for_processes(2).await,
        "the two commands must start"
    );
    // The shell installs its trap before the case asks for the end.
    tokio::time::sleep(Duration::from_millis(500)).await;

    let groups: Vec<i32> = running_entries(&fixture, 2)
        .await
        .iter()
        .map(group_of)
        .collect();
    assert_eq!(groups.len(), 2, "the registry holds two entries");

    let started = Instant::now();
    let asked = fixture.daemon.end_all_processes().await;
    let took = started.elapsed();

    assert_eq!(asked, 2, "the stop asks every process to end");
    assert!(
        took < END_BOUND,
        "the stop of the Service ends inside its bound: {took:?}"
    );
    assert!(
        fixture.daemon.processes().is_empty(),
        "the registry must hold no entry"
    );
    for group in groups {
        assert!(
            group_gone_within(group, GROUP_REAP).await,
            "no process of the group survives the stop of the Service"
        );
    }
}
