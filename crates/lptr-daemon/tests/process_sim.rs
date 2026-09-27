//! Simulation tests of the stop of one process of the Service.
//!
//! The Target is a real Service with its process registry and its
//! terminal capability. Its session holder runs in this process, and
//! each command is an exec child of that holder. The registry mirrors
//! each child as a row of the holder. The Controller end is a raw peer
//! that the case drives frame by frame. No real network takes part, and
//! every command is a real child process of the test.

mod common;

use common::exec::{ExecFixture, STEP};
use lptr_cap_terminal::spawn::{END_BOUND, group_lives};
use lptr_daemon::{HolderEntry, ProcessRow};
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

/// Every exec child row of the registry of the Target.
///
/// The mirror of the holder gives one row per running child. The call
/// waits until `count` such rows stand.
async fn running_entries(fixture: &ExecFixture, count: usize) -> Vec<HolderEntry> {
    let deadline = Instant::now() + STEP;
    loop {
        let running: Vec<HolderEntry> = fixture
            .daemon
            .processes()
            .rows(None)
            .into_iter()
            .filter_map(|row| match row {
                ProcessRow::Holder(entry) if entry.child => Some(entry),
                _ => None,
            })
            .collect();
        if running.len() == count {
            return running;
        }
        assert!(
            Instant::now() < deadline,
            "the registry must hold {count} running children"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The one running child row of the registry of the Target.
async fn only_entry(fixture: &ExecFixture) -> HolderEntry {
    running_entries(fixture, 1)
        .await
        .into_iter()
        .next()
        .expect("the registry must hold one running child")
}

/// The process group of one running child.
///
/// The shell of the child leads its group, so the group carries the
/// number of the shell.
fn group_of(entry: &HolderEntry) -> i32 {
    i32::try_from(entry.pid).expect("the process number must fit")
}

/// Whether the registry still holds the row of one child.
fn row_stands(fixture: &ExecFixture, id: &str) -> bool {
    fixture.daemon.processes().mirror_get(id).is_some()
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
/// Falsification: let `Holder::stop_child` of the terminal crate
/// (`src/holder/mod.rs`) answer the end without the ask. The Target
/// then signals nothing, the stop waits to its bound, and the case goes
/// RED at the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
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
    let entry_stands = row_stands(&fixture, &entry.id);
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
/// Falsification: let `EndState::kill` of the terminal crate
/// (`src/spawn.rs`) and the last SIGKILL of its job send nothing. The
/// group then keeps the first signal, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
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
    let entry_stands = row_stands(&fixture, &entry.id);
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
/// Falsification: map every code of a child to the signal 15 in
/// `child_process_end` (`src/process/terminal.rs`). The answer of the
/// stop then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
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
        row_stands(&fixture, &entry.id),
        "the entry stands while the group holds the output"
    );
    // The list of the Point reads this table. The row of the command
    // therefore stands while the group of that command lives.
    assert!(
        fixture
            .daemon
            .processes()
            .rows(None)
            .iter()
            .any(|listed| listed.id() == entry.id),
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
    let entry_stands = row_stands(&fixture, &entry.id);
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
/// Falsification: answer the signal 15 for a `process_not_found` of the
/// holder in the child stop of `TerminalService`
/// (`src/process/terminal.rs`). The first assertion then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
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
        row_stands(&fixture, &entry.id),
        "the running entry must stand"
    );
    assert_eq!(
        fixture.daemon.processes().row_count(),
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

/// The stop of the Service ends every streamed child of the registry.
///
/// Two commands of one Controller run, and one of them keeps the first
/// signal. The Service stops as `service run` does: it drops every
/// Session. Each relay then ends, and the holder ends the group of each
/// streamed child by the group rule. Both groups end inside the end
/// bound, and the registry holds no row after it.
///
/// Falsification: let `watch_controller` of the holder job
/// (`lptr-cap-terminal/src/holder/job.rs`) keep the child at the end of
/// its connection. The groups then run on, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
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

    fixture.stop_the_service().await;
    for group in groups {
        assert!(
            group_gone_within(group, END_BOUND + GROUP_REAP).await,
            "no process of the group survives the stop of the Service"
        );
    }
    assert!(
        fixture.registry_empty_within(GROUP_REAP).await,
        "the registry must hold no row"
    );
}
