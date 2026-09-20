//! The terminal provider: one command on one gated stream.
//!
//! The Service runs its authorization gate first. It then hands the
//! stream to [`TerminalProvider::handle`]. The provider reads one
//! start message, registers the entry, spawns the command, and relays
//! the output of the command to the Controller.
//!
//! The provider owns the process from the spawn to the exit status. It
//! ends the process group on every path: the stop of the Controller,
//! the close of the stream, the end of the Session, the ask of the
//! Service, and the exit of the shell while its group has a member. No
//! path leaves a process or a registry entry.

use std::sync::Arc;
use std::time::Duration;

use lptr_proto::INITIAL_STREAM_CREDIT;
use tokio::sync::mpsc;

use crate::port::{ExecEvent, ExecEvents, ExecStream, ProcessPort};
use crate::spawn::{
    CreditWindow, ExecEnd, LoginShell, OutputBlock, SpawnError, SpawnRequest, Spawned,
};
use crate::spawn::{
    END_BOUND, END_LAST_STEP, GROUP_SCAN_AGE, group_member_lives, login_shell, read_pipe,
    service_uid, signal_group, wait_leader_end,
};
use crate::wire::{ExecMsg, FD_STDERR, FD_STDOUT, MAX_OUTPUT_BYTES, encode};

/// The code of a command that did not start.
pub const CODE_SPAWN_FAILED: &str = "spawn_failed";

/// How many output blocks wait between the pipe readers and the stream.
///
/// The credit window bounds the bytes of the readers. This depth bounds
/// the blocks that stand between a reader and the stream.
const OUTPUT_DEPTH: usize = 2;

/// The first wait between two reads of the process group.
///
/// The relay reads the group once at the exit of the shell. Every
/// later read follows this wait, and the wait grows to
/// [`LAST_GROUP_SCAN`]. A command whose group ends at its first signal
/// therefore ends inside one short wait.
const FIRST_GROUP_SCAN: Duration = Duration::from_millis(50);

/// The longest wait between two reads of the process group.
const LAST_GROUP_SCAN: Duration = Duration::from_millis(250);

/// The terminal provider of one Service.
///
/// The value holds the login shell of the Service user. Every command
/// of that Service runs with it.
#[derive(Debug, Clone)]
pub struct TerminalProvider {
    /// The login shell and the home of the Service user.
    user: LoginShell,
}

impl TerminalProvider {
    /// Build a provider for one user.
    pub fn new(user: LoginShell) -> Self {
        Self { user }
    }

    /// Build a provider for the user of this process.
    ///
    /// The values come from the passwd entry of that user. The Service
    /// reads them once at its start.
    pub fn for_service_user() -> Self {
        Self::new(login_shell(service_uid()))
    }

    /// The login shell and the home of the Service user.
    pub fn user(&self) -> &LoginShell {
        &self.user
    }

    /// Serve one exec on one gated stream.
    ///
    /// The two halves of the stream come apart. The relay can then wait
    /// for a send and read the stream at the same time.
    ///
    /// The call returns after the command ended and the stream closed.
    /// The Service runs it as one task per stream.
    pub async fn handle<S, E, P>(&self, stream: S, mut events: E, registry: P)
    where
        S: ExecStream,
        E: ExecEvents,
        P: ProcessPort,
    {
        let Some(start) = read_start(&stream, &mut events).await else {
            return;
        };
        let (words, cwd) = start;
        let request = match SpawnRequest::prepare(self.user.clone(), &words, cwd.as_deref()) {
            Ok(request) => request,
            Err(SpawnError::Cwd(error)) => {
                refuse(&stream, error.code()).await;
                return;
            }
            Err(_) => {
                refuse(&stream, CODE_SPAWN_FAILED).await;
                return;
            }
        };
        let Ok(id) = registry.register(request.cwd(), request.command()) else {
            refuse(&stream, CODE_SPAWN_FAILED).await;
            return;
        };
        // The entry leaves the registry on every path from here, and
        // also when the task of this provider drops.
        let mut entry = EntryGuard::new(&registry, id);
        let spawned = match crate::spawn::spawn(&request) {
            Ok(spawned) => spawned,
            Err(error) => {
                // The log of the Service holds the reason of this
                // refusal. The Controller reads the code alone.
                registry.refused(&error.reason());
                entry.release(None);
                refuse(&stream, CODE_SPAWN_FAILED).await;
                return;
            }
        };
        registry.mark_running(entry.id(), spawned.pid, spawned.pgid);

        let started = match encode(&ExecMsg::Started {
            id: entry.id().to_string(),
        }) {
            Ok(body) => stream.send(body).await.is_ok(),
            Err(_) => false,
        };
        // A Controller that did not read the start message is gone.
        // The relay ends the command through the normal sequence, so
        // this path holds the deadline of the registry as well.
        let RelayEnd { end, deadline } = relay(
            &stream,
            &mut events,
            &registry,
            entry.id(),
            spawned,
            !started,
        )
        .await;
        // One deadline covers the last message, the close, and the
        // entry. An end sequence took that deadline from the registry.
        // A command that ended on its own takes it here.
        let deadline = deadline.unwrap_or_else(|| registry.finish(entry.id()));
        let exit = ExecMsg::Exit {
            code: end.code(),
            signal: end.signal(),
        };
        if let Ok(body) = encode(&exit) {
            // The peer holds the credit of this last message. The
            // deadline keeps the entry of the registry from a peer that
            // never grants it.
            let _ = tokio::time::timeout_at(deadline, stream.send(body)).await;
        }
        let _ = tokio::time::timeout_at(deadline, stream.close()).await;
        // The Service sends the last message and closes the stream.
        // The events of the stream end with that close. The entry
        // therefore leaves the registry after the Controller can read
        // the end of its command. A Session that is already gone ends
        // this wait at once.
        let _ = tokio::time::timeout_at(deadline, async { while events.recv().await.is_some() {} })
            .await;
        entry.release(Some(end));
    }
}

/// The guard of one entry of the process registry.
///
/// The Service registers an entry before it spawns a command. That
/// entry must leave the registry when the command ends. It must also
/// leave when the task of the provider drops. No owner of the command
/// stands after that drop.
struct EntryGuard<'a, P: ProcessPort> {
    /// The registry of the Service, while the entry stands.
    registry: Option<&'a P>,
    /// The registry identifier of the entry.
    id: String,
}

impl<'a, P: ProcessPort> EntryGuard<'a, P> {
    /// Hold one entry of the registry.
    fn new(registry: &'a P, id: String) -> Self {
        Self {
            registry: Some(registry),
            id,
        }
    }

    /// The registry identifier of the entry.
    fn id(&self) -> &str {
        &self.id
    }

    /// Drop the entry after the status of the command is known.
    ///
    /// The call runs once. A later call, and the drop of the guard,
    /// touch no registry.
    fn release(&mut self, end: Option<ExecEnd>) {
        if let Some(registry) = self.registry.take() {
            registry.remove(&self.id, end);
        }
    }
}

impl<P: ProcessPort> Drop for EntryGuard<'_, P> {
    fn drop(&mut self) {
        // The task of the provider is gone. The entry leaves the
        // registry with no status, so the table holds no command
        // without an owner.
        self.release(None);
    }
}

/// Read the start message of one exec.
///
/// The first message of the Controller must be the start message. Every
/// other message, and every body that the codec refuses, is a protocol
/// violation: the Service closes the Session.
///
/// The call returns nothing when the stream closes first.
async fn read_start<S, E>(stream: &S, events: &mut E) -> Option<(Vec<String>, Option<String>)>
where
    S: ExecStream,
    E: ExecEvents,
{
    loop {
        match events.recv().await {
            Some(ExecEvent::Data(body)) => {
                let taken = u32::try_from(body.len()).unwrap_or(u32::MAX);
                let message = crate::wire::decode(&body);
                let _ = stream.consumed(taken).await;
                return match message {
                    Ok(ExecMsg::Start { words, cwd }) => Some((words, cwd)),
                    Ok(_) | Err(_) => {
                        stream.violation().await;
                        None
                    }
                };
            }
            // The credit of the peer arrives before any work. The
            // window of this end holds it until the first output.
            Some(ExecEvent::Credit(_)) => continue,
            Some(ExecEvent::Closed) | None => return None,
        }
    }
}

/// Send one refusal and close the stream.
///
/// The Target starts no process on this path, so no registry entry
/// stands.
async fn refuse<S>(stream: &S, code: &str)
where
    S: ExecStream,
{
    if let Ok(body) = encode(&ExecMsg::Error {
        code: code.to_string(),
    }) {
        let _ = stream.send(body).await;
    }
    stream.close().await;
}

/// Relay the output of one command until its process group ends.
///
/// # The states
///
/// 1. Running: the shell leads a live process group. The relay carries
///    the output of that group to the Controller.
/// 2. Ending: a trigger asked for the end. The relay sent the first
///    signal and holds one deadline. It sends the second signal one
///    last step before that deadline. It reads the process group of
///    the operating system at a short interval. Commands that end at
///    the same time share one read of that table.
/// 3. Gone: the group holds no live member besides the unreaped shell,
///    or the deadline passed. The relay then leaves its loop. A read
///    of the process table that fails counts as a live member. A read
///    that passes its own bound counts the same. No step of the end
///    therefore waits for the operating system.
///
/// The end has five triggers. The Controller sends a stop message. The
/// stream closes, or the Session of that stream goes. The Service asks
/// for the end. The shell exits while its group holds a member.
///
/// # The duties
///
/// - This relay alone signals the group. It sends SIGTERM at the
///   trigger and SIGKILL at the last step. It sends one last SIGKILL
///   to the group before it reaps the shell, on every path. A member
///   that starts after the last read of the group meets that signal.
/// - This relay alone reaps the shell, and only after its last signal.
///   The operating system therefore holds the process group ID until
///   then. No signal of this crate reaches the group of another owner.
/// - The registry of the Service records the deadline of one end. The
///   relay reads that one value through its port, and every step of
///   the end follows it.
/// - The caller sends the last message, closes the stream, and drops
///   the registry entry. That work keeps the same deadline.
/// - A drop of this future ends the child of the shell. The shell dies
///   with it, and the caller carries no status.
///
/// A Controller that is gone before the first message starts the end
/// at once. That command therefore keeps the rules of every other
/// command, and one deadline covers it.
async fn relay<S, E, P>(
    stream: &S,
    events: &mut E,
    registry: &P,
    id: &str,
    spawned: Spawned,
    controller_gone: bool,
) -> RelayEnd
where
    S: ExecStream,
    E: ExecEvents,
    P: ProcessPort,
{
    let Spawned {
        mut guard,
        pid,
        pgid,
        ..
    } = spawned;
    let credit = Arc::new(CreditWindow::new(INITIAL_STREAM_CREDIT));
    let (blocks_tx, mut blocks_rx) = mpsc::channel::<OutputBlock>(OUTPUT_DEPTH);
    let readers = [
        tokio::spawn(read_pipe(
            FD_STDOUT,
            spawned.stdout,
            Arc::clone(&credit),
            blocks_tx.clone(),
        )),
        tokio::spawn(read_pipe(
            FD_STDERR,
            spawned.stderr,
            Arc::clone(&credit),
            blocks_tx,
        )),
    ];

    let end_ask = registry.wait_for_end(id);
    tokio::pin!(end_ask);
    // The end of the shell. The wait leaves the shell unreaped, so the
    // operating system holds the process group ID of the command.
    let leader = wait_leader_end(pid);
    tokio::pin!(leader);
    // Whether the shell ended. The relay leaves it unreaped.
    let mut leader_gone = false;
    // Whether the process group holds no live member.
    //
    // The shell of the command leads that group. A member that
    // outlives the shell keeps the rules of the command. The relay
    // therefore reads the group of the operating system.
    let mut group_gone = false;
    // Whether the deadline of the end passed.
    let mut bound_passed = false;
    // The end sequence of the command.
    let mut end = EndState::new();
    // Whether both pipes reached their end.
    let mut blocks_done = false;
    // The body that waits for the credit of the peer. The select below
    // polls it. A stalled send therefore never hides the stop of the
    // Controller or the end ask of the Service.
    let mut pending: Option<Vec<u8>> = None;
    // Whether the stream of the Controller is gone. The relay then
    // drops the output of the command instead of waiting for credit.
    let mut stream_gone = false;
    // Whether the events of the stream ended. A closed stream reports
    // nothing more, so the relay stops that read.
    let mut events_done = false;
    // When the relay stops waiting for the ends of the pipes.
    //
    // The end of a command can write a last line. The relay carries it
    // out. A process that the group left behind can hold the pipes, so
    // this deadline bounds the wait.
    let mut drain_at: Option<tokio::time::Instant> = None;

    if controller_gone {
        // The Controller never read the start of this command. The
        // output goes nowhere, so the window opens and the readers
        // drain the pipes. The end sequence starts here with the
        // deadline of the registry.
        stream_gone = true;
        credit.open();
        let due = registry.finish(id);
        end.begin(pgid, due);
        drain_at = end.kill_at;
    }

    // The loop runs while the shell, its process group, or the output
    // of the command is open. Three conditions together end it. The
    // shell ended, no member of the group lives, and both pipes gave
    // their last block. The deadline of the end ends the loop in every
    // other case.
    while !bound_passed && (!leader_gone || !group_gone || !blocks_done) {
        // A deadline that never fires stands for a step that is not
        // due.
        let far = tokio::time::Instant::now() + END_BOUND + END_BOUND;
        let kill_deadline = end.kill_at.unwrap_or(far);
        let scan_deadline = end.scan_at.unwrap_or(far);
        let bound_deadline = end.at.unwrap_or(far);
        let drain_deadline = drain_at.unwrap_or(far);
        // The select builds the send of the waiting body on every turn.
        // The call is cancel safe, so a turn that another arm wins
        // sends nothing and keeps the body here.
        let waiting = pending.clone().unwrap_or_default();
        tokio::select! {
            () = &mut leader, if !leader_gone => {
                leader_gone = true;
                // The shell can leave a member behind, with the pipes
                // of the command or without them. A command is its
                // process group, so that member meets the end sequence
                // of the command. The read of the group decides.
                // The answer of this read decides the first signal
                // of the group. It therefore comes from a read of
                // this moment.
                group_gone = !group_member_lives(pgid, pid, Duration::ZERO).await;
                if group_gone {
                    end.scan_at = None;
                } else {
                    let due = registry.finish(id);
                    end.begin(pgid, due);
                    drain_at = drain_at.or(end.kill_at);
                    end.first_scan();
                }
            }
            due = &mut end_ask, if !end.running => {
                end.begin(pgid, due);
                drain_at = end.kill_at;
            }
            () = tokio::time::sleep_until(scan_deadline), if end.scan_at.is_some() => {
                // The shell is gone and its group met a signal. The
                // relay reads the group again. It holds the shell
                // unreaped until that read finds no member.
                end.scan_at = None;
                if group_member_lives(pgid, pid, GROUP_SCAN_AGE).await {
                    end.scan_again();
                } else {
                    group_gone = true;
                }
            }
            () = tokio::time::sleep_until(bound_deadline), if end.at.is_some() => {
                // The group kept both signals. The command leaves at
                // its deadline anyway, so the Controller reads the end
                // and the entry of the registry goes.
                bound_passed = true;
            }
            () = tokio::time::sleep_until(drain_deadline), if drain_at.is_some() => {
                // The pipes did not end inside the grace. A member of
                // the group still holds them, so it meets the second
                // signal here. The command then ends without the rest
                // of its output.
                end.kill(pgid);
                blocks_done = true;
                drain_at = None;
            }
            () = tokio::time::sleep_until(kill_deadline), if end.kill_at.is_some() => {
                // The group kept the first signal. The second one ends
                // every process of it.
                end.kill(pgid);
            }
            event = events.recv(), if !events_done => {
                if matches!(event, None | Some(ExecEvent::Closed)) {
                    events_done = true;
                }
                match inbound(stream, event, &credit).await {
                    Inbound::Continue => {}
                    Inbound::End => {
                        let due = registry.finish(id);
                        end.begin(pgid, due);
                        drain_at = end.kill_at;
                    }
                }
            }
            sent = stream.send(waiting), if pending.is_some() => {
                pending = None;
                if sent.is_err() {
                    // The Controller is gone. The process ends with it,
                    // and the rest of its output goes nowhere. No grant
                    // of the peer follows, so the window opens and the
                    // readers drain the pipes.
                    stream_gone = true;
                    credit.open();
                    let due = registry.finish(id);
                    end.begin(pgid, due);
                    drain_at = end.kill_at;
                }
            }
            block = blocks_rx.recv(), if !blocks_done && pending.is_none() => {
                match block {
                    // A command that ends can write a last line. The
                    // relay carries it out, inside the credit rule.
                    Some(block) if !stream_gone => {
                        pending = Some(block.body);
                    }
                    // The stream is gone, so the block goes nowhere.
                    // Its charge returns, and the readers drain the
                    // pipes while the group ends.
                    Some(block) => credit.give_back(block.charge),
                    None => {
                        blocks_done = true;
                        drain_at = None;
                    }
                }
            }
        }
    }

    // A reader that waits for credit that never comes ends here. Every
    // other reader already ended with its pipe.
    for reader in readers {
        reader.abort();
    }
    // The last act of the relay. A member can start after the last
    // read of the group, so the group meets one more signal here. The
    // shell is unreaped, so the operating system still holds the group
    // ID. The signal therefore reaches the members of this command
    // alone.
    let _ = signal_group(pgid, libc::SIGKILL);
    // Every signal of this command left. The shell can leave the
    // process table now, and no later call of this crate signals the
    // group.
    let status = match end.at {
        // A group that kept both signals can hold the shell past the
        // deadline. Such a command carries the failure code.
        Some(deadline) => tokio::time::timeout_at(deadline, guard.reap())
            .await
            .unwrap_or(ExecEnd::Code(1)),
        None => guard.reap().await,
    };
    RelayEnd {
        end: status,
        deadline: end.at,
    }
}

/// The end sequence of one command.
///
/// The relay starts this sequence at the first trigger of the end. The
/// value holds the deadline of that end. Two times follow from it: the
/// second signal and the next read of the process group.
#[derive(Debug)]
struct EndState {
    /// Whether the end sequence runs.
    running: bool,
    /// When the second signal of the group is due.
    kill_at: Option<tokio::time::Instant>,
    /// When the whole end of the command is due.
    at: Option<tokio::time::Instant>,
    /// When the next read of the process group is due.
    scan_at: Option<tokio::time::Instant>,
    /// The wait before the next read of the process group.
    scan_step: Duration,
}

impl EndState {
    /// Build the sequence of a command that runs.
    fn new() -> Self {
        Self {
            running: false,
            kill_at: None,
            at: None,
            scan_at: None,
            scan_step: FIRST_GROUP_SCAN,
        }
    }

    /// Start the end of one process group.
    ///
    /// The first signal asks the group to end. The deadline comes from
    /// the registry of the Service, so every step keeps one bound. The
    /// second signal follows one last step before that deadline.
    ///
    /// A sequence that runs keeps its first deadline.
    fn begin(&mut self, pgid: i32, deadline: tokio::time::Instant) {
        if self.running {
            return;
        }
        self.running = true;
        let _ = signal_group(pgid, libc::SIGTERM);
        self.kill_at = Some(deadline.checked_sub(END_LAST_STEP).unwrap_or(deadline));
        self.at = Some(deadline);
    }

    /// Send the second signal to the process group.
    ///
    /// The call runs at the last step. It sends nothing when no second
    /// signal is due.
    fn kill(&mut self, pgid: i32) {
        if self.kill_at.take().is_some() {
            let _ = signal_group(pgid, libc::SIGKILL);
        }
    }

    /// Read the process group again after the first short wait.
    fn first_scan(&mut self) {
        self.scan_step = FIRST_GROUP_SCAN;
        self.scan_again();
    }

    /// Read the process group again after the next wait.
    ///
    /// Each wait is longer than the one before it, to
    /// [`LAST_GROUP_SCAN`]. A long end therefore reads the process
    /// table of the operating system a bounded number of times.
    fn scan_again(&mut self) {
        self.scan_at = Some(tokio::time::Instant::now() + self.scan_step);
        self.scan_step = (self.scan_step * 2).min(LAST_GROUP_SCAN);
    }
}

/// How the relay of one command ended.
struct RelayEnd {
    /// The status of the shell of the command.
    end: ExecEnd,
    /// The deadline of the whole end, when an end sequence ran.
    ///
    /// The last message of the command and the entry of the registry
    /// stay inside this deadline.
    deadline: Option<tokio::time::Instant>,
}

/// What one inbound event asks of the relay.
enum Inbound {
    /// The relay goes on.
    Continue,
    /// The relay ends the process group.
    End,
}

/// Take one inbound event of the stream.
///
/// A message that the protocol does not allow at this point closes the
/// Session. The relay then ends its process group, because the stream
/// of that Session is gone.
async fn inbound<S>(stream: &S, event: Option<ExecEvent>, credit: &CreditWindow) -> Inbound
where
    S: ExecStream,
{
    match event {
        Some(ExecEvent::Credit(bytes)) => {
            credit.give(bytes);
            Inbound::Continue
        }
        Some(ExecEvent::Data(body)) => {
            let taken = u32::try_from(body.len()).unwrap_or(u32::MAX);
            let message = crate::wire::decode(&body);
            let _ = stream.consumed(taken).await;
            match message {
                Ok(ExecMsg::Stop {}) => Inbound::End,
                // A second start, and every answer of a Target, break
                // the protocol of this stream.
                Ok(_) | Err(_) => {
                    stream.violation().await;
                    Inbound::End
                }
            }
        }
        Some(ExecEvent::Closed) | None => Inbound::End,
    }
}

/// The largest output block, for the readers of this crate.
///
/// The value is the bound of one message of the wire.
pub const OUTPUT_BLOCK: usize = MAX_OUTPUT_BYTES;
