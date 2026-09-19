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
    END_BOUND, END_GRACE, login_shell, read_pipe, reap_leader, service_uid, signal_group,
    wait_leader_end,
};
use crate::wire::{ExecMsg, FD_STDERR, FD_STDOUT, MAX_OUTPUT_BYTES, encode};

/// The code of a command that did not start.
pub const CODE_SPAWN_FAILED: &str = "spawn_failed";

/// How many output blocks wait between the pipe readers and the stream.
///
/// The credit window bounds the bytes of the readers. This depth bounds
/// the blocks that stand between a reader and the stream.
const OUTPUT_DEPTH: usize = 2;

/// How long the end of a command waits for the credit of the peer.
///
/// The registry entry leaves after the last message. A peer that
/// withholds its credit therefore holds the entry for this time and no
/// longer. A command that a Service, a Controller, or a trust change
/// ends carries the deadline of that end instead.
const EXIT_SEND_BOUND: Duration = END_GRACE;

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
        let spawned = match crate::spawn::spawn(&request) {
            Ok(spawned) => spawned,
            Err(_) => {
                registry.remove(&id, None);
                refuse(&stream, CODE_SPAWN_FAILED).await;
                return;
            }
        };
        registry.mark_running(&id, spawned.pid, spawned.pgid);

        let started = match encode(&ExecMsg::Started { id: id.clone() }) {
            Ok(body) => stream.send(body).await.is_ok(),
            Err(_) => false,
        };
        if !started {
            // The Controller is gone. The process ends with its group,
            // and the entry leaves the registry.
            let pgid = spawned.pgid;
            let mut spawned = spawned;
            registry.finish(&id);
            crate::spawn::end_group(pgid, END_GRACE).await;
            let end = match spawned.child.wait().await {
                Ok(status) => ExecEnd::from_status(status),
                Err(_) => ExecEnd::Code(1),
            };
            registry.remove(&id, Some(end));
            return;
        }

        let RelayEnd { end, deadline } = relay(&stream, &mut events, &registry, &id, spawned).await;
        registry.finish(&id);
        // One deadline covers the last message and the close. A
        // Service or a Controller can ask for the end. That ask carries
        // its own deadline, and the whole end then keeps one bound.
        let deadline = deadline.unwrap_or_else(|| tokio::time::Instant::now() + EXIT_SEND_BOUND);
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
        stream.close().await;
        // The Service sends the last message and closes the stream.
        // The events of the stream end with that close. The entry
        // therefore leaves the registry after the Controller can read
        // the end of its command. A Session that is already gone ends
        // this wait at once.
        let _ = tokio::time::timeout_at(deadline, async { while events.recv().await.is_some() {} })
            .await;
        registry.remove(&id, Some(end));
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

/// Relay the output of one command until it ends.
///
/// The call ends the process group on every ask. The asks are the stop
/// message, the close of the stream, and the ask of the Service.
///
/// The shell leads the process group of the command. The relay watches
/// the end of that shell. It leaves the shell unreaped, so the
/// operating system holds the process group ID. The relay reaps the
/// shell after
/// its last signal to the group. No signal of this crate therefore
/// reaches a group of another owner, and no child stays a zombie.
async fn relay<S, E, P>(
    stream: &S,
    events: &mut E,
    registry: &P,
    id: &str,
    spawned: Spawned,
) -> RelayEnd
where
    S: ExecStream,
    E: ExecEvents,
    P: ProcessPort,
{
    let Spawned {
        mut child,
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
    // Whether the shell ended.
    let mut leader_gone = false;
    // Whether the end of the process group runs.
    let mut ending = false;
    // When the SIGKILL of the group is due.
    let mut kill_at: Option<tokio::time::Instant> = None;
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
    // When the whole end of this command is due.
    //
    // The end sequence takes this deadline. The last message of the
    // command and the entry of the registry keep it.
    let mut end_at: Option<tokio::time::Instant> = None;

    // The loop runs while the end of the shell or the output of the
    // command is open. The output of the command is the output of its
    // process group. A member that outlives the shell holds the two
    // pipes. The end of the pipes therefore reports the end of the
    // group, and the drain deadline bounds that wait.
    while !leader_gone || !blocks_done {
        // A deadline that never fires stands for a group that runs.
        let kill_deadline =
            kill_at.unwrap_or_else(|| tokio::time::Instant::now() + END_GRACE + END_GRACE);
        let drain_deadline =
            drain_at.unwrap_or_else(|| tokio::time::Instant::now() + END_GRACE + END_GRACE);
        // The select builds the send of the waiting body on every turn.
        // The call is cancel safe, so a turn that another arm wins
        // sends nothing and keeps the body here.
        let waiting = pending.clone().unwrap_or_default();
        tokio::select! {
            () = &mut leader, if !leader_gone => {
                leader_gone = true;
                if !blocks_done {
                    // A process still holds the output of the command.
                    // A command is its process group, so that process
                    // meets the end sequence of the command.
                    begin_end(pgid, &mut ending, &mut kill_at, &mut end_at);
                    drain_at = drain_at.or(kill_at);
                }
            }
            () = &mut end_ask, if !ending => {
                begin_end(pgid, &mut ending, &mut kill_at, &mut end_at);
                drain_at = kill_at;
            }
            () = tokio::time::sleep_until(drain_deadline), if drain_at.is_some() => {
                // The pipes did not end inside the grace. A member of
                // the group still holds them, so it meets the second
                // signal here. The command then ends without the rest
                // of its output.
                second_signal(pgid, &mut kill_at);
                blocks_done = true;
                drain_at = None;
            }
            () = tokio::time::sleep_until(kill_deadline), if kill_at.is_some() => {
                // The group kept the first signal. The second one ends
                // every process of it.
                second_signal(pgid, &mut kill_at);
            }
            event = events.recv(), if !events_done => {
                if matches!(event, None | Some(ExecEvent::Closed)) {
                    events_done = true;
                }
                match inbound(stream, event, &credit).await {
                    Inbound::Continue => {}
                    Inbound::End => {
                        begin_end(pgid, &mut ending, &mut kill_at, &mut end_at);
                        drain_at = kill_at;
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
                    begin_end(pgid, &mut ending, &mut kill_at, &mut end_at);
                    drain_at = kill_at;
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
    // Every signal of this command left. The leader can leave the
    // process table now, and no later call of this crate signals the
    // group.
    RelayEnd {
        end: reap_leader(&mut child).await,
        deadline: end_at,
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

/// Send the second signal to the process group.
///
/// The call runs at the end of the grace. It sends nothing when no
/// second signal is due.
fn second_signal(pgid: i32, kill_at: &mut Option<tokio::time::Instant>) {
    if kill_at.take().is_some() {
        let _ = signal_group(pgid, libc::SIGKILL);
    }
}

/// Ask the process group to end.
///
/// The first signal asks. The caller sends the second signal after the
/// grace, when the group still holds the output of the command.
fn begin_end(
    pgid: i32,
    ending: &mut bool,
    kill_at: &mut Option<tokio::time::Instant>,
    end_at: &mut Option<tokio::time::Instant>,
) {
    if *ending {
        return;
    }
    *ending = true;
    let _ = signal_group(pgid, libc::SIGTERM);
    let now = tokio::time::Instant::now();
    *kill_at = Some(now + END_GRACE);
    *end_at = Some(now + END_BOUND);
}

/// The largest output block, for the readers of this crate.
///
/// The value is the bound of one message of the wire.
pub const OUTPUT_BLOCK: usize = MAX_OUTPUT_BYTES;
