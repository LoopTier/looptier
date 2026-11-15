//! The exec children of the holder.
//!
//! A `terminal exec` runs its command as a child of the holder, as a tmux
//! job does. The holder forks and runs `<shell> -c <text>`. The child
//! reads the null device and writes its two outputs into pipes. It never
//! gets a pty, so no program of a pane receives a byte from it. It leads a
//! new process group, so the end of the child reaches every process that
//! it starts. It starts with the default action of each signal and an
//! empty signal mask, as the shell of a pane does.
//!
//! One rule ends a child on every path: SIGTERM to its group, then SIGKILL
//! after [`END_GRACE`] to a group that still lives. The paths are the stop
//! of the Controller, the end of its stream, the end of the terminal
//! session, and the exit of the shell while its group still holds a
//! member.
//!
//! The output of a synchronous child goes to its Controller as it comes.
//! A Controller that reads slowly holds the pipe readers, so the child
//! blocks on its pipe. The output of an asynchronous child stays in a
//! [`ResultCell`] until one read or the end of its terminal session.

use std::io;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncReadExt, Interest};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::process::{ChildStderr, ChildStdout, Command};
use tokio::sync::{mpsc, watch};

use crate::holder::pty::{PANE_COLORTERM, PANE_TERM};
use crate::holder::restart::{Gate, GatePass};
use crate::holder::state::{BlockState, ResultPhase, ResultState as SavedResult, RunningChild};
use crate::holder::{Holder, error, send, socket};
use crate::session_msg::{
    ChildEnd, ControllerInfo, ERR_RESOURCE_EXHAUSTED, ERR_RESTART_RUNNING, ERR_RESULT_NOT_FOUND,
    ERR_SPAWN_FAILED, MAX_DATA_BYTES, SessionMsg,
};
use crate::session_msg::{FD_STDERR, FD_STDOUT};
use crate::spawn::{
    DEFAULT_PATH, DescriptorSweep, END_BOUND, END_LAST_STEP, EndState, ExecEnd, GROUP_SCAN_AGE,
    GroupGuard, LoginShell, SpawnError, group_member_lives, reset_signals, signal_group,
    wait_leader_end,
};

#[cfg(doc)]
use crate::spawn::END_GRACE;

/// How many output blocks wait between the pipe readers and the job.
///
/// A block holds at most [`MAX_DATA_BYTES`]. The depth bounds the bytes
/// that the readers take from the pipes before the job moves them on.
const BLOCK_DEPTH: usize = 2;

/// How many messages wait for the writer of a synchronous exec.
///
/// A Controller that reads slowly fills this channel. The job then holds
/// its next block, and the pipe readers wait.
const STREAM_DEPTH: usize = 2;

/// Why a child did not start.
#[derive(Debug, thiserror::Error)]
pub(crate) enum JobError {
    /// The start could not plan the close of the inherited descriptors.
    #[error("the child cannot close the inherited descriptors: {0}")]
    Sweep(#[source] SpawnError),

    /// The operating system did not start the shell.
    #[error("the shell of the child did not start: {0}")]
    Start(#[source] io::Error),

    /// The child started without a pipe or a process ID.
    #[error("the child started without {0}")]
    NoHandle(&'static str),
}

impl JobError {
    /// The error code of the session protocol.
    ///
    /// A shell that the system cannot run gives `spawn_failed`. A lack of
    /// processes, memory, or descriptors gives `resource_exhausted`.
    pub(crate) fn code(&self) -> &'static str {
        match self {
            Self::Start(error) => match error.raw_os_error() {
                Some(libc::ENOENT) | Some(libc::EACCES) | Some(libc::ENOEXEC)
                | Some(libc::ENOTDIR) | Some(libc::ELOOP) => ERR_SPAWN_FAILED,
                _ => ERR_RESOURCE_EXHAUSTED,
            },
            Self::NoHandle(_) => ERR_SPAWN_FAILED,
            Self::Sweep(_) => ERR_RESOURCE_EXHAUSTED,
        }
    }
}

/// One started child and its process group.
#[derive(Debug)]
pub(crate) struct Job {
    /// The shell of the child, unreaped until the end of its group.
    guard: GroupGuard,
    /// The standard output pipe.
    stdout: ChildStdout,
    /// The standard error pipe.
    stderr: ChildStderr,
    /// The process ID of the shell.
    pid: u32,
    /// The process group of the child. The shell leads it.
    pgid: i32,
}

/// The environment of one child.
#[derive(Debug, Clone, Copy)]
pub(crate) enum JobEnv<'a> {
    /// The child of a terminal session: `<shell> -c`, with the
    /// environment that the shell of a pane started with.
    Pane,
    /// The child of an ephemeral session: `<shell> -l -c`, with the
    /// environment that the login shell of the user builds.
    Login(&'a LoginShell),
}

impl Job {
    /// Start a shell with one command text in a directory.
    ///
    /// The child of a terminal session runs `<shell> -c <command>`. It
    /// keeps the environment of the holder, plus `TERM` and `COLORTERM` as
    /// a pane shell gets them. The environment is thus the one that the
    /// shell of a pane started with.
    ///
    /// The child of an ephemeral session runs `<shell> -l -c <command>`,
    /// as an earlier exec did. Its environment starts empty, with `HOME`,
    /// `SHELL`, `USER`, `LOGNAME`, and a default `PATH`. The login shell
    /// builds the rest.
    ///
    /// The standard input is the null device, and the two outputs are
    /// pipes. The child leads a new process group. The standard library
    /// builds every argument before the fork.
    pub(crate) fn start(
        shell: &Path,
        cwd: &Path,
        command: &str,
        env: JobEnv<'_>,
    ) -> Result<Self, JobError> {
        let sweep = DescriptorSweep::plan().map_err(JobError::Sweep)?;
        let mut child = Command::new(shell);
        match env {
            JobEnv::Pane => {
                child
                    .arg("-c")
                    .env("TERM", PANE_TERM)
                    .env("COLORTERM", PANE_COLORTERM);
            }
            JobEnv::Login(user) => {
                child
                    .arg("-l")
                    .arg("-c")
                    .env_clear()
                    .env("HOME", &user.home)
                    .env("SHELL", &user.shell)
                    .env("USER", &user.name)
                    .env("LOGNAME", &user.name)
                    .env("PATH", DEFAULT_PATH);
            }
        }
        child
            .arg(command)
            .current_dir(cwd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .kill_on_drop(true);
        // SAFETY: the hook runs in the child, between the fork and the
        // exec. It runs the signal reset and the descriptor sweep, whose
        // own contracts allow this place. It allocates nothing and takes
        // no lock. The process group is set before the hook runs.
        unsafe {
            child.pre_exec(move || {
                reset_signals()?;
                sweep.run()
            });
        }
        // A test counts each fork of its command text.
        #[cfg(test)]
        tests::count_start(command);
        let mut child = child.spawn().map_err(JobError::Start)?;
        let stdout = child.stdout.take().ok_or(JobError::NoHandle("an output"))?;
        let stderr = child
            .stderr
            .take()
            .ok_or(JobError::NoHandle("an error output"))?;
        let pid = child.id().ok_or(JobError::NoHandle("a process ID"))?;
        let pgid = i32::try_from(pid).map_err(|_| JobError::NoHandle("a process ID that fits"))?;
        Ok(Self {
            guard: GroupGuard::new(child, pgid),
            stdout,
            stderr,
            pid,
            pgid,
        })
    }

    /// The process ID of the shell of the child.
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }

    /// Take one child of the image before a restart in place.
    ///
    /// The shell `pid` leads the process group `pgid`, and it is still a
    /// child of this process. `stdout` and `stderr` are the read ends of
    /// its two pipes. The job reaps the shell itself (see
    /// [`GroupGuard::adopt`]). The pipes become non-blocking.
    pub(crate) fn adopt(
        pid: u32,
        pgid: i32,
        stdout: OwnedFd,
        stderr: OwnedFd,
    ) -> Result<Self, JobError> {
        let stdout = ChildStdout::from_std(std::process::ChildStdout::from(stdout))
            .map_err(JobError::Start)?;
        let stderr = ChildStderr::from_std(std::process::ChildStderr::from(stderr))
            .map_err(JobError::Start)?;
        Ok(Self {
            guard: GroupGuard::adopt(pid, pgid),
            stdout,
            stderr,
            pid,
            pgid,
        })
    }

    /// The process group and the pipe descriptors of the child, for the
    /// holder state document.
    pub(crate) fn running_state(&self) -> RunningChild {
        RunningChild {
            pgid: self.pgid,
            stdout_fd: self.stdout.as_raw_fd(),
            stderr_fd: self.stderr.as_raw_fd(),
        }
    }
}

/// The ask for the end of one child.
///
/// The Controller, the end of its stream, and the end of the terminal
/// session each can ask. The first ask starts the end of the group.
#[derive(Debug, Clone)]
pub(crate) struct StopSignal(Arc<watch::Sender<bool>>);

impl StopSignal {
    /// Build a signal that nobody asked yet.
    pub(crate) fn new() -> Self {
        Self(Arc::new(watch::channel(false).0))
    }

    /// Ask for the end of the child.
    pub(crate) fn ask(&self) {
        self.0.send_replace(true);
    }

    /// Read the asks from now on.
    fn subscribe(&self) -> watch::Receiver<bool> {
        self.0.subscribe()
    }
}

/// The end of one child, for the callers that wait for it.
///
/// The job records the end once, after the table learned it. A
/// `child_stop` of the Service waits here for the end that it asked for.
/// Each caller holds its own clone, so the end stays readable after the
/// child left the table.
#[derive(Debug, Clone)]
pub(crate) struct EndCell(Arc<watch::Sender<Option<ChildEnd>>>);

impl EndCell {
    /// Build the cell of a child that runs.
    pub(crate) fn new() -> Self {
        Self(Arc::new(watch::channel(None).0))
    }

    /// Record the end of the child.
    pub(crate) fn record(&self, end: ChildEnd) {
        self.0.send_replace(Some(end));
    }

    /// Wait until the end of the child is recorded, and read it.
    pub(crate) async fn wait(&self) -> Option<ChildEnd> {
        let mut ended = self.0.subscribe();
        let seen = ended.wait_for(Option::is_some).await;
        seen.ok().and_then(|end| *end)
    }
}

/// The state of the result of one asynchronous child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResultState {
    /// The child runs.
    Running,
    /// The child ended this way. Its output waits for one read.
    Ended(ChildEnd),
    /// The terminal session ended, and the result went with it.
    Gone,
}

/// The output blocks of one child, in the order of the reads, each with
/// its descriptor.
type Blocks = Vec<(u8, Vec<u8>)>;

/// The kept result of one asynchronous child.
///
/// The cell holds the whole output of the child, with no cap, by the
/// ruling for the asynchronous form. Its memory is bounded by two events
/// only. The one read of the result takes the output out, and the end of
/// the terminal session drops it. A child that writes without an end
/// grows the cell until one of the two comes.
#[derive(Debug)]
pub(crate) struct ResultCell {
    /// The output blocks, in the order of the reads, with their
    /// descriptor. The value is `None` after the end of the session.
    blocks: Mutex<Option<Blocks>>,
    /// The state of the result.
    state: watch::Sender<ResultState>,
}

impl ResultCell {
    /// Build the empty result of a child that runs.
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            blocks: Mutex::new(Some(Vec::new())),
            state: watch::channel(ResultState::Running).0,
        })
    }

    /// Take the lock of the blocks.
    ///
    /// A poisoned lock means a panic while a call held it. The list stays
    /// usable, so the recovery keeps it.
    fn blocks(&self) -> std::sync::MutexGuard<'_, Option<Blocks>> {
        self.blocks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keep one block of output. A result that is gone keeps nothing.
    fn push(&self, fd: u8, data: Vec<u8>) {
        if let Some(blocks) = self.blocks().as_mut() {
            blocks.push((fd, data));
        }
    }

    /// Record the end of the child. A result that is gone stays gone.
    pub(crate) fn finish(&self, end: ChildEnd) {
        self.state.send_if_modified(|state| {
            if *state == ResultState::Running {
                *state = ResultState::Ended(end);
                return true;
            }
            false
        });
    }

    /// Drop the output at the end of the terminal session.
    pub(crate) fn drop_result(&self) {
        *self.blocks() = None;
        self.state.send_replace(ResultState::Gone);
    }

    /// Read the state from now on.
    fn subscribe(&self) -> watch::Receiver<ResultState> {
        self.state.subscribe()
    }

    /// Take the output out for one read.
    fn take_blocks(&self) -> Blocks {
        self.blocks()
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    /// Put the output of a read that failed back.
    fn put_back(&self, taken: Blocks) {
        if let Some(blocks) = self.blocks().as_mut() {
            *blocks = taken;
        }
    }

    /// Copy the result for the holder state document.
    ///
    /// The cell keeps its own output: a restart that fails goes on with
    /// it. The copy wipes itself at its drop.
    pub(crate) fn export(&self) -> SavedResult {
        let blocks = self.blocks().as_ref().map(|blocks| {
            blocks
                .iter()
                .map(|(fd, data)| BlockState {
                    fd: *fd,
                    data: data.as_slice().into(),
                })
                .collect()
        });
        let state = match *self.state.borrow() {
            ResultState::Running => ResultPhase::Running,
            ResultState::Ended(end) => ResultPhase::Ended(end),
            ResultState::Gone => ResultPhase::Gone,
        };
        SavedResult { blocks, state }
    }

    /// Build the result of a child from the holder state document.
    ///
    /// The blocks move out of the document with no copy.
    pub(crate) fn import(saved: &mut SavedResult) -> Arc<Self> {
        let blocks = saved.blocks.as_mut().map(|blocks| {
            blocks
                .iter_mut()
                .map(|block| (block.fd, block.data.take()))
                .collect()
        });
        let state = match saved.state {
            ResultPhase::Running => ResultState::Running,
            ResultPhase::Ended(end) => ResultState::Ended(end),
            ResultPhase::Gone => ResultState::Gone,
        };
        Arc::new(Self {
            blocks: Mutex::new(blocks),
            state: watch::channel(state).0,
        })
    }

    /// The number of bytes that the cell keeps, for a test.
    #[cfg(test)]
    fn kept_bytes(&self) -> usize {
        self.blocks()
            .as_ref()
            .map(|blocks| blocks.iter().map(|(_, data)| data.len()).sum())
            .unwrap_or(0)
    }
}

/// Where the output of one child goes.
#[derive(Debug)]
pub(crate) enum Output {
    /// To the Controller of a synchronous exec, as `exec_output` messages.
    ///
    /// The channel is bounded. A Controller that reads slowly fills it,
    /// and the pipe readers then wait.
    Stream(ExecStream),
    /// Into the result of an asynchronous child.
    Keep(Arc<ResultCell>),
}

/// The messages of a synchronous exec on their way to the Controller.
///
/// The job counts each message that it gives to the writer. The writer
/// counts each message that it wrote in full. A pause holds only when the
/// two counts are equal. No frame is then half written, and no message
/// waits in the old image of a restart in place.
#[derive(Debug)]
pub(crate) struct ExecStream {
    /// The channel to the writer.
    sender: mpsc::Sender<SessionMsg>,
    /// The number of messages that went into the channel.
    sent: u64,
    /// The number of messages that the writer wrote in full. A writer
    /// that ended drops its end.
    written: watch::Receiver<u64>,
}

impl ExecStream {
    /// A stream with no writer that counts, for a child without a
    /// Controller and for a test.
    pub(crate) fn uncounted(sender: mpsc::Sender<SessionMsg>) -> Self {
        Self {
            sender,
            sent: 0,
            written: watch::channel(0).1,
        }
    }
}

/// Map the status of a shell to the end of a child.
fn child_end(end: ExecEnd) -> ChildEnd {
    match end {
        ExecEnd::Code(code) => ChildEnd::Code(code),
        ExecEnd::Signal(signal) => ChildEnd::Signal(signal),
    }
}

/// Run one child until its process group ends, and return its end.
///
/// The loop carries the output of the child to `output`. It ends when
/// the shell ended, no member of its group lives, and both pipes reached
/// their end. An ask of `stop` starts the end of the group: SIGTERM, then
/// SIGKILL one last step before [`END_BOUND`]. The exit of the shell
/// while its group holds a member starts the same end. A stream that is
/// gone starts it too, and the rest of the output goes nowhere.
///
/// The loop alone signals the group, and it reaps the shell only after
/// its last signal. The operating system thus holds the process group ID
/// until then, and no signal reaches the group of another owner.
#[cfg(test)]
pub(crate) async fn run(job: Job, output: Output, stop: &StopSignal) -> ChildEnd {
    run_with(job, output, stop, &PauseSignal::new()).await.0
}

/// Run one child as [`run`] does, and park its pipe readers on a pause.
///
/// A pause of `pause` stops the reads of both pipes. The loop takes each
/// block that a reader already read. A synchronous child also waits until
/// the writer wrote each message in full. The loop then reports the pause
/// as held (see [`PauseSignal::wait_parked`]). The output that the child
/// writes in the pause waits in its pipes. The end of the group goes on as
/// before. A release starts the reads again.
///
/// The end of the loop passes the gate of the pause (see
/// [`Gate::child_end`]). Before the pass, an ended job holds a pause only
/// when the writer wrote each message. During the export of a restart the
/// job waits at the gate. It then has not closed its pipes or reaped its
/// shell. The holder
/// state document thus names open pipes and an unreaped shell, and the
/// new image takes the end over. The answer carries the pass. The caller
/// records the end and then drops it.
pub(crate) async fn run_with(
    job: Job,
    output: Output,
    stop: &StopSignal,
    pause: &PauseSignal,
) -> (ChildEnd, GatePass) {
    let Job {
        mut guard,
        stdout,
        stderr,
        pid,
        pgid,
    } = job;
    let (blocks_tx, mut blocks_rx) = mpsc::channel(BLOCK_DEPTH);
    // The handles keep the answer of each reader, its pipe, until the
    // end of the job.
    let readers = (
        tokio::spawn(read_blocks(
            FD_STDOUT,
            stdout,
            blocks_tx.clone(),
            pause.subscribe(),
        )),
        tokio::spawn(read_blocks(FD_STDERR, stderr, blocks_tx, pause.subscribe())),
    );
    // The readers that still read, and the readers that a pause parked.
    let mut live_readers = 2_usize;
    let mut parked = 0_usize;
    let (stream, keep, mut sent, mut written) = match output {
        Output::Stream(stream) => (Some(stream.sender), None, stream.sent, Some(stream.written)),
        Output::Keep(cell) => (None, Some(cell), 0, None),
    };
    let mut asked = stop.subscribe();
    let leader = wait_leader_end(pid);
    tokio::pin!(leader);
    let mut leader_gone = false;
    let mut group_gone = false;
    let mut bound_passed = false;
    let mut blocks_done = false;
    let mut end = EndState::new();
    // When the loop stops waiting for the ends of the pipes. A process
    // that left the group can hold them, so the end of the group bounds
    // the wait.
    let mut drain_at: Option<tokio::time::Instant> = None;
    // The message that waits for room in the stream.
    let mut pending: Option<SessionMsg> = None;
    // Whether the stream of the Controller is gone.
    let mut stream_gone = false;

    while !bound_passed && (!leader_gone || !group_gone || !blocks_done) {
        // A pause holds when every reader that still reads is parked. No
        // message may wait for the stream, and the writer wrote each
        // message. A writer that ended writes nothing more.
        let flushed = written
            .as_ref()
            .is_none_or(|written| written.has_changed().is_err() || *written.borrow() == sent);
        pause.report(
            pause.asked()
                && (parked >= live_readers || blocks_done)
                && pending.is_none()
                && flushed,
        );
        // A deadline that never fires stands for a step that is not due.
        let far = tokio::time::Instant::now() + END_BOUND + END_BOUND;
        let kill_deadline = end.kill_at.unwrap_or(far);
        let scan_deadline = end.scan_at.unwrap_or(far);
        let bound_deadline = end.at.unwrap_or(far);
        let drain_deadline = drain_at.unwrap_or(far);
        tokio::select! {
            () = &mut leader, if !leader_gone => {
                leader_gone = true;
                // A member that outlives the shell meets the end of the
                // group. The read of this moment decides.
                group_gone = !group_member_lives(pgid, pid, Duration::ZERO).await;
                if group_gone {
                    end.scan_at = None;
                } else {
                    end.begin(pgid, tokio::time::Instant::now() + END_BOUND);
                    drain_at = drain_at.or(end.kill_at);
                    end.first_scan();
                }
            }
            () = wait_asked(&mut asked), if !end.running => {
                end.begin(pgid, tokio::time::Instant::now() + END_BOUND);
                drain_at = end.kill_at;
            }
            () = tokio::time::sleep_until(scan_deadline), if end.scan_at.is_some() => {
                end.scan_at = None;
                if group_member_lives(pgid, pid, GROUP_SCAN_AGE).await {
                    end.scan_again();
                } else {
                    group_gone = true;
                }
            }
            () = tokio::time::sleep_until(bound_deadline), if end.at.is_some() => {
                bound_passed = true;
            }
            () = tokio::time::sleep_until(drain_deadline), if drain_at.is_some() => {
                // A member of the group still holds the pipes. It meets
                // the second signal here, and the rest of the output goes.
                end.kill(pgid);
                blocks_done = true;
                drain_at = None;
            }
            () = tokio::time::sleep_until(kill_deadline), if end.kill_at.is_some() => {
                end.kill(pgid);
            }
            // The writer wrote a message. During a pause the loop reads the
            // count again, so the pause can hold.
            () = wait_written(written.as_mut()), if pause.asked() && !flushed => {}
            permit = reserve(stream.as_ref()), if pending.is_some() => match permit {
                Some(permit) => {
                    if let Some(message) = pending.take() {
                        permit.send(message);
                        sent = sent.saturating_add(1);
                    }
                }
                None => {
                    // The Controller is gone. The child ends with it, and
                    // the rest of its output goes nowhere.
                    stream_gone = true;
                    pending = None;
                    end.begin(pgid, tokio::time::Instant::now() + END_BOUND);
                    drain_at = drain_at.or(end.kill_at);
                }
            },
            block = blocks_rx.recv(), if !blocks_done && pending.is_none() => match block {
                Some(Block::Data(fd, data)) => {
                    if let Some(cell) = &keep {
                        cell.push(fd, data);
                    } else if !stream_gone {
                        pending = Some(SessionMsg::ExecOutput { fd, data });
                    }
                }
                Some(Block::Parked) => parked += 1,
                Some(Block::Resumed) => parked = parked.saturating_sub(1),
                Some(Block::End) => live_readers = live_readers.saturating_sub(1),
                None => {
                    blocks_done = true;
                    drain_at = None;
                }
            },
        }
    }

    // An ended job reads nothing more. It holds a pause once the writer
    // wrote each message that it sent. No message then waits in the old
    // image of a restart. The quiesce bounds that wait. During the export
    // of a restart the job waits at the gate. Each reader keeps its pipe
    // until this point, also after the end of the pipe.
    let pass = loop {
        let flushed = written
            .as_ref()
            .is_none_or(|written| written.has_changed().is_err() || *written.borrow() == sent);
        pause.report(flushed);
        if flushed {
            break pause.gate.child_end().await;
        }
        tokio::select! {
            pass = pause.gate.child_end() => break pass,
            () = wait_written(written.as_mut()) => {}
        }
    };
    // A job that passed the gate holds any later pause.
    pause.report(true);
    readers.0.abort();
    readers.1.abort();
    drop(readers);
    // A member can start after the last read of the group. The shell is
    // unreaped, so this signal reaches the members of this child alone.
    let _ = signal_group(pgid, libc::SIGKILL);
    let status = if end.running {
        tokio::time::timeout(END_LAST_STEP, guard.reap())
            .await
            .unwrap_or(ExecEnd::Code(1))
    } else {
        guard.reap().await
    };
    (child_end(status), pass)
}

/// Wait until the writer of a stream wrote one more message.
///
/// A writer that ended ends the wait at once. The next turn of the loop
/// reads that writer as flushed. Without a writer the wait never ends.
async fn wait_written(written: Option<&mut watch::Receiver<u64>>) {
    match written {
        Some(written) => {
            let _ = written.changed().await;
        }
        None => std::future::pending().await,
    }
}

/// Wait until somebody asks for the end of the child.
///
/// A signal whose every sender is gone asks too, so no child outlives its
/// owners.
async fn wait_asked(asked: &mut watch::Receiver<bool>) {
    let _ = asked.wait_for(|asked| *asked).await;
}

/// Wait until a result leaves the running state, and read that state.
///
/// A cell that is gone gives [`ResultState::Gone`].
async fn wait_result(state: &mut watch::Receiver<ResultState>) -> ResultState {
    match state.wait_for(|state| *state != ResultState::Running).await {
        Ok(state) => *state,
        Err(_) => ResultState::Gone,
    }
}

/// Wait for room in the stream, or forever without a stream.
async fn reserve(
    stream: Option<&mpsc::Sender<SessionMsg>>,
) -> Option<mpsc::Permit<'_, SessionMsg>> {
    match stream {
        Some(sender) => sender.reserve().await.ok(),
        None => std::future::pending().await,
    }
}

/// Read one pipe of a child in blocks of at most [`MAX_DATA_BYTES`].
///
/// The reader ends at the end of the pipe, at a failed read, and when the
/// job drops the receiver.
///
/// At a pause the reader stops before its next read, or it drops a read
/// that waits. A dropped read takes no byte of the pipe. The reader then
/// sends [`Block::Parked`] and waits for the release. It sends
/// [`Block::End`] at the end of the pipe.
///
/// The answer is the pipe. The job keeps it open until its own end. The
/// descriptor number in the holder state document thus always names it.
async fn read_blocks<R>(
    fd: u8,
    mut pipe: R,
    blocks: mpsc::Sender<Block>,
    mut pause: watch::Receiver<bool>,
) -> R
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut buffer = vec![0u8; MAX_DATA_BYTES];
    loop {
        if *pause.borrow_and_update() {
            if blocks.send(Block::Parked).await.is_err() {
                return pipe;
            }
            if pause.wait_for(|paused| !*paused).await.is_err() {
                return pipe;
            }
            if blocks.send(Block::Resumed).await.is_err() {
                return pipe;
            }
            continue;
        }
        let read = tokio::select! {
            read = pipe.read(&mut buffer) => read,
            changed = pause.changed() => match changed {
                Ok(()) => continue,
                // The signal is gone, so no pause comes. The read goes on.
                Err(_) => pipe.read(&mut buffer).await,
            },
        };
        let read = match read {
            Ok(0) | Err(_) => {
                let _ = blocks.send(Block::End).await;
                return pipe;
            }
            Ok(read) => read,
        };
        if blocks
            .send(Block::Data(fd, buffer[..read].to_vec()))
            .await
            .is_err()
        {
            return pipe;
        }
    }
}

/// One message of a pipe reader to the loop of its job.
#[derive(Debug)]
enum Block {
    /// A block of output and its descriptor number.
    Data(u8, Vec<u8>),
    /// The reader parked at a pause.
    Parked,
    /// The reader left a pause.
    Resumed,
    /// The pipe reached its end.
    End,
}

/// The pause of one child for a restart in place.
///
/// The holder asks for the pause and waits until the job holds it. The
/// job then reads no more output. The output that comes later waits in the
/// pipes for the new image. A release starts the reads again.
#[derive(Debug, Clone)]
pub(crate) struct PauseSignal {
    /// Whether the holder asks for the pause.
    asked: Arc<watch::Sender<bool>>,
    /// Whether the job holds the pause.
    parked: Arc<watch::Sender<bool>>,
    /// The gate of the holder, which the end of the job passes.
    gate: Arc<Gate>,
}

impl PauseSignal {
    /// Build a signal with no pause and a gate of its own, for a test.
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::with_gate(Gate::new())
    }

    /// Build a signal with no pause and the gate of the holder.
    pub(crate) fn with_gate(gate: Arc<Gate>) -> Self {
        Self {
            asked: Arc::new(watch::channel(false).0),
            parked: Arc::new(watch::channel(false).0),
            gate,
        }
    }

    /// Ask for the pause.
    pub(crate) fn ask(&self) {
        self.asked.send_replace(true);
    }

    /// Release the pause.
    pub(crate) fn release(&self) {
        self.asked.send_replace(false);
    }

    /// Wait until the job holds the pause. A job that ended holds it too.
    pub(crate) async fn wait_parked(&self) {
        let mut parked = self.parked.subscribe();
        let _ = parked.wait_for(|parked| *parked).await;
    }

    /// Report whether the pause is asked for.
    fn asked(&self) -> bool {
        *self.asked.borrow()
    }

    /// Read the asks from now on.
    fn subscribe(&self) -> watch::Receiver<bool> {
        self.asked.subscribe()
    }

    /// Record whether the job holds the pause. The end of the job holds
    /// it for good.
    fn report(&self, held: bool) {
        self.parked.send_if_modified(|parked| {
            let changed = *parked != held;
            *parked = held;
            changed
        });
    }
}

/// What an `exec_start` asks for.
#[derive(Debug, Clone)]
pub(crate) struct ChildRequest {
    /// The selector of the session: a name, or `$` and an ID. Without a
    /// selector the child runs in an ephemeral terminal session.
    pub selector: Option<String>,
    /// Whether the child runs on after the answer.
    pub run_async: bool,
    /// The words of the command.
    pub words: Vec<String>,
    /// The working directory that the Controller named.
    pub cwd: Option<String>,
    /// The Controller that asked.
    pub controller: ControllerInfo,
}

/// A child that started, with what its flow needs.
#[derive(Debug)]
pub(crate) struct StartedChild {
    /// The session ID.
    pub session: String,
    /// The child ID.
    pub id: String,
    /// The handle of an asynchronous child.
    pub handle: Option<String>,
    /// The child.
    pub job: Job,
    /// The ask for its end.
    pub stop: StopSignal,
    /// The pause for a restart in place.
    pub pause: PauseSignal,
    /// The result of an asynchronous child.
    pub result: Option<Arc<ResultCell>>,
    /// The end of the child, for a `child_stop`.
    pub ended: EndCell,
}

/// Serve one `exec_start`.
///
/// The request names a terminal session, or none for an ephemeral one.
/// A child that did not start gives one `error`. A synchronous child gives
/// `exec_started`, its output, and `exec_exit`. A message of the
/// Controller ends the child: `exec_stop`, any other message, and the end
/// of the connection. An asynchronous child gives `exec_queued` and runs
/// on in its own task. The end of a child reaches the registry mirror
/// before `exec_exit` leaves.
///
/// `pass` is the pass of the request through the gate of the holder. The
/// call drops it after the start: a restart in place keeps the stream of
/// a synchronous child (see [`stream_child`]).
pub(crate) async fn serve_exec(
    holder: Arc<Holder>,
    mut stream: UnixStream,
    request: ChildRequest,
    pass: GatePass,
) {
    let started = match holder.start_child(request).await {
        Ok(started) => started,
        Err(code) => {
            send(&mut stream, &error(code)).await;
            return;
        }
    };
    let StartedChild {
        session,
        id,
        handle,
        job,
        stop,
        pause,
        result,
        ended,
    } = started;
    if let (Some(handle), Some(cell)) = (handle, result) {
        let parts = JobParts {
            stop,
            pause,
            result: Some(cell),
            ended,
        };
        spawn_job(Arc::clone(&holder), session, id.clone(), job, parts);
        send(&mut stream, &SessionMsg::ExecQueued { id, handle }).await;
        return;
    }
    // The entry keeps a copy of the stream for a restart in place. The
    // pass still holds, so no export falls between the start and the copy.
    holder.keep_exec_fd(&session, &id, stream.as_fd());
    drop(pass);
    let parts = JobParts {
        stop,
        pause,
        result: None,
        ended,
    };
    let first = SessionMsg::ExecStarted {
        id: id.clone(),
        handle: None,
    };
    stream_child(holder, stream, session, id, job, parts, Some(first)).await;
}

/// Run one synchronous child and stream it to its Controller until its
/// end.
///
/// `first` goes out before the output. The end of the child reaches the
/// registry mirror before `exec_exit` leaves. A message of the Controller
/// ends the child (see [`watch_controller`]). The new image of a restart
/// in place calls this with the connection that the old image kept. The
/// Controller then sees a pause in the output and no other change.
pub(crate) async fn stream_child(
    holder: Arc<Holder>,
    stream: UnixStream,
    session: String,
    id: String,
    job: Job,
    parts: JobParts,
    first: Option<SessionMsg>,
) {
    let JobParts {
        stop, pause, ended, ..
    } = parts;
    let (reader, writer) = stream.into_split();
    let (messages, queue) = mpsc::channel(STREAM_DEPTH);
    let (count, written) = watch::channel(0_u64);
    let writer_task = tokio::spawn(write_messages(queue, writer, count));
    let watcher = tokio::spawn(watch_controller(reader, stop.clone()));
    let mut sent = 0_u64;
    if let Some(first) = first
        && messages.send(first).await.is_ok()
    {
        sent = 1;
    }
    let output = Output::Stream(ExecStream {
        sender: messages.clone(),
        sent,
        written,
    });
    let (end, pass) = run_with(job, output, &stop, &pause).await;
    holder.child_ended(&session, &id, end);
    ended.record(end);
    let (code, signal) = match end {
        ChildEnd::Code(code) => (Some(code), None),
        ChildEnd::Signal(signal) => (None, Some(signal)),
    };
    let _ = messages.send(SessionMsg::ExecExit { code, signal }).await;
    drop(messages);
    watcher.abort();
    // The writer sends the last messages, then the connection closes. The
    // pass of the end holds a restart until then.
    let _ = writer_task.await;
    drop(pass);
}

/// Run one child in a task of its own until its end, and record the end.
///
/// The output goes into `result`. A child without a result has no
/// Controller, so its stream is gone. The group rule then ends it at once
/// (see [`run`]). The registry mirror learns the end first. A reader that wakes
/// at the end then finds the registry in its last state.
pub(crate) fn spawn_job(
    holder: Arc<Holder>,
    session: String,
    id: String,
    job: Job,
    parts: JobParts,
) {
    let JobParts {
        stop,
        pause,
        result,
        ended,
    } = parts;
    tokio::spawn(async move {
        let output = match &result {
            Some(cell) => Output::Keep(Arc::clone(cell)),
            None => Output::Stream(ExecStream::uncounted(mpsc::channel(1).0)),
        };
        let (end, pass) = run_with(job, output, &stop, &pause).await;
        holder.child_ended(&session, &id, end);
        ended.record(end);
        if let Some(cell) = result {
            cell.finish(end);
        }
        drop(pass);
    });
}

/// The parts of a child entry that the job task of the child holds.
#[derive(Debug, Clone)]
pub(crate) struct JobParts {
    /// The ask for the end of the child.
    pub stop: StopSignal,
    /// The pause for a restart in place.
    pub pause: PauseSignal,
    /// The result of an asynchronous child.
    pub result: Option<Arc<ResultCell>>,
    /// The end of the child.
    pub ended: EndCell,
}

/// Send the messages of one synchronous exec on its connection, in order.
///
/// The write has no time bound: the Service reads the holder only while
/// the stream holds credit. A failed write ends the task, and the job
/// then reads the stream as gone. `count` counts each message that the
/// task wrote in full (see [`ExecStream`]).
async fn write_messages(
    mut queue: mpsc::Receiver<SessionMsg>,
    mut writer: OwnedWriteHalf,
    count: watch::Sender<u64>,
) {
    while let Some(message) = queue.recv().await {
        if socket::write_msg(&mut writer, &message).await.is_err() {
            return;
        }
        count.send_modify(|written| *written = written.saturating_add(1));
    }
}

/// Read the Controller of one synchronous exec.
///
/// `exec_stop` asks for the end of the child. Every other message asks for
/// it too, and so does the end of the connection. The stream of the child
/// is then gone or broken.
///
/// The watch reads no byte. It waits until a byte or the end of the
/// connection is there, and it looks at it with `MSG_PEEK`. A message of
/// the Controller thus stays in the socket. A restart in place keeps the
/// connection, and the new image reads the same message.
async fn watch_controller(reader: OwnedReadHalf, stop: StopSignal) {
    let fd = reader.as_ref().as_raw_fd();
    let mut probe = [0_u8; 1];
    loop {
        if reader.readable().await.is_err() {
            break;
        }
        let peeked = reader.as_ref().try_io(Interest::READABLE, || {
            // SAFETY: `probe` is a live buffer of one byte, and `fd` is the
            // open descriptor of this connection. `MSG_PEEK` leaves the
            // byte in the socket.
            let answer = unsafe {
                libc::recv(
                    fd,
                    probe.as_mut_ptr().cast(),
                    probe.len(),
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                )
            };
            if answer < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(answer)
            }
        });
        match peeked {
            // A byte, or the end of the connection.
            Ok(_) => break,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(_) => break,
        }
    }
    stop.ask();
}

/// Serve one `exec_result`.
///
/// The read waits until the child ends. It then sends each output block
/// as `exec_output`, in order, and one `exec_exit`. The holder deletes the
/// result after the last write. A handle without a result gives
/// `result_not_found`. Four cases have no result: a handle that never
/// existed, and a second read. A read that another read took first, and a
/// handle whose terminal session ended.
///
/// The end of the connection during the wait changes nothing: the child
/// and its result stay. A write that fails puts the result back, so a
/// later read still gets it.
pub(crate) async fn serve_result(holder: Arc<Holder>, mut stream: UnixStream, handle: &str) {
    let Some((session, id, cell)) = holder.find_result(handle) else {
        send(&mut stream, &error(ERR_RESULT_NOT_FOUND)).await;
        return;
    };
    // The first reader that waits keeps its connection across a restart
    // in place. The child entry owns a copy, and the holder state document
    // names that copy.
    let kept = holder.keep_exec_fd(&session, &id, stream.as_fd());
    let mut state = cell.subscribe();
    // A later reader keeps no connection across the restart. At the
    // restart event it gets `restart_running`, so its Controller learns of
    // the restart and can read again.
    let mut notice = holder.restart_notice();
    let seen = tokio::select! {
        seen = wait_result(&mut state) => seen,
        () = async {
            let _ = notice.wait_for(|sent| *sent).await;
        }, if !kept => {
            send(&mut stream, &error(ERR_RESTART_RUNNING)).await;
            return;
        }
        () = socket::peer_closed(&stream) => {
            // The copy closes only through the gate. The export of a
            // restart thus never names a closed descriptor.
            let _pass = holder.gate().request().await;
            if kept {
                holder.drop_exec_fd(&session, &id);
            }
            return;
        }
    };
    // The answer is a one-shot request from here on. During a restart the
    // read waits, and the new image answers on the kept connection.
    let _pass = holder.gate().request().await;
    if kept {
        holder.drop_exec_fd(&session, &id);
    }
    let ResultState::Ended(end) = seen else {
        send(&mut stream, &error(ERR_RESULT_NOT_FOUND)).await;
        return;
    };
    // One lock of the table takes the child out. A second reader thus
    // finds nothing from here on.
    let Some(entry) = holder.take_child(&session, &id) else {
        send(&mut stream, &error(ERR_RESULT_NOT_FOUND)).await;
        return;
    };
    let blocks = cell.take_blocks();
    if deliver(&mut stream, &blocks, end).await {
        return;
    }
    cell.put_back(blocks);
    holder.restore_child(&session, entry);
}

/// Write one kept result on a connection: the blocks, then the end.
///
/// The answer is false when a write failed.
async fn deliver(stream: &mut UnixStream, blocks: &[(u8, Vec<u8>)], end: ChildEnd) -> bool {
    for (fd, data) in blocks {
        let message = SessionMsg::ExecOutput {
            fd: *fd,
            data: data.clone(),
        };
        if !send(stream, &message).await {
            return false;
        }
    }
    let (code, signal) = match end {
        ChildEnd::Code(code) => (Some(code), None),
        ChildEnd::Signal(signal) => (None, Some(signal)),
    };
    send(stream, &SessionMsg::ExecExit { code, signal }).await
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// The forks of [`Job::start`], counted for each command text.
    ///
    /// The count is global, because a start runs on any worker thread. A
    /// test reads the count of its own command text. Other tests thus do
    /// not change it.
    static STARTS: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());

    /// Count one fork of a command text.
    pub(crate) fn count_start(command: &str) {
        *STARTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(command.to_string())
            .or_default() += 1;
    }

    /// The number of forks of a command text.
    pub(crate) fn start_count(command: &str) -> usize {
        STARTS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(command)
            .copied()
            .unwrap_or(0)
    }

    /// A signal of this process set to SIG_IGN until the drop.
    struct Ignored {
        /// The signal number.
        signal: libc::c_int,
        /// The action before the change.
        old: libc::sigaction,
    }

    impl Ignored {
        /// Set one signal of this process to SIG_IGN.
        fn set(signal: libc::c_int) -> Self {
            // SAFETY: `sigaction` holds a handler, a signal set, and plain
            // numbers. A zeroed value of that shape is valid.
            let mut ignore: libc::sigaction = unsafe { std::mem::zeroed() };
            ignore.sa_sigaction = libc::SIG_IGN;
            // SAFETY: as above.
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: both values are live locals of the shape that
            // `sigaction` reads and writes.
            let answer = unsafe { libc::sigaction(signal, &ignore, &mut old) };
            assert_eq!(answer, 0, "the signal must take SIG_IGN");
            Self { signal, old }
        }
    }

    impl Drop for Ignored {
        fn drop(&mut self) {
            // SAFETY: `old` holds the action that `sigaction` wrote.
            unsafe { libc::sigaction(self.signal, &self.old, std::ptr::null_mut()) };
        }
    }

    /// Run one child to its end and collect its output.
    async fn run_to_end(command: &str, stop: &StopSignal) -> (Vec<u8>, Vec<u8>, ChildEnd) {
        let dir = std::env::temp_dir();
        let job = Job::start(Path::new("/bin/sh"), &dir, command, JobEnv::Pane)
            .expect("the child must start");
        let (sender, mut queue) = mpsc::channel(STREAM_DEPTH);
        let collect = tokio::spawn(async move {
            let mut out = Vec::new();
            let mut err = Vec::new();
            while let Some(message) = queue.recv().await {
                if let SessionMsg::ExecOutput { fd, data } = message {
                    if fd == FD_STDOUT {
                        out.extend_from_slice(&data);
                    } else {
                        err.extend_from_slice(&data);
                    }
                }
            }
            (out, err)
        });
        let end = run(job, Output::Stream(ExecStream::uncounted(sender)), stop).await;
        let (out, err) = collect.await.expect("the collector must end");
        (out, err, end)
    }

    /// The child starts with the default action of each signal and an
    /// empty mask. This holds also when the holder ignores SIGHUP and
    /// SIGTERM.
    ///
    /// The holder ignores SIGHUP and SIGTERM. A child reports the action
    /// of both signals and the mask of SIGHUP: none is ignored or blocked.
    /// A second child sleeps, and the stop asks for its end. SIGTERM ends
    /// it at once, well before the SIGKILL of the fifth second.
    ///
    /// Falsification: drop `reset_signals` from the hook of `Job::start`.
    /// The child then reports both signals ignored, and the stop needs
    /// SIGKILL: both assertions go RED.
    #[tokio::test]
    async fn child_resets_its_signals() {
        let _hangup = Ignored::set(libc::SIGHUP);
        let _terminate = Ignored::set(libc::SIGTERM);
        let report = "exec perl -e 'use POSIX qw(sigprocmask SIG_BLOCK SIGHUP); \
            my $m = POSIX::SigSet->new; sigprocmask(SIG_BLOCK, POSIX::SigSet->new, $m); \
            printf(\"hup=%s term=%s blocked=%d\\n\", $SIG{HUP} // \"DEFAULT\", \
            $SIG{TERM} // \"DEFAULT\", $m->ismember(SIGHUP) ? 1 : 0);'";
        let (out, _, end) = run_to_end(report, &StopSignal::new()).await;
        let out = String::from_utf8_lossy(&out);
        assert_eq!(
            out.trim(),
            "hup=DEFAULT term=DEFAULT blocked=0",
            "the child starts with the default actions: {out}"
        );
        assert_eq!(end, ChildEnd::Code(0));

        let stop = StopSignal::new();
        let asker = stop.clone();
        let started = tokio::time::Instant::now();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            asker.ask();
        });
        let (_, _, end) = run_to_end("exec sleep 30", &stop).await;
        assert_eq!(
            end,
            ChildEnd::Signal(libc::SIGTERM),
            "SIGTERM ends the child"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "no SIGKILL was needed: {:?}",
            started.elapsed()
        );
    }

    /// The exit of the shell ends a member that it left in its group.
    ///
    /// The command starts a sleeper in the background and exits with 7.
    /// The child ends with code 7 within the end bound. The sleeper is
    /// gone: no process of the group outlives the child.
    ///
    /// Falsification: let the leader arm of `run` treat the group as gone
    /// without the read. The loop then waits for the pipes that the
    /// sleeper holds, and the bound assertion goes RED.
    #[tokio::test]
    async fn shell_exit_ends_the_group() {
        let dir = tempfile::tempdir().expect("the directory must open");
        let mark = dir.path().join("pid");
        let command = format!("sleep 30 & echo $! > '{}'; exit 7", mark.display());
        let started = tokio::time::Instant::now();
        let (_, _, end) = run_to_end(&command, &StopSignal::new()).await;
        assert_eq!(end, ChildEnd::Code(7));
        assert!(
            started.elapsed() < END_BOUND + Duration::from_secs(2),
            "the end keeps its bound: {:?}",
            started.elapsed()
        );
        let pid: i32 = std::fs::read_to_string(&mark)
            .expect("the child must write the PID")
            .trim()
            .parse()
            .expect("a PID");
        // SAFETY: `kill` with signal 0 probes the process and touches no
        // memory of this process.
        let alive = unsafe { libc::kill(pid, 0) } == 0;
        assert!(!alive, "the sleeper of the group is gone");
    }

    /// The read of the group at the exit of the shell is a read of that
    /// moment.
    ///
    /// The shell starts a member and waits. The member keeps SIGTERM: it
    /// writes a mark and exits. It reports its PID when its trap stands.
    /// The case then stores a shared reading of the group without the
    /// member. A read just before the member joined gives it. The shell
    /// exits at once, inside the age that the later reads of the end
    /// accept. The exit read finds the member, so the group gets SIGTERM.
    /// The member writes its mark, and it is gone at the end of the child.
    ///
    /// Falsification: let the leader arm of `run` read the group with
    /// `GROUP_SCAN_AGE`. The stored reading then answers, and the group
    /// gets only the last SIGKILL. The mark assertion goes RED.
    #[tokio::test]
    async fn shell_exit_reads_the_group_afresh() {
        let dir = tempfile::tempdir().expect("the directory must open");
        let ready = dir.path().join("ready");
        let mark = dir.path().join("mark");
        let go = dir.path().join("go");
        let made = std::process::Command::new("mkfifo")
            .arg(&go)
            .status()
            .expect("mkfifo must run");
        assert!(made.success(), "the pipe of the go signal must exist");
        let member = format!(
            "trap \"echo term > {mark}; exit 0\" TERM; echo $$ > {ready}; \
             while :; do sleep 1; done",
            mark = mark.display(),
            ready = ready.display(),
        );
        let command = format!(
            "sh -c '{member}' > /dev/null 2>&1 & read go < {go}; exit 0",
            go = go.display(),
        );
        let job = Job::start(Path::new("/bin/sh"), dir.path(), &command, JobEnv::Pane)
            .expect("the child must start");
        let shell = job.pid();
        let pgid = i32::try_from(shell).expect("a PID that fits");
        let (sender, mut queue) = mpsc::channel(STREAM_DEPTH);
        let drain = tokio::spawn(async move { while queue.recv().await.is_some() {} });
        let stop = StopSignal::new();
        let running = tokio::spawn(async move {
            run(job, Output::Stream(ExecStream::uncounted(sender)), &stop).await
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let member_pid: i32 = loop {
            if let Some(pid) = std::fs::read_to_string(&ready)
                .ok()
                .and_then(|text| text.trim().parse().ok())
            {
                break pid;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the member must report its PID"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        crate::spawn::store_leader_only_reading(pgid, shell);
        let fifo = go.clone();
        tokio::task::spawn_blocking(move || std::fs::write(fifo, b"go\n"))
            .await
            .expect("the write task must end")
            .expect("the go signal must reach the shell");

        let end = tokio::time::timeout(END_BOUND + Duration::from_secs(2), running)
            .await
            .expect("the child must end inside its bound")
            .expect("the run task must end");
        drain.await.expect("the drain must end");
        assert_eq!(end, ChildEnd::Code(0), "the shell exits with zero");
        assert_eq!(
            std::fs::read_to_string(&mark).unwrap_or_default().trim(),
            "term",
            "the member of the group gets SIGTERM"
        );
        // The parent of the member exited, so another process reaps it.
        // The probe waits a short time for that.
        let reaped_by = tokio::time::Instant::now() + Duration::from_secs(2);
        // SAFETY: `kill` with signal 0 probes the process and touches no
        // memory of this process.
        while unsafe { libc::kill(member_pid, 0) } == 0 && tokio::time::Instant::now() < reaped_by {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // SAFETY: as above.
        let alive = unsafe { libc::kill(member_pid, 0) } == 0;
        assert!(!alive, "the member of the group is gone");
    }

    /// An asynchronous child keeps its whole output, and the end of the
    /// session drops it.
    ///
    /// A child writes 8 MiB and exits with 5. The cell keeps every byte
    /// and records the code. A second child runs, and the end of its
    /// session drops its result. The state is then gone, and the cell
    /// keeps no byte.
    ///
    /// Falsification: let `ResultCell::push` keep only the last block.
    /// The byte count then goes RED.
    #[tokio::test]
    async fn result_keeps_the_whole_output() {
        let dir = std::env::temp_dir();
        let job = Job::start(
            Path::new("/bin/sh"),
            &dir,
            "head -c 8388608 /dev/zero; exit 5",
            JobEnv::Pane,
        )
        .expect("the child must start");
        let cell = ResultCell::new();
        let end = run(job, Output::Keep(Arc::clone(&cell)), &StopSignal::new()).await;
        cell.finish(end);
        assert_eq!(end, ChildEnd::Code(5));
        assert_eq!(cell.kept_bytes(), 8 * 1024 * 1024, "every byte stays");
        assert_eq!(*cell.subscribe().borrow(), ResultState::Ended(end));

        let job = Job::start(Path::new("/bin/sh"), &dir, "yes", JobEnv::Pane)
            .expect("the child must start");
        let cell = ResultCell::new();
        let stop = StopSignal::new();
        let task = tokio::spawn({
            let cell = Arc::clone(&cell);
            let stop = stop.clone();
            async move { run(job, Output::Keep(cell), &stop).await }
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        cell.drop_result();
        stop.ask();
        let end = task.await.expect("the job must end");
        cell.finish(end);
        assert_eq!(*cell.subscribe().borrow(), ResultState::Gone);
        assert_eq!(cell.kept_bytes(), 0, "the result is gone");
    }

    /// A child of the image before a restart runs on in the adopted form.
    ///
    /// The case starts a shell as a plain child of this process, as the
    /// old image did. The shell leads its own process group and writes
    /// into two pipes. The
    /// job takes the pipes and the process ID. The output reaches the
    /// result, the end is code 7, and the job reaps the shell itself.
    ///
    /// Falsification: let the reap of an adopted shell skip `waitpid`. The
    /// shell then stays a zombie that a second reap still finds, and that
    /// assertion goes RED.
    #[tokio::test]
    async fn an_adopted_child_runs_to_its_end() {
        use std::os::unix::process::CommandExt;
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "echo out; echo err >&2; sleep 0.3; exit 7"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0)
            .spawn()
            .expect("the child must start");
        let pid = child.id();
        let stdout: OwnedFd = child.stdout.take().expect("the output pipe").into();
        let stderr: OwnedFd = child.stderr.take().expect("the error pipe").into();
        // The plain handle neither waits for nor ends the child at its drop.
        drop(child);
        let pgid = i32::try_from(pid).expect("the process ID fits");
        let job = Job::adopt(pid, pgid, stdout, stderr).expect("the job must adopt the child");
        assert_eq!(job.pid(), pid);
        let running = job.running_state();
        assert_eq!(running.pgid, pgid);
        assert!(running.stdout_fd >= 3 && running.stderr_fd >= 3);
        let cell = ResultCell::new();
        let end = tokio::time::timeout(
            Duration::from_secs(10),
            run(job, Output::Keep(Arc::clone(&cell)), &StopSignal::new()),
        )
        .await
        .expect("the adopted child must end");
        assert_eq!(end, ChildEnd::Code(7));
        let blocks = cell.take_blocks();
        let kept = |fd: u8| -> Vec<u8> {
            blocks
                .iter()
                .filter(|(at, _)| *at == fd)
                .flat_map(|(_, data)| data.clone())
                .collect()
        };
        assert_eq!(kept(FD_STDOUT), b"out\n".to_vec());
        assert_eq!(kept(FD_STDERR), b"err\n".to_vec());
        assert_eq!(
            crate::spawn::reap_now(pid),
            crate::spawn::Reaped::NoChild,
            "the job reaped the shell"
        );
    }

    /// A kept result moves through the holder state document.
    ///
    /// The export copies the blocks and the state, and the cell keeps its
    /// own. The import moves the blocks out of the document with no copy.
    /// The new cell holds the same bytes in the same order, with the same
    /// end.
    #[test]
    fn a_result_moves_through_the_document() {
        let cell = ResultCell::new();
        let big: Vec<u8> = (0..70_000_u32).map(|n| (n % 251) as u8).collect();
        cell.push(FD_STDOUT, big.clone());
        cell.push(FD_STDERR, b"warning".to_vec());
        cell.finish(ChildEnd::Code(3));
        let mut saved = cell.export();
        assert_eq!(saved.state, ResultPhase::Ended(ChildEnd::Code(3)));
        assert_eq!(cell.kept_bytes(), 70_007, "the cell keeps its own output");
        let imported = ResultCell::import(&mut saved);
        assert!(
            saved
                .blocks
                .as_ref()
                .is_some_and(|blocks| blocks.iter().all(|block| block.data.is_empty())),
            "the blocks moved out"
        );
        assert_eq!(
            *imported.subscribe().borrow(),
            ResultState::Ended(ChildEnd::Code(3))
        );
        assert_eq!(
            imported.take_blocks(),
            vec![(FD_STDOUT, big), (FD_STDERR, b"warning".to_vec())]
        );

        let gone = ResultCell::new();
        gone.drop_result();
        let mut saved = gone.export();
        assert_eq!(saved.blocks, None);
        assert_eq!(saved.state, ResultPhase::Gone);
        let imported = ResultCell::import(&mut saved);
        assert_eq!(*imported.subscribe().borrow(), ResultState::Gone);
        assert_eq!(imported.kept_bytes(), 0);
    }

    /// A writer that takes its first message and then waits for a
    /// release. After the release it counts each message that it takes.
    ///
    /// The writer stands for a Controller that reads slowly. Its count
    /// sender stays alive until the drop of the task.
    fn slow_writer(
        mut queue: mpsc::Receiver<SessionMsg>,
        count: watch::Sender<u64>,
        release: Arc<tokio::sync::Notify>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let _first = queue.recv().await;
            release.notified().await;
            let mut done = 1_u64;
            count.send_replace(done);
            while let Ok(Some(_message)) =
                tokio::time::timeout(Duration::from_millis(300), queue.recv()).await
            {
                done += 1;
                count.send_replace(done);
            }
            std::future::pending::<()>().await;
        })
    }

    /// A job that ended holds a pause only after the writer wrote each
    /// message.
    ///
    /// The gate is sealed, as in the quiesce of a restart. The child prints
    /// 80 000 bytes and ends, so its job waits at the gate. The writer takes
    /// one message and blocks. The pause then does not hold, because the
    /// old image would lose the messages at the exec. After the release of
    /// the writer the pause holds. The job waits at the gate until it
    /// opens, and the child then gives code 0.
    ///
    /// Falsification: let the job report the pause as held at the end of
    /// its loop, as before. The first assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_ended_job_holds_the_pause_only_after_the_writer() {
        let dir = std::env::temp_dir();
        let job = Job::start(
            Path::new("/bin/sh"),
            &dir,
            "head -c 80000 /dev/zero | tr '\\0' x",
            JobEnv::Pane,
        )
        .expect("the child must start");
        let (sender, queue) = mpsc::channel(64);
        let (count, written) = watch::channel(0_u64);
        let release = Arc::new(tokio::sync::Notify::new());
        let writer = slow_writer(queue, count, Arc::clone(&release));
        let output = Output::Stream(ExecStream {
            sender,
            sent: 0,
            written,
        });
        let stop = StopSignal::new();
        let pause = PauseSignal::new();
        pause.gate.close();
        pause.gate.seal();
        let runner = tokio::spawn({
            let pause = pause.clone();
            async move { run_with(job, output, &stop, &pause).await }
        });
        tokio::time::sleep(Duration::from_millis(1500)).await;
        pause.ask();
        let early = tokio::time::timeout(Duration::from_secs(2), pause.wait_parked())
            .await
            .is_ok();
        assert!(!early, "the pause must not hold while the writer lags");
        release.notify_one();
        let late = tokio::time::timeout(Duration::from_secs(3), pause.wait_parked())
            .await
            .is_ok();
        assert!(late, "the pause holds after the writer caught up");
        assert!(!runner.is_finished(), "the job waits at the sealed gate");
        pause.gate.open();
        let (end, pass) = tokio::time::timeout(Duration::from_secs(5), runner)
            .await
            .expect("the job must end after the gate opens")
            .expect("the job task must not panic");
        drop(pass);
        assert_eq!(end, ChildEnd::Code(0));
        writer.abort();
    }

    /// A running job holds a pause only after the writer wrote each
    /// message.
    ///
    /// The child prints a burst of 70 000 bytes and sleeps. The loop gives
    /// every block to the writer, so no message waits in the loop. The
    /// writer takes one message and blocks. The pause then does not hold.
    /// After the release of the writer the pause holds.
    ///
    /// Falsification: let the loop read the writer as flushed at every
    /// turn. The first assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pause_waits_for_the_writer() {
        let dir = std::env::temp_dir();
        let job = Job::start(
            Path::new("/bin/sh"),
            &dir,
            "head -c 70000 /dev/zero | tr '\\0' x; sleep 30",
            JobEnv::Pane,
        )
        .expect("the child must start");
        let (sender, queue) = mpsc::channel(64);
        let (count, written) = watch::channel(0_u64);
        let release = Arc::new(tokio::sync::Notify::new());
        let writer = slow_writer(queue, count, Arc::clone(&release));
        let output = Output::Stream(ExecStream {
            sender,
            sent: 0,
            written,
        });
        let stop = StopSignal::new();
        let pause = PauseSignal::new();
        let runner = tokio::spawn({
            let (pause, stop) = (pause.clone(), stop.clone());
            async move { run_with(job, output, &stop, &pause).await }
        });
        tokio::time::sleep(Duration::from_millis(1500)).await;
        pause.ask();
        let early = tokio::time::timeout(Duration::from_secs(1), pause.wait_parked())
            .await
            .is_ok();
        assert!(!early, "the pause must not hold while the writer lags");
        release.notify_one();
        let late = tokio::time::timeout(Duration::from_secs(3), pause.wait_parked())
            .await
            .is_ok();
        assert!(late, "the pause holds after the writer caught up");
        pause.release();
        stop.ask();
        let ended = tokio::time::timeout(END_BOUND + Duration::from_secs(5), runner)
            .await
            .expect("the job must end after the stop")
            .expect("the job task must not panic");
        drop(ended);
        writer.abort();
    }

    /// The watch of the Controller leaves a message in the socket.
    ///
    /// The Controller sends `exec_stop`. The watch asks for the end of the
    /// child and ends. A copy of the connection then still reads the whole
    /// `exec_stop`. The new image of a restart in place thus reads the same
    /// message.
    ///
    /// Falsification: let the watch read its byte without `MSG_PEEK`. The
    /// copy then reads a broken frame, and the last assertion goes RED.
    #[tokio::test]
    async fn the_watch_leaves_the_message_in_the_socket() {
        let dir = tempfile::tempdir().expect("the directory must open");
        let path = dir.path().join("watch.sock");
        let listener = tokio::net::UnixListener::bind(&path).expect("the socket must bind");
        let (client, accepted) = tokio::join!(UnixStream::connect(&path), listener.accept());
        let mut client = client.expect("the connect must pass");
        let (server, _) = accepted.expect("the accept must pass");
        let copy = server
            .as_fd()
            .try_clone_to_owned()
            .expect("the copy must open");
        let (reader, _writer) = server.into_split();
        let stop = StopSignal::new();
        let mut asked = stop.subscribe();
        let watcher = tokio::spawn(watch_controller(reader, stop.clone()));
        socket::write_msg(&mut client, &SessionMsg::ExecStop {})
            .await
            .expect("the stop must go out");
        tokio::time::timeout(Duration::from_secs(5), asked.wait_for(|asked| *asked))
            .await
            .expect("the watch must ask for the end")
            .expect("the signal must stand");
        tokio::time::timeout(Duration::from_secs(5), watcher)
            .await
            .expect("the watch must end")
            .expect("the watch must not panic");
        let copy = std::os::unix::net::UnixStream::from(copy);
        copy.set_nonblocking(true)
            .expect("the copy must turn non-blocking");
        let mut copy = UnixStream::from_std(copy).expect("the copy must join the runtime");
        let read = tokio::time::timeout(Duration::from_secs(5), socket::read_msg(&mut copy))
            .await
            .expect("the message must be there");
        assert!(
            matches!(read, Ok(SessionMsg::ExecStop {})),
            "the whole message stays: {read:?}"
        );
    }
}
