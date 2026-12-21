//! The pane: one pty, the shell in it, and its pane grid.
//!
//! A [`Pane`] owns the master end of the pty and the shell child. It
//! reads the output of the shell, writes keys to the shell, sets the
//! size, and closes the pty.
//!
//! One task owns each pane: `run`. The task feeds the output of the
//! shell into the pane grid and writes the answers of the grid back to
//! the pty, so the holder answers the queries of a program. It sends the
//! output to every attached client as `output` events, cut on UTF-8
//! edges. It sends a snapshot at an attach, after a `continue`, and after
//! each size change. The rest of the holder reaches the task through
//! `PaneCmd` messages, so the master end has one owner.
//!
//! The task never waits for a client. Each client has its own queue and
//! its own writer. A client whose oldest unsent event is older than
//! [`PAUSE_AFTER`] loses its backlog and gets `pause`; it gets no output
//! until `continue`, and then a snapshot.
//!
//! A close drops the master end, and the kernel then hangs up the pty: the
//! shell gets SIGHUP. The holder itself sends no signal to the shell. The
//! answer of a close carries a watch of the shell end, so a stop can report
//! how the shell ended.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::process::ExitStatus;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use lptr_grid::{HistoryLine, PaneGrid};
use tokio::io::unix::AsyncFd;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::holder::pty::{self, StartError};
use crate::holder::restart;
use crate::holder::state::{HistoryState, PaneState, SlotState};
use crate::session_msg::{
    self, ClientKind, Cursor, MAX_DATA_BYTES, PaneProgram, SessionMsg, ShellEnd, SizeTooLarge,
    SnapshotHead, check_pane_size, split_scrollback, split_snapshot,
};

/// A watch of the end of the shell of one pane.
///
/// The value is nothing while the shell runs. It becomes the code or the
/// signal of the shell when the holder reaps it.
pub(crate) type ShellWatch = watch::Receiver<Option<ShellEnd>>;

/// The bytes for the pty input at which the pane waits for the shell.
///
/// The keys of the clients and the answers of the grid wait here. At the
/// bound the pane takes no keys and reads no output until the shell reads
/// its input. A client that types faster than the shell reads then meets
/// back pressure. A program that sends queries and reads no answer stops
/// at its next write, as with a real terminal. The store thus holds at
/// most the bound plus the answers of one read. The commands of the pane
/// never wait for this bound.
pub(crate) const INPUT_QUEUE_LIMIT: usize = 64 * 1024;

/// The largest pty input store of any pane of this process, for a test.
#[cfg(test)]
pub(crate) static INPUT_PEAK: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// The most bytes that waited in the queue of any client of this process,
/// for a test.
#[cfg(test)]
pub(crate) static QUEUE_PEAK: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// The depth of the command channel of one pane.
pub(crate) const COMMAND_DEPTH: usize = 16;

/// The depth of the key channel of one pane.
pub(crate) const KEY_DEPTH: usize = 16;

/// The senders of one pane task.
#[derive(Debug, Clone)]
pub(crate) struct PaneHandle {
    /// The commands. The task takes a command at any time.
    pub commands: mpsc::Sender<PaneCmd>,
    /// The keys for the shell. The task takes them while the pty input
    /// has room.
    pub keys: mpsc::Sender<Vec<u8>>,
}

/// The receivers of one pane task.
#[derive(Debug)]
pub(crate) struct PaneInbox {
    /// The commands.
    commands: mpsc::Receiver<PaneCmd>,
    /// The keys for the shell.
    keys: mpsc::Receiver<Vec<u8>>,
}

/// Build the channels of one pane task.
pub(crate) fn channels() -> (PaneHandle, PaneInbox) {
    let (commands, command_rx) = mpsc::channel(COMMAND_DEPTH);
    let (keys, key_rx) = mpsc::channel(KEY_DEPTH);
    (
        PaneHandle { commands, keys },
        PaneInbox {
            commands: command_rx,
            keys: key_rx,
        },
    )
}

/// The end of an adopted shell, as the reaper of a restart reports it.
///
/// The value is nothing while the shell runs. It becomes the exit status
/// of the shell when the reaper reaps it.
pub type AdoptedEnd = watch::Receiver<Option<ExitStatus>>;

/// The shell of one pane.
#[derive(Debug)]
pub enum PaneShell {
    /// A shell that this image started.
    Spawned(tokio::process::Child),
    /// A shell of the image before a restart in place. It is still a
    /// child of this process, and the reaper of the restart reports its
    /// end.
    Adopted(AdoptedEnd),
}

impl PaneShell {
    /// Report whether the reaper of a restart took this shell: an adopted
    /// shell whose watch holds its end. A spawned shell gives false. The
    /// pane reaps it itself.
    pub fn reaped(&self) -> bool {
        matches!(self, Self::Adopted(end) if end.borrow().is_some())
    }

    /// Wait until the shell ends.
    ///
    /// The call is cancel safe. An adopted shell whose reaper is gone
    /// gives an error.
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        match self {
            Self::Spawned(child) => child.wait().await,
            Self::Adopted(end) => match end.wait_for(Option::is_some).await {
                Ok(seen) => (*seen).ok_or_else(|| io::Error::other("no shell status")),
                Err(_) => Err(io::Error::other("the reaper of the shell is gone")),
            },
        }
    }
}

/// One pane: the master end of a pty and the shell in it.
#[derive(Debug)]
pub struct Pane {
    /// The master end of the pty and the size.
    io: PaneIo,
    /// The shell child.
    child: PaneShell,
    /// The process ID of the shell.
    shell_pid: u32,
}

/// The master end of the pty of a pane, with the size of the pane.
#[derive(Debug)]
pub struct PaneIo {
    /// The master end of the pty. Reads and writes do not block.
    master: AsyncFd<OwnedFd>,
    /// The number of columns.
    cols: u16,
    /// The number of rows.
    rows: u16,
}

impl Pane {
    /// Start a shell in a new pty.
    ///
    /// The size check comes first, then the shell check. The pty and its
    /// registration with the reactor follow, and the shell comes last. A failure starts
    /// no process and leaves no descriptor open.
    pub fn start(shell: &Path, cwd: &Path, cols: u16, rows: u16) -> Result<Self, StartError> {
        Self::start_with(shell, None, cwd, cols, rows)
    }

    /// Start a program in a new pty, through the login shell.
    ///
    /// The checks and the pty are those of [`Pane::start`]. The shell runs
    /// `-l -c` with the joined program (see [`pty::spawn_program`]).
    pub fn start_program(
        shell: &Path,
        program: &PaneProgram,
        cwd: &Path,
        cols: u16,
        rows: u16,
    ) -> Result<Self, StartError> {
        Self::start_with(shell, Some(program), cwd, cols, rows)
    }

    /// Start the shell, or a program through the shell, in a new pty.
    fn start_with(
        shell: &Path,
        program: Option<&PaneProgram>,
        cwd: &Path,
        cols: u16,
        rows: u16,
    ) -> Result<Self, StartError> {
        check_pane_size(cols, rows)?;
        pty::check_shell(shell)?;
        let opened = pty::open_pty(cols, rows)?;
        // The registration comes before the shell. A failed registration
        // then leaves no process behind.
        let master = register(opened.master)?;
        let child = match program {
            Some(program) => pty::spawn_program(shell, program, cwd, opened.slave)?,
            None => pty::spawn_shell(shell, cwd, opened.slave)?,
        };
        let shell_pid = child
            .id()
            .ok_or_else(|| StartError::ResourceExhausted(io::Error::other("no shell pid")))?;
        Ok(Self {
            io: PaneIo { master, cols, rows },
            child: PaneShell::Spawned(child),
            shell_pid,
        })
    }

    /// Take one pane of the image before a restart in place: the adopted
    /// form.
    ///
    /// `master` is the master end of its pty, and `shell_pid` is its
    /// shell. The reaper of the restart reports the end of the shell on
    /// `end`. The pane sets the saved size again, so the pty and the grid
    /// agree. The master end becomes non-blocking, and it registers with
    /// the reactor.
    pub fn adopt(
        master: OwnedFd,
        cols: u16,
        rows: u16,
        shell_pid: u32,
        end: AdoptedEnd,
    ) -> Result<Self, StartError> {
        check_pane_size(cols, rows)?;
        pty::set_nonblocking(&master).map_err(StartError::PtyUnavailable)?;
        let master = register(master)?;
        let mut io = PaneIo {
            master,
            cols: 0,
            rows: 0,
        };
        io.resize(cols, rows).map_err(|error| match error {
            ResizeError::Size(size) => StartError::from(size),
            ResizeError::Io(error) => StartError::PtyUnavailable(error),
        })?;
        Ok(Self {
            io,
            child: PaneShell::Adopted(end),
            shell_pid,
        })
    }

    /// The process ID of the shell.
    pub fn shell_pid(&self) -> u32 {
        self.shell_pid
    }

    /// The size of the pane: columns, then rows.
    pub fn size(&self) -> (u16, u16) {
        self.io.size()
    }

    /// Read output of the shell. See [`PaneIo::read`].
    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.io.read(buf).await
    }

    /// Write keys to the shell. See [`PaneIo::write_some`].
    pub async fn write_some(&self, data: &[u8]) -> io::Result<usize> {
        self.io.write_some(data).await
    }

    /// Set a new size of the pane. See [`PaneIo::resize`].
    pub fn resize(&mut self, cols: u16, rows: u16) -> Result<(), ResizeError> {
        self.io.resize(cols, rows)
    }

    /// Wait until the shell ends.
    ///
    /// The call is cancel safe.
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        self.child.wait().await
    }

    /// Close the pty and keep the shell child.
    ///
    /// The master end closes here. The kernel then hangs up the pty, and
    /// the shell gets SIGHUP. The caller waits for the shell that it gets
    /// back.
    pub fn close(self) -> PaneShell {
        drop(self.io);
        self.child
    }

    /// Take the three parts of the pane: the pty end, the shell child, and
    /// the process ID of the shell.
    fn into_parts(self) -> (PaneIo, PaneShell, u32) {
        (self.io, self.child, self.shell_pid)
    }
}

/// Register the master end of a pty with the reactor of the runtime.
fn register(master: OwnedFd) -> Result<AsyncFd<OwnedFd>, StartError> {
    #[cfg(test)]
    if let Some(errno) = pty::tests::take_fault(pty::tests::Step::Register) {
        return Err(StartError::PtyUnavailable(io::Error::from_raw_os_error(
            errno,
        )));
    }
    AsyncFd::new(master).map_err(StartError::PtyUnavailable)
}

impl PaneIo {
    /// The size of the pane: columns, then rows.
    pub fn size(&self) -> (u16, u16) {
        (self.cols, self.rows)
    }

    /// Read output of the shell.
    ///
    /// The answer 0 means that the output ended: every slave end is
    /// closed. The call is cancel safe.
    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.master.readable().await?;
            let answer = guard.try_io(|master| {
                // SAFETY: `buf` is a live buffer of `buf.len()` bytes, and
                // `read` writes at most that many.
                let read =
                    unsafe { libc::read(master.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if read < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(read.unsigned_abs())
            });
            match answer {
                Ok(Ok(read)) => return Ok(read),
                // A pty whose slave ends are all closed answers EIO.
                Ok(Err(error)) if error.raw_os_error() == Some(libc::EIO) => return Ok(0),
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(error)) => return Err(error),
                // The readiness was stale. The loop waits again.
                Err(_) => continue,
            }
        }
    }

    /// Write keys to the shell and return the number of bytes written.
    ///
    /// The call waits until the pty takes at least one byte. It is cancel
    /// safe.
    ///
    /// After the shell and every other process closed the slave end, a
    /// full pty takes no further byte. The call then answers a broken
    /// pipe error. The reactor keeps the closed state of the descriptor
    /// ready for good. A wait for the next readiness would thus never end.
    /// On macOS the kernel refuses such a write at once with EIO, and the
    /// call answers that error.
    pub async fn write_some(&self, data: &[u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.master.writable().await?;
            let slave_closed = guard.ready().is_write_closed();
            let answer = guard.try_io(|master| {
                // SAFETY: `data` is a live buffer of `data.len()` bytes, and
                // `write` reads at most that many.
                let written =
                    unsafe { libc::write(master.as_raw_fd(), data.as_ptr().cast(), data.len()) };
                if written < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(written.unsigned_abs())
            });
            match answer {
                Ok(Ok(written)) => return Ok(written),
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(error)) => return Err(error),
                // The slave end is closed and the pty is full. Nobody
                // reads the keys, and the closed state never clears.
                Err(_) if slave_closed => return Err(io::ErrorKind::BrokenPipe.into()),
                Err(_) => continue,
            }
        }
    }

    /// Set a new size of the pane.
    ///
    /// A size outside the limits changes nothing: the pty keeps its size,
    /// and the shell gets no SIGWINCH.
    pub fn resize(&mut self, cols: u16, rows: u16) -> Result<(), ResizeError> {
        check_pane_size(cols, rows)?;
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `size` is a live local of the shape that TIOCSWINSZ
        // reads. The descriptor is the open master end.
        let answer = unsafe {
            libc::ioctl(
                self.master.get_ref().as_raw_fd(),
                libc::TIOCSWINSZ as _,
                &size,
            )
        };
        if answer == -1 {
            return Err(ResizeError::Io(io::Error::last_os_error()));
        }
        self.cols = cols;
        self.rows = rows;
        Ok(())
    }
}

/// Why a resize failed.
#[derive(Debug, thiserror::Error)]
pub enum ResizeError {
    /// The size is outside the limits of a pane.
    #[error(transparent)]
    Size(#[from] SizeTooLarge),

    /// The pty refused the size.
    #[error("the pty refused the size: {0}")]
    Io(#[source] io::Error),
}

/// The age of the oldest unsent event that pauses a client.
pub const PAUSE_AFTER: Duration = Duration::from_secs(5);

/// How often the task checks the backlog of each client.
const PAUSE_CHECK: Duration = Duration::from_millis(250);

/// The bound of the read of the last output after the shell ended.
const DRAIN_BOUND: Duration = Duration::from_millis(500);

/// The wait for more output in the read of the last output.
const DRAIN_STEP: Duration = Duration::from_millis(50);

/// The bound in which a client of a restart takes its slot back.
///
/// A slot that no rejoin takes within this bound leaves the pane, as at a
/// detach. The relay of the Service tries its rejoin within the same
/// bound.
pub const REJOIN_BOUND: Duration = Duration::from_secs(15);

/// The events of one attached client that wait for its writer.
///
/// The pane task adds events and never waits. The writer of the client
/// takes them in order. A queue that the pane closes ends the writer after
/// the last event. The parts of a split message enter the queue together.
/// A drop of the backlog keeps the rest of a split message that already
/// started to leave. No other event thus comes between two parts.
#[derive(Debug, Default)]
pub(crate) struct ClientQueue {
    /// The events and the state of the queue.
    state: Mutex<QueueState>,
    /// The wake-up of the writer.
    ready: Notify,
    /// The wake-up of a wait for events to leave the queue.
    taken: Notify,
}

/// One encoded event in a [`ClientQueue`].
#[derive(Debug)]
struct QueueItem {
    /// The time the event came.
    at: Instant,
    /// The encoded event.
    body: Arc<[u8]>,
    /// Whether the event is a later part of a split message.
    continues: bool,
    /// Whether the event is output of the pane. A restart drops it.
    output: bool,
}

/// The inner state of a [`ClientQueue`].
#[derive(Debug, Default)]
struct QueueState {
    /// The encoded events, oldest first.
    items: VecDeque<QueueItem>,
    /// The bytes of the events that wait.
    bytes: usize,
    /// The number of events that came in.
    pushed: u64,
    /// The number of events that left: sent or dropped.
    left: u64,
    /// Whether the pane closed the queue.
    closed: bool,
    /// Whether the queue closed for a restart in place. The client then
    /// reads the restart event last, and it can take its slot back.
    restart: bool,
}

impl ClientQueue {
    /// Build an empty queue.
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Take the lock of the queue.
    fn state(&self) -> MutexGuard<'_, QueueState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Add one encoded event. A closed queue takes none.
    pub(crate) fn push(&self, body: Arc<[u8]>) {
        self.push_items(vec![(body, false)], false);
    }

    /// Add one encoded `output` event of the pane. A restart drops it
    /// while it waits (see [`ClientQueue::close_for_restart`]).
    fn push_output(&self, body: Arc<[u8]>) {
        self.push_items(vec![(body, false)], true);
    }

    /// Add encoded events under one lock, in order.
    ///
    /// Each event carries whether it is a later part of a split message.
    /// `output` tells whether the events are output of the pane. A closed
    /// queue takes none.
    fn push_items(&self, bodies: Vec<(Arc<[u8]>, bool)>, output: bool) {
        {
            let mut state = self.state();
            if state.closed {
                return;
            }
            let at = Instant::now();
            for (body, continues) in bodies {
                state.bytes += body.len();
                state.pushed += 1;
                state.items.push_back(QueueItem {
                    at,
                    body,
                    continues,
                    output,
                });
            }
            #[cfg(test)]
            QUEUE_PEAK.fetch_max(state.bytes, std::sync::atomic::Ordering::Relaxed);
        }
        self.ready.notify_one();
    }

    /// The count of events that came in so far. A wait for this mark ends
    /// when these events left the queue.
    pub(crate) fn mark(&self) -> u64 {
        self.state().pushed
    }

    /// Wait until the events up to `mark` left the queue, or the queue
    /// closed.
    pub(crate) async fn wait_taken(&self, mark: u64) {
        loop {
            let taken = self.taken.notified();
            {
                let state = self.state();
                if state.left >= mark || state.closed {
                    return;
                }
            }
            taken.await;
        }
    }

    /// The number of events that wait.
    pub(crate) fn len(&self) -> usize {
        self.state().items.len()
    }

    /// Add one message, encoded here.
    pub(crate) fn push_msg(&self, msg: &SessionMsg) {
        self.push_msgs(std::slice::from_ref(msg));
    }

    /// Add the parts of one split message, encoded here, under one lock.
    ///
    /// No event of another task thus comes between two parts. A part that
    /// does not encode drops the whole message: a part alone would break
    /// the stream of the client.
    pub(crate) fn push_msgs(&self, parts: &[SessionMsg]) {
        let bodies: Option<Vec<(Arc<[u8]>, bool)>> = parts
            .iter()
            .map(|part| encode(part).map(|body| (body, continues(part))))
            .collect();
        if let Some(bodies) = bodies {
            self.push_items(bodies, false);
        }
    }

    /// Report whether the backlog of the queue pauses its client.
    ///
    /// The age of the oldest event is the only bound, as in tmux. The
    /// size of the backlog does not count.
    fn over_bound(&self, now: Instant) -> bool {
        self.state()
            .items
            .front()
            .is_some_and(|item| now.duration_since(item.at) > PAUSE_AFTER)
    }

    /// Drop the events that wait.
    ///
    /// A split message whose first part already left keeps its later
    /// parts. The client thus gets the whole message before the next
    /// event. Every event after them drops.
    fn drop_backlog(&self) {
        {
            let mut state = self.state();
            let kept = state.items.iter().take_while(|item| item.continues).count();
            let dropped: Vec<QueueItem> = state.items.drain(kept..).collect();
            let bytes: usize = dropped.iter().map(|item| item.body.len()).sum();
            state.bytes = state.bytes.saturating_sub(bytes);
            state.left += u64::try_from(dropped.len()).unwrap_or(u64::MAX);
        }
        self.taken.notify_one();
    }

    /// Close the queue. The writer ends after the events that wait.
    pub(crate) fn close(&self) {
        self.state().closed = true;
        self.ready.notify_one();
        self.taken.notify_one();
    }

    /// Drop the output that waits, put the restart event last in the
    /// queue, and close it.
    ///
    /// The rejoin gives the client a snapshot of the grid, and the grid
    /// holds every byte of that output. The event thus waits for no
    /// output of a client that reads slowly. Every other event stays: a
    /// pause, an answer, a size change, and each part of a split message.
    /// The writer ends after the event. The attach of the client then
    /// reads the connection to its end (see [`ClientQueue::closed_for_restart`]).
    /// The mark of the restart comes before the event. The relay can
    /// close its write half only after it read the event. The attach thus
    /// always sees the mark at that close.
    fn close_for_restart(&self, event: &SessionMsg) {
        {
            let mut state = self.state();
            state.restart = true;
            let before = state.items.len();
            let mut dropped_bytes = 0;
            state.items.retain(|item| {
                if item.output {
                    dropped_bytes += item.body.len();
                }
                !item.output
            });
            let dropped = before - state.items.len();
            state.bytes = state.bytes.saturating_sub(dropped_bytes);
            state.left += u64::try_from(dropped).unwrap_or(u64::MAX);
        }
        self.taken.notify_one();
        self.push_msg(event);
        self.close();
    }

    /// Whether the queue closed for a restart in place.
    pub(crate) fn closed_for_restart(&self) -> bool {
        self.state().restart
    }

    /// Take the next event, or nothing after the close and the last event.
    pub(crate) async fn next(&self) -> Option<Arc<[u8]>> {
        loop {
            let ready = self.ready.notified();
            {
                let mut state = self.state();
                if let Some(item) = state.items.pop_front() {
                    state.bytes = state.bytes.saturating_sub(item.body.len());
                    state.left += 1;
                    drop(state);
                    self.taken.notify_one();
                    return Some(item.body);
                }
                if state.closed {
                    return None;
                }
            }
            ready.await;
        }
    }
}

/// A command for the task of one pane.
#[derive(Debug)]
pub(crate) enum PaneCmd {
    /// A client attaches.
    ///
    /// The task puts `attached` first in the queue. Then comes `resized`
    /// when the attach changed the size, then a snapshot, then the events of
    /// the pane. It answers on `ack` when it took the client. After the end
    /// of the pane the client gets the end of the session instead.
    ///
    /// With `rejoin`, the client takes back the slot of its ID that waits
    /// after a restart. The slot keeps its attach order and its pause. A
    /// client that finds no such slot gets a new one. During a restart the
    /// client gets `attached` and then the restart event, and its slot
    /// waits for a rejoin.
    Attach {
        /// The client ID.
        id: u32,
        /// Whether the client is a control client.
        control: bool,
        /// Whether the client takes back the slot of its ID.
        rejoin: bool,
        /// The size of the client terminal.
        size: Option<(u16, u16)>,
        /// The event queue of the client.
        queue: Arc<ClientQueue>,
        /// The `attached` message of the client.
        attached: Box<SessionMsg>,
        /// The answer after the task took the client.
        ack: oneshot::Sender<()>,
    },
    /// A client leaves. With a reason, it gets `detached` first.
    Leave {
        /// The client ID.
        id: u32,
        /// The reason word of the `detached` event.
        reason: Option<&'static str>,
    },
    /// A new size of a client terminal.
    Resize {
        /// The client ID.
        id: u32,
        /// The number of columns.
        cols: u16,
        /// The number of rows.
        rows: u16,
    },
    /// A scrollback fetch of a client.
    ///
    /// The task puts the answer in the queue of the client. It then sends
    /// the mark of the queue on `done`. The caller can then wait until the
    /// answer left the queue. A client that left gets no answer.
    Scrollback {
        /// The client ID.
        id: u32,
        /// The request ID of the fetch.
        request: u32,
        /// The first line, counted from zero at the oldest line.
        start: u32,
        /// The number of lines.
        count: u32,
        /// The mark of the queue after the answer.
        done: oneshot::Sender<u64>,
    },
    /// A paused client resumes.
    Continue {
        /// The client ID.
        id: u32,
    },
    /// Send the restart event to each attached client.
    ///
    /// Each client gets `holder_restarting` with its client ID, and its
    /// queue closes. Its slot stays for the export and waits for a rejoin.
    /// The pane still takes keys and sizes: the holder reads each attach
    /// connection to its end. A client that attaches after this command
    /// gets the event at once.
    Restarting,
    /// Quiesce the pane for a restart in place.
    ///
    /// The pane takes the keys that wait in its key channel and no more. It
    /// writes every waiting key to the pty, in order, and then reads the
    /// pty no more. The answer comes when no key waits. Output that the
    /// shell writes after that waits in the pty.
    Quiesce {
        /// The answer when no key waits.
        done: oneshot::Sender<()>,
    },
    /// End a quiesce after a restart that failed. The pane reads the pty
    /// and takes keys again. Each slot of a client that got the restart
    /// event waits for its rejoin within [`REJOIN_BOUND`].
    Resume,
    /// Copy the state of the pane for a restart in place.
    ///
    /// The answer holds the grid, the scrollback, the output and the keys
    /// that wait, and the client slots. The pane goes on unchanged. A pane
    /// that ended gives no answer.
    Export {
        /// The answer.
        done: oneshot::Sender<PaneState>,
    },
    /// Close the pty.
    ///
    /// The answer comes after the close, when the session left the table.
    /// It carries the watch of the shell end. A pane whose shell already
    /// ended answers with the end of that shell.
    Close {
        /// The answer after the close.
        done: oneshot::Sender<ShellWatch>,
        /// Whether the holder ends with the close. Each attached client
        /// then gets `holder_lost` in place of the end of the session.
        lost: bool,
    },
}

/// How a pane ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PaneEnd {
    /// The shell exited with this code.
    Code(i32),
    /// A signal ended the shell.
    Signal(i32),
    /// The holder closed the pty.
    Closed,
}

/// The fixed facts of one pane task.
#[derive(Debug, Clone)]
pub(crate) struct PaneFacts {
    /// The session ID.
    pub session: String,
    /// The pane ID.
    pub pane: u32,
    /// The scrollback cap of the grid, in lines.
    pub scrollback_lines: usize,
    /// The gate of the holder. A restart seals it from its quiesce to the
    /// exec. The reap of a stopped shell passes it (see [`run`]).
    pub gate: Arc<restart::Gate>,
}

/// One attached client of a pane.
#[derive(Debug)]
struct ClientSlot {
    /// The client ID.
    id: u32,
    /// Whether the client is a control client.
    control: bool,
    /// The event queue of the client.
    queue: Arc<ClientQueue>,
    /// Whether the client is paused.
    paused: bool,
    /// The size of the client terminal, for an interactive client.
    size: Option<(u16, u16)>,
    /// The order of the attach. A later attach has a larger number.
    order: u64,
    /// Whether the slot waits for the rejoin of its client after a
    /// restart. The queue of such a slot is closed, so no event reaches
    /// it. The size of the slot still counts in the size rule.
    waiting: bool,
}

/// The state of one pane task.
struct PaneTask {
    /// The fixed facts of the pane.
    facts: PaneFacts,
    /// The pty end and the size.
    io: PaneIo,
    /// The process ID of the shell.
    shell_pid: u32,
    /// The pane grid.
    grid: PaneGrid,
    /// The output that waits for the rest of a UTF-8 character.
    pending: Vec<u8>,
    /// The keys and the answers of the grid that wait for the pty.
    input: Vec<u8>,
    /// The attached clients.
    clients: Vec<ClientSlot>,
    /// The order of the next attach.
    next_order: u64,
    /// Whether the holder sent the restart event. A client that attaches
    /// then gets the event at once.
    restarting: bool,
    /// The end of the wait of the waiting slots for their rejoin.
    rejoin_until: Option<Instant>,
}

/// Run the task of one pane until the shell ends or the holder closes it.
///
/// The task calls `on_end` when the pane leaves. That is after the last
/// events of the clients, and before it reaps a shell after a close.
pub(crate) async fn run(pane: Pane, facts: PaneFacts, inbox: PaneInbox, on_end: impl FnOnce()) {
    let (io, child, shell_pid) = pane.into_parts();
    let (cols, rows) = io.size();
    let grid = PaneGrid::new(cols, rows, facts.scrollback_lines);
    let task = PaneTask {
        facts,
        io,
        shell_pid,
        grid,
        pending: Vec::new(),
        input: Vec::new(),
        clients: Vec::new(),
        next_order: 0,
        restarting: false,
        rejoin_until: None,
    };
    run_task(task, child, inbox, on_end).await;
}

/// Run the task of one pane from the holder state document, after a
/// restart in place.
///
/// The pane is the adopted form (see [`Pane::adopt`]). The grid takes the
/// saved snapshot first, then the saved scrollback lines with their wrap
/// flags. The output and the keys that waited move into the task. The
/// copies of the screen text in `saved` are wiped. Each saved client slot
/// waits for the rejoin of its client within [`REJOIN_BOUND`]. The task
/// then runs as [`run`] does.
pub(crate) async fn run_restored(
    pane: Pane,
    facts: PaneFacts,
    inbox: PaneInbox,
    saved: &mut PaneState,
    on_end: impl FnOnce(),
) {
    let (io, child, shell_pid) = pane.into_parts();
    let task = PaneTask::restored(facts, io, shell_pid, saved);
    run_task(task, child, inbox, on_end).await;
}

/// Tell if a pty write failed because the pty hung up.
///
/// On Linux a full pty whose slave ends are all closed gives a broken
/// pipe error (see [`PaneIo::write_some`]). macOS gives EIO.
fn hung_up(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::BrokenPipe || error.raw_os_error() == Some(libc::EIO)
}

/// The wait of a pane task for the end of its shell.
///
/// A test build can hold back the answer (see
/// [`super::REAP_LATE_VAR`]). A release build answers at the reap.
#[derive(Debug, Default)]
struct ReapNotice {
    /// The time of the first reap, and the hold of the test hook.
    #[cfg(feature = "test-util")]
    seen: Option<(Instant, bool)>,
}

impl ReapNotice {
    /// Wait until the shell ends, as [`PaneShell::wait`] does.
    ///
    /// The call is cancel safe. A test build with the marker file of
    /// [`super::REAP_LATE_VAR`] answers [`REAP_LATE`] after the first reap.
    /// The loop of the pane runs on in that time.
    async fn wait(&mut self, child: &mut PaneShell) -> io::Result<ExitStatus> {
        let status = child.wait().await;
        #[cfg(feature = "test-util")]
        {
            let (at, late) = *self.seen.get_or_insert_with(|| {
                let late = std::env::var_os(super::REAP_LATE_VAR)
                    .is_some_and(|marker| Path::new(&marker).exists());
                (Instant::now(), late)
            });
            if late {
                tokio::time::sleep_until(at + REAP_LATE).await;
            }
        }
        status
    }
}

/// The hold of the reap notice of [`super::REAP_LATE_VAR`].
#[cfg(feature = "test-util")]
const REAP_LATE: Duration = Duration::from_millis(20);

/// The loop of one pane task.
async fn run_task(
    mut task: PaneTask,
    mut child: PaneShell,
    inbox: PaneInbox,
    on_end: impl FnOnce(),
) {
    let PaneInbox {
        mut commands,
        mut keys,
    } = inbox;
    let (shell_end, shell_watch) = watch::channel(None);
    // The answer of a quiesce, while keys still wait for the pty.
    let mut quiesce: Option<oneshot::Sender<()>> = None;
    let mut quiesced = false;
    let mut buf = vec![0u8; MAX_DATA_BYTES];
    let mut output_open = true;
    let mut keys_open = true;
    let mut check = tokio::time::interval(PAUSE_CHECK);
    let mut reap = ReapNotice::default();
    let end = loop {
        let mut had_output = false;
        // At the bound the shell must read first. Commands never wait.
        let room = task.input.len() < INPUT_QUEUE_LIMIT && !quiesced;
        if quiesced
            && task.input.is_empty()
            && let Some(done) = quiesce.take()
        {
            let _ = done.send(());
        }
        tokio::select! {
            read = task.io.read(&mut buf), if output_open && room => match read {
                Ok(read) if read > 0 => {
                    task.output(&buf[..read]);
                    had_output = true;
                }
                // The output ended. The shell end follows.
                _ => {
                    output_open = false;
                    task.flush_pending();
                }
            },
            written = task.io.write_some(&task.input), if !task.input.is_empty() => {
                match written {
                    Ok(count) => {
                        task.input.drain(..count.min(task.input.len()));
                    }
                    // A pty that takes no keys drops them.
                    Err(error) => {
                        task.input.clear();
                        // A pty that hung up takes no keys again. The key
                        // channel closes at once. Each later block of the
                        // session then gets `session_not_found`. A block
                        // that the channel took before keeps its answer.
                        if hung_up(&error) {
                            keys.close();
                            keys_open = false;
                        }
                    }
                }
            }
            // A quiesced pane leaves its shell unreaped. A shell that ends
            // in a restart thus waits as a zombie. The holder state
            // document then names no reaped shell. The new image reaps it, or
            // this image after the undo.
            status = reap.wait(&mut child), if !quiesced => {
                break match status {
                    Ok(status) => {
                        shell_end.send_replace(shell_end_of(status));
                        status_end(status)
                    }
                    Err(_) => PaneEnd::Closed,
                };
            }
            _ = check.tick(), if !task.clients.is_empty() => task.check_backlogs(),
            // A slot that no rejoin took leaves. During a restart the
            // slots wait on: the new image or the undo sets a new bound.
            () = tokio::time::sleep_until(task.rejoin_until.unwrap_or_else(Instant::now)),
                if task.rejoin_until.is_some() && !task.restarting => task.end_rejoin_wait(),
            data = keys.recv(), if keys_open && room => match data {
                Some(data) => task.input.extend_from_slice(&data),
                None => keys_open = false,
            },
            command = commands.recv() => {
                match command {
                    Some(PaneCmd::Close { done, lost }) => {
                        if lost {
                            task.lose_clients();
                        } else {
                            task.end_clients(PaneEnd::Closed);
                        }
                        let facts = task.facts.clone();
                        let shell_pid = task.shell_pid;
                        drop(task);
                        drop(keys);
                        on_end();
                        let _ = done.send(shell_watch.clone());
                        // The shell ends on its own time after the hang
                        // up. A task of its own reaps it and tells the
                        // watch. A shell that ignores SIGHUP keeps the
                        // task, and nothing else.
                        let gate = matches!(child, PaneShell::Spawned(_))
                            .then(|| Arc::clone(&facts.gate));
                        tokio::spawn(async move {
                            // A spawned shell first ends unreaped. Its reap
                            // then passes the gate. A restart that runs thus
                            // keeps the shell for the new image. The reaper of
                            // the image reaps an adopted shell.
                            let _pass = match gate {
                                Some(gate) => {
                                    crate::spawn::wait_leader_end(shell_pid).await;
                                    Some(gate.child_end().await)
                                }
                                None => None,
                            };
                            if let Ok(status) = child.wait().await {
                                shell_end.send_replace(shell_end_of(status));
                            }
                        });
                        serve_after_end(&facts, PaneEnd::Closed, commands, &shell_watch).await;
                        return;
                    }
                    Some(PaneCmd::Restarting) => task.restart_clients(),
                    Some(PaneCmd::Quiesce { done }) => {
                        while let Ok(data) = keys.try_recv() {
                            task.input.extend_from_slice(&data);
                        }
                        quiesced = true;
                        quiesce = Some(done);
                    }
                    Some(PaneCmd::Resume) => {
                        quiesced = false;
                        quiesce = None;
                        // Each client that got the restart event rejoins
                        // the old image. Its slot waits for it.
                        task.restarting = false;
                        task.start_rejoin_wait();
                    }
                    // The reaper took an adopted shell. Such a pane gives no
                    // export, as a pane that ended gives none. The holder
                    // state document thus names no reaped shell.
                    Some(PaneCmd::Export { done }) if child.reaped() => drop(done),
                    Some(command) => task.command(command),
                    // Every sender is gone: the session left the table.
                    None => {
                        task.end_clients(PaneEnd::Closed);
                        drop(task);
                        on_end();
                        let _ = child.wait().await;
                        return;
                    }
                }
            }
        }
        #[cfg(test)]
        INPUT_PEAK.fetch_max(task.input.len(), std::sync::atomic::Ordering::Relaxed);
        // A shell that writes without a pause keeps the pty ready at
        // every turn. The yield lets the writers of the clients run: a
        // task that this task woke waits on the same worker.
        if had_output {
            tokio::task::yield_now().await;
        }
    };
    // The shell ended. The output that it wrote last still reaches the
    // clients, within a bound. A background job can hold the pty open.
    if output_open {
        let deadline = Instant::now() + DRAIN_BOUND;
        while Instant::now() < deadline {
            match tokio::time::timeout(DRAIN_STEP, task.io.read(&mut buf)).await {
                Ok(Ok(read)) if read > 0 => task.output(&buf[..read]),
                _ => break,
            }
        }
    }
    task.flush_pending();
    task.end_clients(end);
    let facts = task.facts.clone();
    drop(task);
    drop(keys);
    on_end();
    serve_after_end(&facts, end, commands, &shell_watch).await;
}

/// Serve the commands that come after the end of a pane.
///
/// An attach that waited in the channel gets `attached` and then the end of
/// the session, and its queue closes. A close gets the watch of the shell
/// end. A stop of a session that just ended thus reports that end. Every
/// other command goes nowhere. The call ends when every sender is gone: the
/// table left the session, and each attached client left.
async fn serve_after_end(
    facts: &PaneFacts,
    end: PaneEnd,
    mut commands: mpsc::Receiver<PaneCmd>,
    shell: &ShellWatch,
) {
    while let Some(command) = commands.recv().await {
        match command {
            PaneCmd::Attach {
                queue,
                attached,
                ack,
                ..
            } => {
                queue.push_msg(&attached);
                push_end(&queue, facts, end);
                queue.close();
                let _ = ack.send(());
            }
            PaneCmd::Close { done, .. } => {
                let _ = done.send(shell.clone());
            }
            _ => {}
        }
    }
}

/// Put the end of a pane in one queue: the exit of the shell, when it
/// exited, and `session_exit`.
fn push_end(queue: &ClientQueue, facts: &PaneFacts, end: PaneEnd) {
    let (code, signal, reason) = match end {
        PaneEnd::Code(code) => (Some(code), None, super::REASON_SHELL_EXIT),
        PaneEnd::Signal(signal) => (None, Some(signal), super::REASON_SHELL_EXIT),
        PaneEnd::Closed => (None, None, super::REASON_STOPPED),
    };
    if end != PaneEnd::Closed {
        queue.push_msg(&SessionMsg::PaneExit {
            pane: facts.pane,
            code,
            signal,
        });
    }
    queue.push_msg(&SessionMsg::SessionExit {
        session: facts.session.clone(),
        reason: reason.to_string(),
    });
}

impl ClientSlot {
    /// Whether the client gets the events of the pane now: it neither
    /// waits for its rejoin nor is paused.
    fn receives(&self) -> bool {
        !self.paused && !self.waiting
    }
}

impl PaneTask {
    /// Build the task of a pane from its saved state.
    ///
    /// The grid takes the saved size of the pty, the snapshot, and then the
    /// scrollback lines. The snapshot holds no query, so its replies go
    /// nowhere. The output and the keys that waited move out with no copy.
    /// Every other screen text of `saved` is wiped after the load (see
    /// [`PaneState::wipe_text`]).
    fn restored(facts: PaneFacts, io: PaneIo, shell_pid: u32, saved: &mut PaneState) -> Self {
        let (cols, rows) = io.size();
        let mut grid = PaneGrid::new(cols, rows, facts.scrollback_lines);
        let _ = grid.feed(saved.snapshot.as_slice());
        let lines: Vec<HistoryLine> = saved
            .history
            .iter_mut()
            .map(|line| HistoryLine {
                wrapped: line.wrapped,
                text: line.text.take(),
            })
            .collect();
        grid.load_history(
            &lines,
            usize::try_from(saved.scrolled).unwrap_or(usize::MAX),
        );
        // The text goes back to `saved`, which wipes it with the rest.
        for (line, kept) in lines.into_iter().zip(saved.history.iter_mut()) {
            kept.text = line.text.into();
        }
        let pending = saved.pending.take();
        let input = saved.input.take();
        saved.wipe_text();
        // Each saved slot waits for its client. Its closed queue takes no
        // event until the rejoin.
        let clients = std::mem::take(&mut saved.slots)
            .into_iter()
            .map(|slot| {
                let queue = ClientQueue::new();
                queue.close();
                ClientSlot {
                    id: slot.client,
                    control: slot.kind == ClientKind::Control,
                    queue,
                    paused: slot.paused,
                    size: slot.size,
                    order: slot.order,
                    waiting: true,
                }
            })
            .collect();
        let mut task = Self {
            facts,
            io,
            shell_pid,
            grid,
            pending,
            input,
            clients,
            next_order: saved.next_order,
            restarting: false,
            rejoin_until: None,
        };
        task.start_rejoin_wait();
        task
    }

    /// Copy the state of the pane for the holder state document.
    ///
    /// The pane keeps its own state: a restart that fails goes on with it.
    fn export(&self) -> PaneState {
        let (cols, rows) = self.io.size();
        let history = self
            .grid
            .history()
            .into_iter()
            .map(|line| HistoryState {
                wrapped: line.wrapped,
                text: line.text.into(),
            })
            .collect();
        let slots = self
            .clients
            .iter()
            .map(|client| SlotState {
                client: client.id,
                kind: if client.control {
                    ClientKind::Control
                } else {
                    ClientKind::Interactive
                },
                size: client.size,
                order: client.order,
                paused: client.paused,
            })
            .collect();
        PaneState {
            pane: self.facts.pane,
            master_fd: self.io.master.get_ref().as_raw_fd(),
            shell_pid: self.shell_pid,
            cols,
            rows,
            snapshot: self.grid.snapshot().data.into(),
            history,
            scrolled: u64::try_from(self.grid.history_scrolled()).unwrap_or(u64::MAX),
            pending: self.pending.as_slice().into(),
            input: self.input.as_slice().into(),
            slots,
            next_order: self.next_order,
        }
    }

    /// Feed output of the shell into the grid and to the clients.
    fn output(&mut self, bytes: &[u8]) {
        let replies = self.grid.feed(bytes);
        self.input.extend_from_slice(replies.as_bytes());
        self.pending.extend_from_slice(bytes);
        let ready = self.pending.len() - incomplete_tail(&self.pending);
        self.send_output(ready);
    }

    /// Send the output that waits, also a cut last character.
    fn flush_pending(&mut self) {
        self.send_output(self.pending.len());
    }

    /// Send the first `ready` bytes of the pending output as events.
    ///
    /// Each event holds at most [`MAX_DATA_BYTES`] and ends on a UTF-8
    /// edge. A paused client gets none of them.
    fn send_output(&mut self, ready: usize) {
        let mut start = 0;
        while start < ready {
            let end = start + utf8_cut(&self.pending[start..ready], MAX_DATA_BYTES);
            let event = SessionMsg::Output {
                pane: self.facts.pane,
                data: self.pending[start..end].to_vec(),
            };
            if let Some(body) = encode(&event) {
                for client in self.clients.iter().filter(|client| client.receives()) {
                    client.queue.push_output(Arc::clone(&body));
                }
            }
            start = end;
        }
        self.pending.drain(..ready);
        self.check_backlogs();
    }

    /// Pause every client whose backlog passed a bound.
    fn check_backlogs(&mut self) {
        let now = Instant::now();
        let pause = SessionMsg::Pause {
            pane: self.facts.pane,
        };
        for client in self.clients.iter_mut().filter(|client| client.receives()) {
            if client.queue.over_bound(now) {
                client.queue.drop_backlog();
                client.queue.push_msg(&pause);
                client.paused = true;
            }
        }
    }

    /// Act on one command of the holder.
    fn command(&mut self, command: PaneCmd) {
        match command {
            PaneCmd::Attach {
                id,
                control,
                rejoin,
                size,
                queue,
                attached,
                ack,
            } => {
                queue.push_msg(&attached);
                let size = if control { None } else { size };
                let waiting = self
                    .clients
                    .iter()
                    .position(|client| rejoin && client.waiting && client.id == id);
                let paused = match waiting {
                    // The rejoin takes the slot back with its order and its
                    // pause.
                    Some(index) => {
                        let slot = &mut self.clients[index];
                        slot.queue = Arc::clone(&queue);
                        slot.control = control;
                        slot.size = size;
                        slot.waiting = false;
                        slot.paused
                    }
                    None => {
                        self.clients.push(ClientSlot {
                            id,
                            control,
                            queue: Arc::clone(&queue),
                            paused: false,
                            size,
                            order: self.next_order,
                            waiting: false,
                        });
                        self.next_order += 1;
                        false
                    }
                };
                if self.restarting {
                    // A client that comes during a restart waits for its
                    // rejoin like every other client.
                    if let Some(slot) = self.clients.iter_mut().find(|client| client.id == id) {
                        slot.waiting = true;
                    }
                    queue.close_for_restart(&SessionMsg::HolderRestarting { client: Some(id) });
                    let _ = ack.send(());
                    return;
                }
                if !self.clients.iter().any(|client| client.waiting) {
                    self.rejoin_until = None;
                }
                // A size change gives every client `resized` and a snapshot,
                // this client too. Without a change this client gets its
                // snapshot alone. A paused client gets its snapshot after
                // its `continue`.
                if !self.apply_size() && !paused {
                    self.send_snapshot(&queue);
                }
                let _ = ack.send(());
            }
            PaneCmd::Leave { id, reason } => {
                if let Some(index) = self.clients.iter().position(|client| client.id == id) {
                    let client = self.clients.remove(index);
                    if let Some(reason) = reason {
                        client.queue.push_msg(&SessionMsg::Detached {
                            reason: reason.to_string(),
                        });
                    }
                    client.queue.close();
                    self.apply_size();
                }
            }
            PaneCmd::Resize { id, cols, rows } => {
                let Some(index) = self.clients.iter().position(|client| client.id == id) else {
                    return;
                };
                // A control client never sets the size.
                if self.clients[index].control {
                    return;
                }
                if let Err(refused) = check_pane_size(cols, rows) {
                    self.clients[index]
                        .queue
                        .push_msg(&error(refused.code(), None));
                    return;
                }
                self.clients[index].size = Some((cols, rows));
                self.apply_size();
            }
            PaneCmd::Scrollback {
                id,
                request,
                start,
                count,
                done,
            } => {
                let Some(client) = self.client(id) else {
                    return;
                };
                // A range past the scrollback is cut to it, so the answer
                // holds at most the scrollback.
                let lines = self.grid.scrollback(usize_of(start), usize_of(count));
                if let Ok(parts) = split_scrollback(request, self.facts.pane, &lines) {
                    client.queue.push_msgs(&parts);
                }
                let _ = done.send(client.queue.mark());
            }
            PaneCmd::Continue { id } => {
                let Some(index) = self.clients.iter().position(|client| client.id == id) else {
                    return;
                };
                if self.clients[index].paused {
                    self.clients[index].paused = false;
                    let queue = Arc::clone(&self.clients[index].queue);
                    self.send_snapshot(&queue);
                }
            }
            PaneCmd::Export { done } => {
                let _ = done.send(self.export());
            }
            // The loop of the task handles the restart, the quiesce, and
            // its end.
            PaneCmd::Restarting | PaneCmd::Quiesce { .. } | PaneCmd::Resume => {}
            // The loop of the task handles the close, so no close comes
            // here. The answer drops, and the caller reads a gone pane.
            PaneCmd::Close { .. } => {}
        }
    }

    /// Find one client by ID.
    fn client(&self, id: u32) -> Option<&ClientSlot> {
        self.clients.iter().find(|client| client.id == id)
    }

    /// Apply the size rule.
    ///
    /// The most recently attached interactive client with a size sets the
    /// size of the pane. A change reaches the pty and the grid. Every client
    /// that is not paused then gets `resized` and a snapshot. The answer is
    /// true when the size changed.
    fn apply_size(&mut self) -> bool {
        let wanted = self
            .clients
            .iter()
            .filter(|client| !client.control)
            .filter_map(|client| client.size.map(|size| (client.order, size)))
            .max_by_key(|(order, _)| *order)
            .map(|(_, size)| size);
        let Some((cols, rows)) = wanted else {
            return false;
        };
        if (cols, rows) == self.io.size() || self.io.resize(cols, rows).is_err() {
            return false;
        }
        self.grid.resize(cols, rows);
        let resized = SessionMsg::Resized {
            pane: self.facts.pane,
            cols,
            rows,
        };
        let queues: Vec<Arc<ClientQueue>> = self
            .clients
            .iter()
            .filter(|client| client.receives())
            .map(|client| Arc::clone(&client.queue))
            .collect();
        for queue in queues {
            queue.push_msg(&resized);
            self.send_snapshot(&queue);
        }
        true
    }

    /// Send a snapshot of the grid to one client.
    fn send_snapshot(&self, queue: &ClientQueue) {
        let snapshot = self.grid.snapshot();
        let head = SnapshotHead {
            pane: self.facts.pane,
            cols: snapshot.cols,
            rows: snapshot.rows,
            cursor: Cursor {
                col: snapshot.cursor.col,
                row: snapshot.cursor.row,
            },
            modes: snapshot.modes,
        };
        if let Ok(parts) = split_snapshot(&head, &snapshot.data) {
            queue.push_msgs(&parts);
        }
    }

    /// Tell every client how the pane ended, and close the queues.
    ///
    /// A shell that ended gives its exit and `session_exit`. A pty that the
    /// holder closed gives `session_exit` alone.
    fn end_clients(&mut self, end: PaneEnd) {
        for client in self.clients.drain(..) {
            push_end(&client.queue, &self.facts, end);
            client.queue.close();
        }
    }

    /// Give each client `holder_restarting` with its client ID, and close
    /// its queue. Each slot stays for the export and waits for its rejoin.
    fn restart_clients(&mut self) {
        self.restarting = true;
        for client in &mut self.clients {
            if !client.waiting {
                client
                    .queue
                    .close_for_restart(&SessionMsg::HolderRestarting {
                        client: Some(client.id),
                    });
                client.waiting = true;
            }
        }
    }

    /// Start the wait of the waiting slots for their rejoin.
    fn start_rejoin_wait(&mut self) {
        self.rejoin_until = self
            .clients
            .iter()
            .any(|client| client.waiting)
            .then(|| Instant::now() + REJOIN_BOUND);
    }

    /// End the wait for the rejoins: each slot that waits leaves, as at a
    /// detach. The size rule then counts the clients that rejoined.
    fn end_rejoin_wait(&mut self) {
        self.rejoin_until = None;
        let before = self.clients.len();
        self.clients.retain(|client| !client.waiting);
        if self.clients.len() != before {
            self.apply_size();
        }
    }

    /// Give each client `holder_lost` and close its queue: the holder
    /// ends with this pane.
    fn lose_clients(&mut self) {
        for client in self.clients.drain(..) {
            client.queue.push_msg(&SessionMsg::Error {
                code: session_msg::ERR_HOLDER_LOST.to_string(),
                id: None,
            });
            client.queue.close();
        }
    }
}

/// Encode one message for the queues.
fn encode(msg: &SessionMsg) -> Option<Arc<[u8]>> {
    session_msg::encode(msg).ok().map(Arc::from)
}

/// Report whether a message is a later part of a split message.
fn continues(msg: &SessionMsg) -> bool {
    matches!(
        msg,
        SessionMsg::SnapshotMore { .. } | SessionMsg::ScrollbackMore { .. }
    )
}

/// Build an error message.
fn error(code: &str, id: Option<u32>) -> SessionMsg {
    SessionMsg::Error {
        code: code.to_string(),
        id,
    }
}

/// Widen a count of the wire.
fn usize_of(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

/// The length of the cut UTF-8 character at the end of the bytes.
///
/// The answer is 0 when the bytes end on a character edge. Bytes that are
/// no UTF-8 count as whole units, so the answer is at most 3.
pub(crate) fn incomplete_tail(bytes: &[u8]) -> usize {
    for back in 1..=bytes.len().min(3) {
        let byte = bytes[bytes.len() - back];
        if byte & 0xC0 == 0x80 {
            continue;
        }
        let need = match byte {
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            _ => 1,
        };
        return if need > back { back } else { 0 };
    }
    0
}

/// The length of the longest start of the bytes, at most `max`, that ends
/// on a UTF-8 character edge.
///
/// Bytes that are no UTF-8 give a cut at `max`. The answer is at least 1
/// for bytes that are not empty.
pub(crate) fn utf8_cut(bytes: &[u8], max: usize) -> usize {
    if bytes.len() <= max {
        return bytes.len();
    }
    let mut cut = max;
    for _ in 0..3 {
        if cut == 0 || bytes[cut] & 0xC0 != 0x80 {
            break;
        }
        cut -= 1;
    }
    if cut == 0 || bytes[cut] & 0xC0 == 0x80 {
        max
    } else {
        cut
    }
}

/// Map the exit status of a shell to the form of a stop answer.
///
/// A status without a code and without a signal cannot come from a POSIX
/// system. It gives nothing, and the watch then waits on.
fn shell_end_of(status: ExitStatus) -> Option<ShellEnd> {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(code), _) => Some(ShellEnd::Code(code)),
        (None, Some(signal)) => Some(ShellEnd::Signal(signal)),
        (None, None) => None,
    }
}

/// Map the exit status of a shell.
fn status_end(status: ExitStatus) -> PaneEnd {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(code), _) => PaneEnd::Code(code),
        (None, Some(signal)) => PaneEnd::Signal(signal),
        (None, None) => PaneEnd::Closed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_msg::{
        ERR_SIZE_TOO_LARGE, MAX_PANE_DIMENSION, PANE_BUDGET_BYTES, check_pane_size,
    };
    use std::time::Duration;

    /// Read the size of a pty through its master end.
    fn pty_size(pane: &Pane) -> (u16, u16) {
        // SAFETY: `winsize` holds four plain numbers. A zeroed value of
        // that shape is valid, and TIOCGWINSZ writes every field.
        let mut size: libc::winsize = unsafe { std::mem::zeroed() };
        // SAFETY: `size` is a live local of the shape that TIOCGWINSZ
        // writes. The descriptor is the open master end.
        let answer = unsafe {
            libc::ioctl(
                pane.io.master.get_ref().as_raw_fd(),
                libc::TIOCGWINSZ as _,
                &mut size,
            )
        };
        assert_eq!(answer, 0, "the size read must pass");
        (size.ws_col, size.ws_row)
    }

    /// Read the output of a pane until it holds `needle`, with a bound.
    async fn read_until(pane: &Pane, needle: &str) -> String {
        let mut seen = Vec::new();
        let mut buf = vec![0u8; 4096];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !String::from_utf8_lossy(&seen).contains(needle) {
            let read = tokio::time::timeout_at(deadline, pane.read(&mut buf))
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "the pane must print {needle:?}: {}",
                        String::from_utf8_lossy(&seen)
                    )
                })
                .expect("the read must pass");
            assert!(read > 0, "the output ended before {needle:?}");
            seen.extend_from_slice(&buf[..read]);
        }
        String::from_utf8_lossy(&seen).into_owned()
    }

    /// Write every byte of a text to a pane.
    async fn type_text(pane: &Pane, text: &str) {
        let mut rest = text.as_bytes();
        while !rest.is_empty() {
            let written = pane.write_some(rest).await.expect("the write must pass");
            rest = &rest[written..];
        }
    }

    /// A backlog drop keeps the rest of a split answer that started.
    ///
    /// The queue takes output, a scrollback answer in three parts, and
    /// more output. The writer takes the first output and the first part.
    /// The pane then drops the backlog and adds `pause`. The client reads
    /// the other two parts and then `pause`. No other event comes between
    /// the parts, and the join gives the whole answer. The later output
    /// drops. A second drop with no part in flight keeps nothing.
    ///
    /// Falsification: let `drop_backlog` drop every event again. The
    /// `pause` then comes inside the answer, and the join assertion goes
    /// RED.
    #[tokio::test]
    async fn a_backlog_drop_keeps_a_split_answer_whole() {
        let output = |text: &str| SessionMsg::Output {
            pane: 1,
            data: text.as_bytes().to_vec(),
        };
        let lines = vec![vec![b'x'; 150_000], b"end".to_vec()];
        let parts = split_scrollback(3, 1, &lines).expect("the split must pass");
        assert_eq!(parts.len(), 3, "the answer takes three parts");
        let queue = ClientQueue::new();
        queue.push_msg(&output("before"));
        queue.push_msgs(&parts);
        queue.push_msg(&output("after"));
        let mut read = Vec::new();
        for _ in 0..2 {
            read.push(queue.next().await.expect("an event waits"));
        }
        queue.drop_backlog();
        queue.push_msg(&SessionMsg::Pause { pane: 1 });
        queue.close();
        while let Some(body) = queue.next().await {
            read.push(body);
        }
        let mut join = session_msg::ScrollbackJoin::new();
        let mut kinds = Vec::new();
        let mut joined = None;
        for body in &read {
            let message = session_msg::decode(body).expect("an event must decode");
            kinds.push(message.kind());
            match join.take(&message) {
                Ok(session_msg::Joined::Done(answer)) => joined = Some(answer),
                Ok(_) => {}
                Err(error) => panic!("the parts must join: {error}"),
            }
        }
        assert_eq!(
            kinds,
            [
                "output",
                "scrollback_lines",
                "scrollback_more",
                "scrollback_more",
                "pause"
            ]
        );
        assert_eq!(joined.map(|answer| answer.lines), Some(lines));

        let queue = ClientQueue::new();
        queue.push_msgs(&parts);
        queue.drop_backlog();
        assert_eq!(queue.len(), 0, "an answer that did not start drops whole");
    }

    /// The restart event drops the output that waits and keeps every
    /// other event.
    ///
    /// The queue takes output, `pause`, more output, and a scrollback
    /// answer in three parts. The restart event then closes the queue. The
    /// client reads `pause`, the three parts, and the event, in that order.
    /// No output comes.
    ///
    /// Falsification: let `close_for_restart` keep the output. The kinds
    /// then start with `output`, and the assertion goes RED.
    #[tokio::test]
    async fn the_restart_event_drops_only_the_output() {
        let lines = vec![vec![b'x'; 150_000], b"end".to_vec()];
        let parts = split_scrollback(3, 1, &lines).expect("the split must pass");
        let queue = ClientQueue::new();
        let output = |text: &str| {
            encode(&SessionMsg::Output {
                pane: 1,
                data: text.as_bytes().to_vec(),
            })
            .expect("the output encodes")
        };
        queue.push_output(output("before"));
        queue.push_msg(&SessionMsg::Pause { pane: 1 });
        queue.push_output(output("after"));
        queue.push_msgs(&parts);
        queue.close_for_restart(&SessionMsg::HolderRestarting { client: Some(7) });
        let mut kinds = Vec::new();
        while let Some(body) = queue.next().await {
            let message = session_msg::decode(&body).expect("an event must decode");
            kinds.push(message.kind());
        }
        assert_eq!(
            kinds,
            [
                "pause",
                "scrollback_lines",
                "scrollback_more",
                "scrollback_more",
                "holder_restarting"
            ]
        );
        assert!(
            queue.closed_for_restart(),
            "the queue closed for the restart"
        );
    }

    /// The restart command drops the output that the pane queued for a
    /// client that reads nothing.
    ///
    /// A shell runs in a pane task. One client attaches, and nobody reads
    /// its queue. The shell prints 50 lines and a mark. The export then
    /// shows the mark in the grid, and the queue holds more events than
    /// after the attach. The pane then takes the restart command. The
    /// client reads `attached`, its snapshot, and `holder_restarting`, in
    /// that order. No output comes before the event.
    ///
    /// Falsification: let `send_output` add its events with `push`. The
    /// output then stays in the queue, and the kinds assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_restart_command_drops_the_output_of_a_client_that_reads_nothing() {
        let dir = tempfile::tempdir().expect("the directory must open");
        let pane =
            Pane::start(Path::new("/bin/sh"), dir.path(), 80, 24).expect("the pane must start");
        let (handle, inbox) = channels();
        let facts = PaneFacts {
            session: "unread".to_string(),
            pane: 1,
            scrollback_lines: 100,
            gate: restart::Gate::new(),
        };
        let task = tokio::spawn(run(pane, facts, inbox, || {}));
        let queue = ClientQueue::new();
        let (ack, acked) = oneshot::channel();
        handle
            .commands
            .send(PaneCmd::Attach {
                id: 1,
                control: false,
                rejoin: false,
                size: Some((80, 24)),
                queue: Arc::clone(&queue),
                attached: Box::new(SessionMsg::Attached {
                    session: "unread".to_string(),
                    name: "unread".to_string(),
                    pane: 1,
                    client: 1,
                }),
                ack,
            })
            .await
            .expect("the attach must go");
        tokio::time::timeout(Duration::from_secs(5), acked)
            .await
            .expect("the pane must take the client")
            .expect("the pane must answer the attach");
        let after_attach = queue.len();
        handle
            .keys
            .send(
                b"i=0; while [ $i -lt 50 ]; do echo line$i; i=$((i+1)); done; \
                  echo unread-$((40+2))\r"
                    .to_vec(),
            )
            .await
            .expect("the keys must go");
        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            let saved = export_of(&handle).await;
            if String::from_utf8_lossy(saved.snapshot.as_slice()).contains("unread-42") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the grid must show the mark before the pause bound"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            queue.len() > after_attach,
            "the output waits in the queue: {} events after {after_attach}",
            queue.len()
        );
        handle
            .commands
            .send(PaneCmd::Restarting)
            .await
            .expect("the restart must go");
        // The reads start after the pane took the command. A read before
        // it would take output that still waits.
        assert!(
            wait_for(Duration::from_secs(5), || queue.closed_for_restart()).await,
            "the queue must close for the restart"
        );
        let mut kinds = Vec::new();
        let closed = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(body) = queue.next().await {
                let message = session_msg::decode(&body).expect("an event must decode");
                kinds.push(message.kind());
            }
        })
        .await;
        assert!(closed.is_ok(), "the queue must close: {kinds:?}");
        let mut expected = vec!["attached", "snapshot"];
        expected.extend(std::iter::repeat_n(
            "snapshot_more",
            kinds
                .iter()
                .filter(|kind| **kind == "snapshot_more")
                .count(),
        ));
        expected.push("holder_restarting");
        assert_eq!(
            kinds, expected,
            "the attach and the snapshot stay, and no output comes before the event"
        );
        let (done, answer) = oneshot::channel();
        handle
            .commands
            .send(PaneCmd::Close { done, lost: false })
            .await
            .expect("the close must go");
        tokio::time::timeout(Duration::from_secs(5), answer)
            .await
            .expect("the close must be answered")
            .expect("the pane must answer the close");
        drop(handle);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the task must end")
            .expect("the task must not panic");
    }

    /// Output cuts keep UTF-8 characters whole.
    ///
    /// A cut at the bound moves back to the start of a character. A cut
    /// character at the end of a read waits for its rest. Bytes that are
    /// no UTF-8 cut at the bound.
    ///
    /// Falsification: let `utf8_cut` answer `max` at every bound. The cut
    /// inside the character then goes RED.
    #[test]
    fn utf8_edges() {
        let text = "ab漢字".as_bytes();
        assert_eq!(utf8_cut(text, 100), text.len());
        assert_eq!(utf8_cut(text, 3), 2, "the cut moves back before 漢");
        assert_eq!(utf8_cut(text, 5), 5, "the cut after 漢 stays");
        assert_eq!(utf8_cut(text, 4), 2);
        assert_eq!(utf8_cut(&[0x80; 8], 4), 4, "bytes that are no UTF-8");
        assert_eq!(incomplete_tail(b"ab"), 0);
        assert_eq!(incomplete_tail(&text[..3]), 1, "the first byte of 漢 waits");
        assert_eq!(incomplete_tail(&text[..4]), 2);
        assert_eq!(incomplete_tail(&text[..5]), 0);
        assert_eq!(incomplete_tail("✓".as_bytes()), 0);
        assert_eq!(incomplete_tail(&[0xF0, 0x9F, 0x98]), 3, "a cut emoji waits");
        assert_eq!(incomplete_tail(&[0x80, 0x80, 0x80, 0x80]), 0);
    }

    /// Sizes outside the limits give `size_too_large`, and a refused
    /// resize changes nothing.
    ///
    /// The table covers a zero dimension, a dimension over 10 000, and a
    /// grid over the budget. A start with such a size starts no shell. A
    /// resize of a running pane to 65535 by 65535 keeps the pty size, and
    /// the shell sees no SIGWINCH. A legal resize reaches the pty, and the
    /// shell sees one SIGWINCH. The legal resize comes after the next
    /// prompt of the shell.
    ///
    /// Falsification: move the size check of `Pane::resize` after the
    /// ioctl. The pty then takes the new size, and the size assertion
    /// goes RED.
    #[tokio::test]
    async fn size_limits() {
        let refused = [
            (0, 24),
            (80, 0),
            (10_001, 24),
            (24, 10_001),
            (4000, 1000),
            (65535, 65535),
            (10_000, 10_000),
        ];
        for (cols, rows) in refused {
            let error = check_pane_size(cols, rows).expect_err("the size must be refused");
            assert_eq!(error.code(), ERR_SIZE_TOO_LARGE, "{cols}x{rows}");
        }
        let accepted = [
            (1, 1),
            (80, 24),
            (MAX_PANE_DIMENSION, 1),
            (1, MAX_PANE_DIMENSION),
            (3355, 1000),
        ];
        for (cols, rows) in accepted {
            assert_eq!(check_pane_size(cols, rows), Ok(()), "{cols}x{rows}");
        }
        // The budget line: 3 355 443 cells of 5 bytes fit, one more cell
        // does not.
        const { assert!(3356 * 1000 * 5 > PANE_BUDGET_BYTES) };
        assert!(check_pane_size(3356, 1000).is_err());

        let shell = Path::new("/bin/sh");
        let cwd = std::env::temp_dir();
        match Pane::start(shell, &cwd, 4000, 1000) {
            Err(StartError::Size(refused)) => {
                assert_eq!((refused.cols, refused.rows), (4000, 1000))
            }
            other => panic!("a start over the budget must fail, got {other:?}"),
        }

        let mut pane = Pane::start(shell, &cwd, 80, 24).expect("the pane must start");
        assert_eq!(pty_size(&pane), (80, 24));
        // The shell counts each SIGWINCH and prints the count on demand.
        type_text(
            &pane,
            "n=0; trap 'n=$((n+1))' WINCH; echo ready-$((40+2))\n",
        )
        .await;
        read_until(&pane, "ready-42").await;

        match pane.resize(65535, 65535) {
            Err(ResizeError::Size(refused)) => {
                assert_eq!(refused.code(), ERR_SIZE_TOO_LARGE)
            }
            other => panic!("the resize must be refused, got {other:?}"),
        }
        assert_eq!(pane.size(), (80, 24), "the pane keeps its size");
        assert_eq!(pty_size(&pane), (80, 24), "the pty keeps its size");
        // The marker comes from the arithmetic of the shell, so the echo
        // of the typed line never holds it. The line also sets a new
        // prompt. A readline shell reads the size and writes it back
        // before each prompt. A resize between the two calls is lost.
        // The case thus waits for that prompt before the resize.
        type_text(&pane, "echo winch=$n first-$((6*7)); PS1=wait-$((40+5))\n").await;
        let seen = read_until(&pane, "wait-45").await;
        assert!(
            seen.contains("winch=0 first-42"),
            "no SIGWINCH may reach the shell: {seen}"
        );

        pane.resize(100, 30).expect("a legal resize must pass");
        assert_eq!(pty_size(&pane), (100, 30));
        type_text(&pane, "echo winch=$n second-$((6*7))\n").await;
        let seen = read_until(&pane, "second-42").await;
        assert!(
            seen.contains("winch=1 second-42"),
            "the shell sees one SIGWINCH: {seen}"
        );

        let mut child = pane.close();
        tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .expect("the shell must end after the hang up")
            .expect("the wait must pass");
    }

    /// The pty of a pane marks its input as UTF-8 after the start, as tmux
    /// does.
    ///
    /// The shell is a script that sleeps, so no program changes the
    /// settings of the pty. The input flags of the pty hold `IUTF8`.
    ///
    /// Falsification: drop the call of `set_utf8_input` in the hook of
    /// `spawn_shell`. The flag then stays clear, and the assertion goes RED.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    ))]
    #[tokio::test]
    async fn pane_input_is_utf8() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("the directory must open");
        let shell = dir.path().join("sleeper");
        std::fs::write(&shell, "#!/bin/sh\nexec sleep 60\n").expect("the script must be written");
        std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o700))
            .expect("the script must run");
        let pane = Pane::start(&shell, dir.path(), 80, 24).expect("the pane must start");
        // SAFETY: `termios` holds plain numbers and arrays. A zeroed value
        // of that shape is valid, and `tcgetattr` writes every field.
        let mut settings: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `settings` is a live local of the shape that `tcgetattr`
        // writes. The descriptor is the open master end, whose settings
        // are those of the pty.
        let answer =
            unsafe { libc::tcgetattr(pane.io.master.get_ref().as_raw_fd(), &mut settings) };
        assert_eq!(answer, 0, "the settings must read");
        assert_ne!(
            settings.c_iflag & libc::IUTF8,
            0,
            "the pty input is UTF-8: {:#x}",
            settings.c_iflag
        );
        let pid = i32::try_from(pane.shell_pid()).expect("the shell ID fits");
        let mut child = pane.close();
        // SAFETY: `kill` takes two numbers and touches no memory. The number
        // names the shell that this test started.
        unsafe { libc::kill(pid, libc::SIGKILL) };
        tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .expect("the shell must end")
            .expect("the wait must pass");
    }

    /// SIGHUP of this process with SIG_IGN, until the drop.
    ///
    /// The drop puts the old action back.
    struct IgnoredHangup {
        /// The action before the change.
        old: libc::sigaction,
    }

    impl IgnoredHangup {
        /// Set SIGHUP of this process to SIG_IGN.
        fn set() -> Self {
            // SAFETY: `sigaction` holds a handler, a signal set, and plain
            // numbers. A zeroed value of that shape is valid.
            let mut ignore: libc::sigaction = unsafe { std::mem::zeroed() };
            ignore.sa_sigaction = libc::SIG_IGN;
            // SAFETY: as above.
            let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: both values are live locals of the shape that
            // `sigaction` reads and writes.
            let answer = unsafe { libc::sigaction(libc::SIGHUP, &ignore, &mut old) };
            assert_eq!(answer, 0, "SIGHUP must take SIG_IGN");
            Self { old }
        }
    }

    impl Drop for IgnoredHangup {
        fn drop(&mut self) {
            // SAFETY: `old` holds the action that `sigaction` wrote.
            unsafe { libc::sigaction(libc::SIGHUP, &self.old, std::ptr::null_mut()) };
        }
    }

    /// SIGHUP blocked in the mask of this thread, until the drop.
    ///
    /// A child that this thread starts gets the mask of this thread. The
    /// drop puts the old mask back.
    struct BlockedHangup {
        /// The mask before the change.
        old: libc::sigset_t,
    }

    impl BlockedHangup {
        /// Block SIGHUP in the mask of this thread.
        fn set() -> Self {
            // SAFETY: `sigset_t` holds plain numbers. A zeroed value of that
            // shape is valid, and `sigemptyset` then writes it.
            let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
            // SAFETY: as above.
            let mut old: libc::sigset_t = unsafe { std::mem::zeroed() };
            // SAFETY: `set` is a live local of the shape that both calls
            // write.
            unsafe {
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGHUP);
            }
            // SAFETY: both sets are live locals of the shape that
            // `pthread_sigmask` reads and writes.
            let answer = unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old) };
            assert_eq!(answer, 0, "SIGHUP must be blocked");
            Self { old }
        }
    }

    impl Drop for BlockedHangup {
        fn drop(&mut self) {
            // SAFETY: `old` holds the mask that `pthread_sigmask` wrote.
            unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &self.old, std::ptr::null_mut()) };
        }
    }

    /// Write a script for a pane and return its path.
    fn script(dir: &Path, name: &str, text: &str) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        std::fs::write(&path, text).expect("the script must be written");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("the script must run");
        path
    }

    /// Close a pane and wait for its shell, with a bound.
    ///
    /// A shell that runs on past the bound gets SIGKILL, so no case leaves
    /// it behind. The case then fails.
    async fn close_and_reap(pane: Pane) -> ExitStatus {
        let mut child = pane.close();
        match tokio::time::timeout(Duration::from_secs(10), child.wait()).await {
            Ok(status) => status.expect("the wait must pass"),
            Err(_) => {
                if let PaneShell::Spawned(child) = &mut child {
                    let _ = child.start_kill();
                }
                let _ = child.wait().await;
                panic!("the shell must end after the hang up");
            }
        }
    }

    /// A pane shell starts with the default action of each signal and an
    /// empty signal mask. The state of SIGHUP in the holder has no effect.
    ///
    /// The case ignores SIGHUP in this process and blocks it in this
    /// thread. A job runner can do the same for a holder. Two guards put
    /// both back at the end. The first shell traps HUP and writes a mark. The
    /// close of its pane hangs up the pty. The shell then writes the mark
    /// and exits with code 0 within the bound. The second shell is a perl
    /// script. It prints the state of SIGHUP at its start: not ignored, and
    /// not blocked.
    ///
    /// Falsification: drop the call of `reset_signals` in the hook of
    /// `spawn_shell`. The first shell then cannot trap HUP and runs on, so
    /// the wait for its end goes RED. The second shell prints the ignored
    /// and blocked state.
    #[tokio::test]
    async fn pane_child_resets_its_signals() {
        let _ignored = IgnoredHangup::set();
        let _blocked = BlockedHangup::set();
        let dir = tempfile::tempdir().expect("the directory must open");
        let mark = dir.path().join("hup");
        let trapping = script(
            dir.path(),
            "trap-shell",
            &format!(
                "#!/bin/sh\ntrap 'echo hup > \"{}\"; exit 0' HUP\n\
                 echo ready-$((40+2))\nwhile :; do sleep 0.1; done\n",
                mark.display()
            ),
        );
        let pane = Pane::start(&trapping, dir.path(), 80, 24).expect("the pane must start");
        read_until(&pane, "ready-42").await;
        let status = close_and_reap(pane).await;
        assert_eq!(
            std::fs::read_to_string(&mark)
                .expect("the shell must write its mark")
                .trim(),
            "hup",
            "the shell got SIGHUP"
        );
        assert_eq!(status.code(), Some(0), "the trap ends the shell");

        let reporting = script(
            dir.path(),
            "report-shell",
            "#!/usr/bin/perl\nuse POSIX qw(sigprocmask SIG_BLOCK SIGHUP);\n\
             my $mask = POSIX::SigSet->new;\n\
             sigprocmask(SIG_BLOCK, POSIX::SigSet->new, $mask);\n\
             my $ignored = (($SIG{HUP} // '') eq 'IGNORE') ? 1 : 0;\n\
             my $blocked = $mask->ismember(SIGHUP) ? 1 : 0;\n\
             $| = 1;\nprint \"hup-ignored=$ignored hup-blocked=$blocked end\\n\";\n\
             sleep 30;\n",
        );
        let pane = Pane::start(&reporting, dir.path(), 80, 24).expect("the pane must start");
        let seen = read_until(&pane, " end").await;
        assert!(
            seen.contains("hup-ignored=0 hup-blocked=0 end"),
            "the shell starts with the default action and no mask: {seen}"
        );
        close_and_reap(pane).await;
    }

    /// The attach command of one interactive client of 80 by 24.
    fn late_attach(queue: Arc<ClientQueue>) -> PaneCmd {
        attach_of(queue, false)
    }

    /// The attach of client 1 at 80 by 24, with or without `rejoin`.
    fn attach_of(queue: Arc<ClientQueue>, rejoin: bool) -> PaneCmd {
        PaneCmd::Attach {
            id: 1,
            control: false,
            rejoin,
            size: Some((80, 24)),
            queue,
            attached: Box::new(SessionMsg::Attached {
                session: "late".to_string(),
                name: "late".to_string(),
                pane: 1,
                client: 1,
            }),
            ack: oneshot::channel().0,
        }
    }

    /// A write to a pane whose shell ended gives an error and never hangs.
    ///
    /// The shell of the pane exits at once, so the slave end of the pty
    /// closes. The case then writes up to 16 MiB to the pane. The pty
    /// takes some bytes first. Their count is not fixed: it depends on
    /// the timing of the kernel. Before the 16 MiB are out, a write gives
    /// a broken pipe error, within the bound. On macOS the kernel answers
    /// EIO to such a write, and the case takes that error too.
    ///
    /// The pane runs on a thread and a runtime of its own. A write loop
    /// that never yields would hold the runtime of the test too. The
    /// test thread waits for the answer of that thread with a bound.
    ///
    /// Falsification: drop the closed check of `write_some`. No write
    /// then gives a broken pipe error: the pty takes every byte, or the
    /// write waits past the bound. The test goes RED on Linux. On macOS
    /// the EIO comes before the check.
    #[test]
    fn a_write_after_the_shell_exit_gives_an_error() {
        /// The most bytes that the case writes: far more than a pty holds.
        const WRITE_BYTES: usize = 16 * 1_048_576;
        let (answer, answered) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("the runtime must build");
            let outcome = runtime.block_on(async {
                let dir = tempfile::tempdir().expect("the directory must open");
                let mut pane = Pane::start(Path::new("/usr/bin/true"), dir.path(), 80, 24)
                    .expect("the pane must start");
                pane.wait().await.expect("the shell must end");
                let data = vec![b'z'; WRITE_BYTES];
                let mut written = 0;
                while written < data.len() {
                    match pane.write_some(&data[written..]).await {
                        Ok(count) => written += count,
                        Err(error) => return (written, Some(error)),
                    }
                }
                (written, None)
            });
            let _ = answer.send(outcome);
        });
        let (written, error) = answered
            .recv_timeout(Duration::from_secs(10))
            .expect("the write to an ended pane must answer within the bound");
        let error = error.unwrap_or_else(|| panic!("the pty took all {written} bytes"));
        // XNU answers EIO to a write to a pty master whose slave end is
        // closed. The stable `ErrorKind` has no name for EIO, so the case
        // reads the raw error number.
        let eio_on_macos = cfg!(target_os = "macos") && error.raw_os_error() == Some(libc::EIO);
        assert!(
            error.kind() == io::ErrorKind::BrokenPipe || eio_on_macos,
            "after {written} bytes: {error:?}"
        );
        assert!(written < WRITE_BYTES, "a closed pty takes {written} bytes");
    }

    /// A client whose attach waits when the shell ends gets the end of the
    /// session.
    ///
    /// The shell exits before the task of the pane starts, and an attach
    /// waits in the command channel. The task then sees both at once. In
    /// every run the client gets `session_exit`, and its queue closes.
    ///
    /// Falsification: let the task end without the attach commands that
    /// wait. A run where the end comes first then leaves the queue open,
    /// and its wait goes RED.
    #[tokio::test]
    async fn late_attach_gets_the_end() {
        for round in 0..20 {
            let dir = tempfile::tempdir().expect("the directory must open");
            let pane = Pane::start(Path::new("/usr/bin/true"), dir.path(), 80, 24)
                .expect("the pane must start");
            // The shell ends at once. The task sees its end at the start.
            tokio::time::sleep(Duration::from_millis(200)).await;
            let (handle, inbox) = channels();
            let queue = ClientQueue::new();
            handle
                .commands
                .send(late_attach(Arc::clone(&queue)))
                .await
                .expect("the attach must wait in the channel");
            let facts = PaneFacts {
                session: "late".to_string(),
                pane: 1,
                scrollback_lines: 100,
                gate: restart::Gate::new(),
            };
            let task = tokio::spawn(run(pane, facts, inbox, || {}));
            let mut kinds = Vec::new();
            let closed = tokio::time::timeout(Duration::from_secs(5), async {
                while let Some(body) = queue.next().await {
                    if let Ok(message) = session_msg::decode(&body) {
                        kinds.push(message.kind());
                    }
                }
            })
            .await;
            assert!(
                closed.is_ok(),
                "round {round}: the queue must close: {kinds:?}"
            );
            assert!(
                kinds.contains(&"session_exit"),
                "round {round}: the end of the session: {kinds:?}"
            );
            drop(handle);
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("the task must end")
                .expect("the task must not panic");
        }
    }

    /// A close that meets a shell that already ended answers with that
    /// end at once.
    ///
    /// The shell exits with code 1 before the task of the pane starts. A
    /// close waits in the command channel. The task sees both at once. It
    /// takes the close first, or it ends the pane first and then serves the
    /// close after the end. In every round the answer comes, and its watch
    /// holds code 1 within one second. It never waits for a running shell.
    ///
    /// Falsification: let `serve_after_end` answer a close with a watch
    /// of its own that gets no value. The rounds that end the pane first
    /// then read no end, and the assertion goes RED.
    #[tokio::test]
    async fn close_after_the_shell_end() {
        for round in 0..20 {
            let dir = tempfile::tempdir().expect("the directory must open");
            let pane = Pane::start(Path::new("/usr/bin/false"), dir.path(), 80, 24)
                .expect("the pane must start");
            tokio::time::sleep(Duration::from_millis(200)).await;
            let (handle, inbox) = channels();
            let (done, answer) = oneshot::channel();
            handle
                .commands
                .send(PaneCmd::Close { done, lost: false })
                .await
                .expect("the close must wait in the channel");
            let facts = PaneFacts {
                session: "ended".to_string(),
                pane: 1,
                scrollback_lines: 100,
                gate: restart::Gate::new(),
            };
            let task = tokio::spawn(run(pane, facts, inbox, || {}));
            let mut shell = tokio::time::timeout(Duration::from_secs(5), answer)
                .await
                .expect("the close must be answered")
                .expect("the pane must answer the close");
            let end = tokio::time::timeout(Duration::from_secs(1), shell.wait_for(Option::is_some))
                .await
                .unwrap_or_else(|_| panic!("round {round}: the end must be known at once"))
                .map(|end| *end)
                .unwrap_or(None);
            assert_eq!(end, Some(ShellEnd::Code(1)), "round {round}");
            drop(handle);
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("the task must end")
                .expect("the task must not panic");
        }
    }

    /// A stopped shell that ends while a restart seals the gate waits
    /// unreaped until the gate opens.
    ///
    /// The shell ignores SIGHUP and exits 4 when a start file exists. The
    /// test waits for the mark that the shell prints after its trap. The
    /// gate is sealed, as from the quiesce of a restart to its exec. The
    /// pane closes, and the shell runs on. The start file then ends the
    /// shell, and it waits as a zombie. The probe of `waitid` with
    /// `WNOWAIT` reports it within a bound, and again a moment later. The watch of its end has no value. The gate then opens, as
    /// the undo of a failed restart opens it. The watch then gets code 4.
    ///
    /// Falsification: let the reap of a stopped shell skip the gate. The
    /// shell is then reaped at once, and the assertion on the zombie goes
    /// RED.
    #[tokio::test]
    async fn a_stopped_shell_waits_for_the_gate_before_its_reap() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("the directory must open");
        let go = dir.path().join("go");
        let shell = dir.path().join("deaf.sh");
        std::fs::write(
            &shell,
            format!(
                "#!/bin/sh\ntrap '' HUP\necho ready-$((40+2))\nwhile [ ! -e {} ]; do sleep 0.05; done\nexit 4\n",
                go.display()
            ),
        )
        .expect("the shell must write");
        std::fs::set_permissions(&shell, std::fs::Permissions::from_mode(0o700))
            .expect("the shell must run");
        let pane = Pane::start(&shell, dir.path(), 80, 24).expect("the pane must start");
        // A hang-up before the trap ends the shell with SIGHUP. On macOS,
        // the first start of a new script can take about 0.5 s. The test
        // thus waits for the mark and not for a fixed time.
        read_until(&pane, "ready-42").await;
        let pid = pane.shell_pid();
        let gate = restart::Gate::new();
        gate.close();
        gate.seal();
        let (handle, inbox) = channels();
        let facts = PaneFacts {
            session: "stopped".to_string(),
            pane: 1,
            scrollback_lines: 100,
            gate: Arc::clone(&gate),
        };
        let task = tokio::spawn(run(pane, facts, inbox, || {}));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (done, answer) = oneshot::channel();
        handle
            .commands
            .send(PaneCmd::Close { done, lost: false })
            .await
            .expect("the close must reach the pane");
        let mut end = tokio::time::timeout(Duration::from_secs(5), answer)
            .await
            .expect("the close must be answered")
            .expect("the pane must answer the close");
        std::fs::write(&go, b"").expect("the start file");
        let ended =
            || crate::spawn::probe_child(pid).ok() == Some(crate::spawn::ChildProbe::Reported);
        // The wait has a bound, so a slow host gives no false failure.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !ended() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the shell ends and waits unreaped while the gate is sealed"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // A reap would come right after the end.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            ended(),
            "the shell still waits unreaped while the gate is sealed"
        );
        assert!(end.borrow().is_none(), "no end while the gate is sealed");
        gate.open();
        let ended = tokio::time::timeout(Duration::from_secs(5), end.wait_for(Option::is_some))
            .await
            .expect("the reap must follow the open gate")
            .map(|end| *end)
            .unwrap_or(None);
        assert_eq!(ended, Some(ShellEnd::Code(4)));
        drop(handle);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the task must end")
            .expect("the task must not panic");
    }

    /// An adopted pane whose shell the reaper took gives no export.
    ///
    /// The order is forced: the test runtime has one thread, so the pane
    /// task has not run yet. The reaper reported the end of the shell. The
    /// quiesce and the export then wait in the channel. In each of 30
    /// rounds the export gets no answer. The holder state document thus
    /// names no reaped shell.
    ///
    /// Falsification: let an adopted pane answer the export after the end
    /// of its shell. Some rounds then get an answer, and the assertion goes
    /// RED.
    #[tokio::test]
    async fn an_adopted_pane_whose_shell_was_reaped_gives_no_export() {
        use std::os::unix::process::ExitStatusExt;
        let rounds = 30;
        let mut exported = 0;
        for _ in 0..rounds {
            let opened = pty::open_pty(80, 24).expect("the pty must open");
            let (end_tx, end_rx) = watch::channel(None);
            let pane =
                Pane::adopt(opened.master, 80, 24, 4242, end_rx).expect("the pane must adopt");
            let (handle, inbox) = channels();
            let facts = PaneFacts {
                session: "reaped".to_string(),
                pane: 1,
                scrollback_lines: 100,
                gate: restart::Gate::new(),
            };
            let task = tokio::spawn(run(pane, facts, inbox, || {}));
            end_tx.send_replace(Some(ExitStatus::from_raw(7 << 8)));
            let (quiesced, _answer) = oneshot::channel();
            handle
                .commands
                .send(PaneCmd::Quiesce { done: quiesced })
                .await
                .expect("the quiesce must go");
            let (done, answer) = oneshot::channel();
            handle
                .commands
                .send(PaneCmd::Export { done })
                .await
                .expect("the export must go");
            if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(2), answer).await {
                exported += 1;
            }
            drop(handle);
            let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
            drop(opened.slave);
        }
        assert_eq!(exported, 0, "exported {exported} of {rounds}");
    }

    /// A failed registration of the pty starts no shell.
    ///
    /// The test hook fails the registration of the master end with the
    /// reactor. The start then gives `pty_unavailable`, and the count of
    /// started shells of this thread stays the same.
    ///
    /// Falsification: register the master end after the start of the
    /// shell. The count then grows by one, and its assertion goes RED.
    #[tokio::test]
    async fn failed_registration_starts_no_shell() {
        let dir = tempfile::tempdir().expect("the directory must open");
        let before = pty::tests::spawn_count();
        pty::tests::inject_fault(pty::tests::Step::Register, libc::ENOSPC);
        let started = Pane::start(Path::new("/bin/sh"), dir.path(), 80, 24);
        assert!(
            matches!(started, Err(StartError::PtyUnavailable(_))),
            "the start must fail: {started:?}"
        );
        assert_eq!(pty::tests::spawn_count(), before, "no shell started");
    }

    /// Collect the output of a client queue until `needle` shows, with a
    /// bound.
    async fn output_until(queue: &ClientQueue, needle: &str) -> String {
        let mut seen = Vec::new();
        let found = tokio::time::timeout(Duration::from_secs(10), async {
            while let Some(body) = queue.next().await {
                if let Ok(SessionMsg::Output { data, .. }) = session_msg::decode(&body) {
                    seen.extend_from_slice(&data);
                    if String::from_utf8_lossy(&seen).contains(needle) {
                        return true;
                    }
                }
            }
            false
        })
        .await;
        let text = String::from_utf8_lossy(&seen).into_owned();
        assert_eq!(found, Ok(true), "the output must show {needle:?}: {text:?}");
        text
    }

    /// Ask one pane task for its state.
    async fn export_of(handle: &PaneHandle) -> PaneState {
        let (done, answer) = oneshot::channel();
        handle
            .commands
            .send(PaneCmd::Export { done })
            .await
            .expect("the pane must take the export");
        tokio::time::timeout(Duration::from_secs(5), answer)
            .await
            .expect("the export must answer")
            .expect("the pane must answer the export")
    }

    /// A pane moves to a new task in the adopted form. It keeps its
    /// screen, its scrollback, its counters, and its shell.
    ///
    /// A shell prints 40 lines and a red mark. The export holds the
    /// client slot, the grid, and 17 or more scrollback lines. A copy of
    /// the master end then goes to a pane of the adopted form. The old
    /// task closes its own end. The shell gets no hang up: the copy keeps
    /// the pty open. The new task gives the same snapshot, the same
    /// scrollback with its wrap flags, and the same counters. Keys to the
    /// new task reach the same shell.
    ///
    /// Falsification: let `PaneTask::restored` skip the load of the
    /// scrollback. The scrollback of the new task is then empty, and that
    /// assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_pane_moves_to_the_adopted_form() {
        let dir = tempfile::tempdir().expect("the directory must open");
        let pane =
            Pane::start(Path::new("/bin/sh"), dir.path(), 80, 24).expect("the pane must start");
        let shell_pid = pane.shell_pid();
        let (handle, inbox) = channels();
        let facts = PaneFacts {
            session: "moved".to_string(),
            pane: 1,
            scrollback_lines: 100,
            gate: restart::Gate::new(),
        };
        let old = tokio::spawn(run(pane, facts.clone(), inbox, || {}));
        let queue = ClientQueue::new();
        handle
            .commands
            .send(late_attach(Arc::clone(&queue)))
            .await
            .expect("the attach must go");
        handle
            .keys
            .send(
                b"i=0; while [ $i -lt 40 ]; do echo line$i; i=$((i+1)); done; \
                  printf '\\033[31mred\\033[m %s\\n' mark\r"
                    .to_vec(),
            )
            .await
            .expect("the keys must go");
        output_until(&queue, "red\x1b[m mark").await;
        // The prompt follows the mark. The shell then waits for keys.
        tokio::time::sleep(Duration::from_millis(500)).await;
        let saved = export_of(&handle).await;
        assert_eq!(saved.pane, 1);
        assert_eq!(saved.shell_pid, shell_pid);
        assert_eq!((saved.cols, saved.rows), (80, 24));
        assert_eq!(
            saved.slots,
            vec![SlotState {
                client: 1,
                kind: ClientKind::Interactive,
                size: Some((80, 24)),
                order: 0,
                paused: false,
            }]
        );
        assert_eq!(saved.next_order, 1);
        assert!(saved.history.len() >= 17, "{} lines", saved.history.len());
        assert_eq!(saved.scrolled, saved.history.len() as u64);

        use std::os::fd::FromRawFd;
        // SAFETY: the number names the live master end of the old task.
        // `F_DUPFD_CLOEXEC` reads no memory of this process.
        let copy = unsafe { libc::fcntl(saved.master_fd, libc::F_DUPFD_CLOEXEC, 3) };
        assert!(copy >= 3, "the copy of the master end");
        // SAFETY: `fcntl` gave a new descriptor that nothing else owns.
        let copy = unsafe { OwnedFd::from_raw_fd(copy) };
        let (done, _closed) = oneshot::channel();
        handle
            .commands
            .send(PaneCmd::Close { done, lost: false })
            .await
            .expect("the close must go");
        // The shell runs on: the copy holds the pty open.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(process_runs(shell_pid), "the shell got no hang up");

        let (end_tx, end_rx) = watch::channel(None);
        let adopted = Pane::adopt(copy, saved.cols, saved.rows, saved.shell_pid, end_rx)
            .expect("the pane must adopt the master end");
        let (new_handle, new_inbox) = channels();
        let mut moved = saved.clone();
        let new = tokio::spawn(async move {
            run_restored(adopted, facts, new_inbox, &mut moved, || {}).await;
            moved
        });
        let restored = export_of(&new_handle).await;
        assert_eq!(restored.snapshot, saved.snapshot, "the same screen");
        assert_eq!(restored.history, saved.history, "the same scrollback");
        assert_eq!(restored.scrolled, saved.scrolled);
        assert_eq!(restored.pending, saved.pending);
        assert_eq!(restored.input, saved.input);
        assert_eq!(
            restored.next_order, saved.next_order,
            "no order comes twice"
        );
        assert_eq!(restored.shell_pid, shell_pid);
        assert_eq!(restored.slots, saved.slots, "the slot waits for its client");

        let queue = ClientQueue::new();
        new_handle
            .commands
            .send(attach_of(Arc::clone(&queue), true))
            .await
            .expect("the attach must go");
        new_handle
            .keys
            .send(b"echo after-$((40+2))\r".to_vec())
            .await
            .expect("the keys must go");
        output_until(&queue, "after-42").await;
        let rejoined = export_of(&new_handle).await;
        assert_eq!(
            rejoined.slots, saved.slots,
            "the rejoin takes the slot back with its order"
        );
        assert_eq!(
            rejoined.next_order, saved.next_order,
            "the rejoin takes no new order"
        );

        let (done, _closed) = oneshot::channel();
        new_handle
            .commands
            .send(PaneCmd::Close { done, lost: false })
            .await
            .expect("the close must go");
        drop((handle, new_handle, end_tx));
        let moved = tokio::time::timeout(Duration::from_secs(10), new)
            .await
            .expect("the new task must end")
            .expect("the new task must not panic");
        assert!(
            moved.history.iter().all(|line| line.text.is_empty()),
            "the text moved out"
        );
        tokio::time::timeout(Duration::from_secs(10), old)
            .await
            .expect("the old task must end")
            .expect("the old task must not panic");
        assert!(
            wait_for(Duration::from_secs(10), || !process_runs(shell_pid)).await,
            "the shell ends at the hang up"
        );
    }

    /// A restored pane keeps no copy of the saved screen text.
    ///
    /// A saved pane state holds a marker in its snapshot, in each
    /// scrollback line, in `pending`, and in `input`. After the restore,
    /// each of these fields is empty. The grid holds the screen and the
    /// scrollback, and the task holds the waiting bytes.
    ///
    /// Falsification: let `PaneState::wipe_text` skip the snapshot. The
    /// saved snapshot then keeps the marker, and that assertion goes RED.
    #[tokio::test]
    async fn a_restored_pane_keeps_no_saved_text() {
        let opened = pty::open_pty(80, 24).expect("the pty must open");
        let master = register(opened.master).expect("the master end must register");
        let io = PaneIo {
            master,
            cols: 80,
            rows: 24,
        };
        let mut saved = PaneState {
            pane: 1,
            master_fd: 99,
            shell_pid: 4242,
            cols: 80,
            rows: 24,
            snapshot: b"\x1b[1;1Hsnapshot-marker".as_slice().into(),
            history: vec![
                HistoryState {
                    wrapped: true,
                    text: b"history-marker-1".as_slice().into(),
                },
                HistoryState {
                    wrapped: false,
                    text: b"history-marker-2".as_slice().into(),
                },
            ],
            scrolled: 2,
            pending: vec![0xe4, 0xb8].into(),
            input: b"input-marker".as_slice().into(),
            slots: Vec::new(),
            next_order: 3,
        };
        let facts = PaneFacts {
            session: "restored".to_string(),
            pane: 1,
            scrollback_lines: 100,
            gate: restart::Gate::new(),
        };
        let task = PaneTask::restored(facts, io, 4242, &mut saved);
        assert!(saved.snapshot.is_empty(), "the saved snapshot is wiped");
        assert!(
            saved.history.iter().all(|line| line.text.is_empty()),
            "the saved scrollback text is wiped"
        );
        assert!(saved.pending.is_empty() && saved.input.is_empty());
        assert_eq!(saved.history.len(), 2, "the lines stay, empty");
        assert_eq!(task.pending, vec![0xe4, 0xb8]);
        assert_eq!(task.input, b"input-marker".to_vec());
        assert_eq!(task.next_order, 3);
        let lines = task.grid.scrollback(0, 10);
        assert_eq!(
            lines,
            vec![b"history-marker-1".to_vec(), b"history-marker-2".to_vec()]
        );
        assert!(
            task.grid
                .snapshot()
                .data
                .windows(15)
                .any(|window| window == b"snapshot-marker"),
            "the grid holds the screen"
        );
        drop(opened.slave);
    }

    /// An adopted pane sets the saved size on its pty.
    ///
    /// The pty opens at 80 by 24, and the saved size is 100 by 30. After
    /// the adopt, the pty and the pane both have 100 by 30.
    ///
    /// Falsification: let `Pane::adopt` set the size fields alone, with no
    /// call to the pty. The pty then keeps 80 by 24, and that assertion
    /// goes RED.
    #[tokio::test]
    async fn an_adopted_pane_takes_the_saved_size() {
        let opened = pty::open_pty(80, 24).expect("the pty must open");
        let (_end, end_rx) = watch::channel(None);
        let pane = Pane::adopt(opened.master, 100, 30, 4242, end_rx).expect("the pane must adopt");
        assert_eq!(pane.size(), (100, 30));
        assert_eq!(pty_size(&pane), (100, 30), "the pty takes the saved size");
        drop(opened.slave);
    }

    /// An adopted pane ends with the status that the reaper reports.
    ///
    /// The pty has no shell, and its slave end is closed. The reaper then
    /// reports code 7. The client gets `pane_exit` with code 7 and
    /// `session_exit`, and its queue closes.
    ///
    /// Falsification: let `PaneShell::wait` of the adopted form answer an
    /// error. The pane then ends as closed, the client gets no
    /// `pane_exit`, and that assertion goes RED.
    #[tokio::test]
    async fn an_adopted_pane_ends_with_the_reported_status() {
        use std::os::unix::process::ExitStatusExt;
        let opened = pty::open_pty(80, 24).expect("the pty must open");
        drop(opened.slave);
        let (end_tx, end_rx) = watch::channel(None);
        let pane = Pane::adopt(opened.master, 80, 24, 4242, end_rx).expect("the pane must adopt");
        assert_eq!(pane.shell_pid(), 4242);
        let (handle, inbox) = channels();
        let facts = PaneFacts {
            session: "late".to_string(),
            pane: 1,
            scrollback_lines: 100,
            gate: restart::Gate::new(),
        };
        let task = tokio::spawn(run(pane, facts, inbox, || {}));
        let queue = ClientQueue::new();
        handle
            .commands
            .send(late_attach(Arc::clone(&queue)))
            .await
            .expect("the attach must go");
        tokio::time::sleep(Duration::from_millis(100)).await;
        end_tx.send_replace(Some(ExitStatus::from_raw(7 << 8)));
        let mut messages = Vec::new();
        let closed = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(body) = queue.next().await {
                if let Ok(message) = session_msg::decode(&body) {
                    messages.push(message);
                }
            }
        })
        .await;
        assert!(closed.is_ok(), "the queue must close: {messages:?}");
        assert!(
            messages.contains(&SessionMsg::PaneExit {
                pane: 1,
                code: Some(7),
                signal: None,
            }),
            "{messages:?}"
        );
        assert!(
            messages.iter().any(|message| matches!(
                message,
                SessionMsg::SessionExit { reason, .. } if reason == "shell_exit"
            )),
            "{messages:?}"
        );
        drop(handle);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the task must end")
            .expect("the task must not panic");
    }

    /// Report whether a process of this ID runs and is no zombie.
    fn process_runs(pid: u32) -> bool {
        let status = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
        let state = status
            .rsplit(") ")
            .next()
            .and_then(|rest| rest.chars().next());
        if cfg!(target_os = "linux") {
            return matches!(state, Some(state) if state != 'Z' && state != 'X');
        }
        let Ok(id) = libc::pid_t::try_from(pid) else {
            return false;
        };
        // SAFETY: `kill` with signal 0 sends nothing and touches no memory.
        unsafe { libc::kill(id, 0) == 0 }
    }

    /// Wait until `ready` holds, with a bound.
    async fn wait_for(bound: Duration, mut ready: impl FnMut() -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + bound;
        while tokio::time::Instant::now() < deadline {
            if ready() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        ready()
    }

    /// Only a hangup of the pty counts as a hangup.
    ///
    /// A broken pipe is the hangup of Linux, and EIO is the hangup of
    /// macOS. Both give true on each platform. A full pty gives
    /// `WouldBlock`, and that is no hangup.
    ///
    /// Falsification: let `hung_up` answer true for each error. The
    /// assertion on `WouldBlock` then goes RED.
    #[test]
    fn only_a_hangup_of_the_pty_is_a_hangup() {
        assert!(hung_up(&io::Error::from(io::ErrorKind::BrokenPipe)));
        assert!(hung_up(&io::Error::from_raw_os_error(libc::EIO)));
        assert!(
            !hung_up(&io::Error::from(io::ErrorKind::WouldBlock)),
            "a full pty is no hangup"
        );
    }
}
