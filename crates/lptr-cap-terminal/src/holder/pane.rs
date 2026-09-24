//! The pane: one pty, the shell in it, and its pane grid.
//!
//! A [`Pane`] owns the master end of the pty and the shell child. It
//! reads the output of the shell, writes keys to the shell, sets the
//! size, and closes the pty.
//!
//! One task owns each pane: [`run`]. The task feeds the output of the
//! shell into the pane grid and writes the answers of the grid back to
//! the pty, so the holder answers the queries of a program. It sends the
//! output to every attached client as `output` events, cut on UTF-8
//! edges. It sends a snapshot at an attach, after a `continue`, and after
//! each size change. The rest of the holder reaches the task through
//! [`PaneCmd`] messages, so the master end has one owner.
//!
//! The task never waits for a client. Each client has its own queue and
//! its own writer. A client whose oldest unsent event is older than
//! [`PAUSE_AFTER`] loses its backlog and gets `pause`; it gets no output
//! until `continue`, and then a snapshot.
//!
//! A close drops the master end, and the kernel then hangs up the pty: the
//! shell gets SIGHUP. The holder itself sends no signal to the shell.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::process::ExitStatus;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use lptr_grid::PaneGrid;
use tokio::io::unix::AsyncFd;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::time::Instant;

use crate::holder::pty::{self, StartError};
use crate::session_msg::{
    self, Cursor, ERR_CONTROL_CLIENT, MAX_DATA_BYTES, SessionMsg, SizeTooLarge, SnapshotHead,
    check_pane_size, split_scrollback, split_snapshot,
};

/// The keys that wait for the pty before the pane takes no more.
///
/// A client that sends keys faster than the shell reads them fills this
/// queue. The pane then takes no command until the shell reads, so the
/// back pressure reaches the client.
const INPUT_QUEUE_LIMIT: usize = 64 * 1024;

/// The depth of the command channel of one pane.
pub(crate) const COMMAND_DEPTH: usize = 16;

/// One pane: the master end of a pty and the shell in it.
#[derive(Debug)]
pub struct Pane {
    /// The master end of the pty and the size.
    io: PaneIo,
    /// The shell child.
    child: tokio::process::Child,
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
    /// The size check comes first, then the shell check, then the pty,
    /// then the shell. A failure starts no process and leaves no
    /// descriptor open.
    pub fn start(shell: &Path, cwd: &Path, cols: u16, rows: u16) -> Result<Self, StartError> {
        check_pane_size(cols, rows)?;
        pty::check_shell(shell)?;
        let opened = pty::open_pty(cols, rows)?;
        let child = pty::spawn_shell(shell, cwd, opened.slave)?;
        let shell_pid = child
            .id()
            .ok_or_else(|| StartError::ResourceExhausted(io::Error::other("no shell pid")))?;
        let master = AsyncFd::new(opened.master).map_err(StartError::PtyUnavailable)?;
        Ok(Self {
            io: PaneIo { master, cols, rows },
            child,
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
    /// the shell gets SIGHUP. The caller reaps the child that it gets
    /// back.
    pub fn close(self) -> tokio::process::Child {
        drop(self.io);
        self.child
    }

    /// Take the two parts of the pane: the pty end and the shell child.
    fn into_parts(self) -> (PaneIo, tokio::process::Child) {
        (self.io, self.child)
    }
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
    pub async fn write_some(&self, data: &[u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.master.writable().await?;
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

/// The backlog of one client that pauses it at once, in bytes.
///
/// A stalled client of a pane that writes fast holds much output within
/// [`PAUSE_AFTER`]. This bound keeps the memory of the holder from that
/// backlog.
pub const PAUSE_BYTES: usize = 64 * 1024 * 1024;

/// How often the task checks the backlog of each client.
const PAUSE_CHECK: Duration = Duration::from_millis(250);

/// The bound of the read of the last output after the shell ended.
const DRAIN_BOUND: Duration = Duration::from_millis(500);

/// The wait for more output in the read of the last output.
const DRAIN_STEP: Duration = Duration::from_millis(50);

/// The events of one attached client that wait for its writer.
///
/// The pane task adds events and never waits. The writer of the client
/// takes them in order. A queue that the pane closes ends the writer after
/// the last event.
#[derive(Debug, Default)]
pub(crate) struct ClientQueue {
    /// The events and the state of the queue.
    state: Mutex<QueueState>,
    /// The wake-up of the writer.
    ready: Notify,
}

/// The inner state of a [`ClientQueue`].
#[derive(Debug, Default)]
struct QueueState {
    /// The encoded events with the time they came.
    items: VecDeque<(Instant, Arc<[u8]>)>,
    /// The bytes of the events.
    bytes: usize,
    /// Whether the pane closed the queue.
    closed: bool,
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
        {
            let mut state = self.state();
            if state.closed {
                return;
            }
            state.bytes += body.len();
            state.items.push_back((Instant::now(), body));
        }
        self.ready.notify_one();
    }

    /// Add one message, encoded here.
    pub(crate) fn push_msg(&self, msg: &SessionMsg) {
        if let Some(body) = encode(msg) {
            self.push(body);
        }
    }

    /// Report whether the backlog of the queue pauses its client.
    fn over_bound(&self, now: Instant) -> bool {
        let state = self.state();
        let old = state
            .items
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) > PAUSE_AFTER);
        old || state.bytes > PAUSE_BYTES
    }

    /// Drop every event that waits.
    fn drop_backlog(&self) {
        let mut state = self.state();
        state.items.clear();
        state.bytes = 0;
    }

    /// Close the queue. The writer ends after the events that wait.
    pub(crate) fn close(&self) {
        self.state().closed = true;
        self.ready.notify_one();
    }

    /// Take the next event, or nothing after the close and the last event.
    pub(crate) async fn next(&self) -> Option<Arc<[u8]>> {
        loop {
            let ready = self.ready.notified();
            {
                let mut state = self.state();
                if let Some((_, body)) = state.items.pop_front() {
                    state.bytes -= body.len();
                    return Some(body);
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
    /// A client attaches. Its queue already holds `attached`.
    Attach {
        /// The client ID.
        id: u32,
        /// Whether the client is a control client.
        control: bool,
        /// The size of the client terminal.
        size: Option<(u16, u16)>,
        /// The event queue of the client.
        queue: Arc<ClientQueue>,
    },
    /// A client leaves. With a reason, it gets `detached` first.
    Leave {
        /// The client ID.
        id: u32,
        /// The reason word of the `detached` event.
        reason: Option<&'static str>,
    },
    /// Keys of a client for the shell.
    Input {
        /// The client ID.
        id: u32,
        /// The key bytes.
        data: Vec<u8>,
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
    Scrollback {
        /// The client ID.
        id: u32,
        /// The request ID of the fetch.
        request: u32,
        /// The first line, counted from zero at the oldest line.
        start: u32,
        /// The number of lines.
        count: u32,
    },
    /// A paused client resumes.
    Continue {
        /// The client ID.
        id: u32,
    },
    /// Close the pty.
    Close {
        /// The answer after the close.
        done: oneshot::Sender<()>,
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
}

/// The state of one pane task.
struct PaneTask {
    /// The fixed facts of the pane.
    facts: PaneFacts,
    /// The pty end and the size.
    io: PaneIo,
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
}

/// Run the task of one pane until the shell ends or the holder closes it.
///
/// The task calls `on_end` when the pane leaves. That is after the last
/// events of the clients, and before it reaps a shell after a close.
pub(crate) async fn run(
    pane: Pane,
    facts: PaneFacts,
    mut commands: mpsc::Receiver<PaneCmd>,
    on_end: impl FnOnce(),
) {
    let (io, mut child) = pane.into_parts();
    let (cols, rows) = io.size();
    let grid = PaneGrid::new(cols, rows, facts.scrollback_lines);
    let mut task = PaneTask {
        facts,
        io,
        grid,
        pending: Vec::new(),
        input: Vec::new(),
        clients: Vec::new(),
        next_order: 0,
    };
    let mut buf = vec![0u8; MAX_DATA_BYTES];
    let mut output_open = true;
    let mut check = tokio::time::interval(PAUSE_CHECK);
    let end = loop {
        let mut had_output = false;
        tokio::select! {
            read = task.io.read(&mut buf), if output_open => match read {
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
                    Err(_) => task.input.clear(),
                }
            }
            status = child.wait() => {
                break match status {
                    Ok(status) => status_end(status),
                    Err(_) => PaneEnd::Closed,
                };
            }
            _ = check.tick(), if !task.clients.is_empty() => task.check_backlogs(),
            command = commands.recv(), if task.input.len() < INPUT_QUEUE_LIMIT => {
                match command {
                    Some(PaneCmd::Close { done }) => {
                        task.close_clients();
                        drop(task);
                        on_end();
                        let _ = done.send(());
                        // The shell ends on its own time after the hang
                        // up. The task reaps it.
                        let _ = child.wait().await;
                        return;
                    }
                    Some(command) => task.command(command),
                    // Every sender is gone: the session left the table.
                    None => {
                        task.close_clients();
                        drop(task);
                        on_end();
                        let _ = child.wait().await;
                        return;
                    }
                }
            }
        }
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
    drop(task);
    on_end();
}

impl PaneTask {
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
                for client in self.clients.iter().filter(|client| !client.paused) {
                    client.queue.push(Arc::clone(&body));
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
        for client in self.clients.iter_mut().filter(|client| !client.paused) {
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
                size,
                queue,
            } => {
                self.clients.push(ClientSlot {
                    id,
                    control,
                    queue: Arc::clone(&queue),
                    paused: false,
                    size: if control { None } else { size },
                    order: self.next_order,
                });
                self.next_order += 1;
                self.apply_size(Some(id));
                self.send_snapshot(&queue);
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
                    self.apply_size(None);
                }
            }
            PaneCmd::Input { id, data } => match self.client(id) {
                Some(client) if client.control => {
                    client.queue.push_msg(&error(ERR_CONTROL_CLIENT, None));
                }
                Some(_) => self.input.extend_from_slice(&data),
                None => {}
            },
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
                self.apply_size(None);
            }
            PaneCmd::Scrollback {
                id,
                request,
                start,
                count,
            } => {
                let Some(client) = self.client(id) else {
                    return;
                };
                let lines = self.grid.scrollback(usize_of(start), usize_of(count));
                if let Ok(parts) = split_scrollback(request, self.facts.pane, lines) {
                    for part in &parts {
                        client.queue.push_msg(part);
                    }
                }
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
            // The loop of the task handles the close.
            PaneCmd::Close { done } => {
                let _ = done.send(());
            }
        }
    }

    /// Find one client by ID.
    fn client(&self, id: u32) -> Option<&ClientSlot> {
        self.clients.iter().find(|client| client.id == id)
    }

    /// Apply the size rule.
    ///
    /// The most recently attached interactive client with a size sets the
    /// size of the pane. A change reaches the pty and the grid. Every
    /// client but `skip` then gets `resized` and a snapshot.
    fn apply_size(&mut self, skip: Option<u32>) {
        let wanted = self
            .clients
            .iter()
            .filter(|client| !client.control)
            .filter_map(|client| client.size.map(|size| (client.order, size)))
            .max_by_key(|(order, _)| *order)
            .map(|(_, size)| size);
        let Some((cols, rows)) = wanted else {
            return;
        };
        if (cols, rows) == self.io.size() || self.io.resize(cols, rows).is_err() {
            return;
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
            .filter(|client| !client.paused && Some(client.id) != skip)
            .map(|client| Arc::clone(&client.queue))
            .collect();
        for queue in queues {
            queue.push_msg(&resized);
            self.send_snapshot(&queue);
        }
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
            for part in &parts {
                queue.push_msg(part);
            }
        }
    }

    /// Tell every client that the holder closed the pty, and close the
    /// queues.
    fn close_clients(&mut self) {
        let exit = SessionMsg::SessionExit {
            session: self.facts.session.clone(),
            reason: super::REASON_STOPPED.to_string(),
        };
        for client in self.clients.drain(..) {
            client.queue.push_msg(&exit);
            client.queue.close();
        }
    }

    /// Tell every client how the shell ended, and close the queues.
    fn end_clients(&mut self, end: PaneEnd) {
        let (code, signal) = match end {
            PaneEnd::Code(code) => (Some(code), None),
            PaneEnd::Signal(signal) => (None, Some(signal)),
            PaneEnd::Closed => (None, None),
        };
        let pane_exit = SessionMsg::PaneExit {
            pane: self.facts.pane,
            code,
            signal,
        };
        let reason = if end == PaneEnd::Closed {
            super::REASON_STOPPED
        } else {
            super::REASON_SHELL_EXIT
        };
        let exit = SessionMsg::SessionExit {
            session: self.facts.session.clone(),
            reason: reason.to_string(),
        };
        for client in self.clients.drain(..) {
            if end != PaneEnd::Closed {
                client.queue.push_msg(&pane_exit);
            }
            client.queue.push_msg(&exit);
            client.queue.close();
        }
    }
}

/// Encode one message for the queues.
fn encode(msg: &SessionMsg) -> Option<Arc<[u8]>> {
    session_msg::encode(msg).ok().map(Arc::from)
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
    /// shell sees one SIGWINCH.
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
        // of the typed line never holds it.
        type_text(&pane, "echo winch=$n first-$((6*7))\n").await;
        let seen = read_until(&pane, "first-42").await;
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
}
