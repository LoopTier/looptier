//! The pty harness: a test that owns both ends of a pty as the terminal
//! of `lptr`.
//!
//! The harness runs one `lptr` command with the slave end of a pty as its
//! standard input, output, and error, and as its controlling terminal.
//! It reads the master end and feeds every byte into a pane grid. The
//! screen of that grid is the screen that a person would see. The keys of
//! the test go into the master end. A test can also give the keys a
//! second pty of their own, and hang that pty up. A test can also give
//! the command one pty that is not its controlling terminal, and hang that
//! pty up. Last, a test can give the pty to the error output alone.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use lptr_grid::testing::State;
use lptr_grid::{Cursor, CursorStyle, PaneGrid, mode};

/// The bound of one wait of the harness.
#[allow(dead_code)]
pub const PTY_BOUND: Duration = Duration::from_secs(20);

/// The longest wait of the reader thread for output, in microseconds.
///
/// The thread checks its stop flag after each wait.
const READ_WAIT_US: libc::suseconds_t = 20_000;

/// The ptys of one command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// One pty for the three streams. It is the controlling terminal.
    Controlling,
    /// The keys on a pty of their own. The pty of the output and the
    /// error is the controlling terminal.
    OwnInput,
    /// One pty for the three streams. The command has no controlling
    /// terminal.
    NoControl,
    /// The pty for the error output alone. It is the controlling
    /// terminal. The input is empty, and the output goes to a pipe.
    ErrorOnly,
}

/// One `lptr` command on a pty.
#[allow(dead_code)]
pub struct PtyClient {
    /// The master end: the keys go in, the screen comes out. A hangup
    /// closes it.
    master: Option<File>,
    /// The slave end, kept open for the terminal settings.
    slave: OwnedFd,
    /// The master end of the key pty, when the keys have a pty of their
    /// own. The keys then go in here.
    input: Option<File>,
    /// The command.
    child: Option<Child>,
    /// The facts of the command for the fixture log, until its stop line.
    tracked: Option<super::fixture_log::Tracked>,
    /// The bytes that the reader thread took from the master end, with
    /// the time at which each chunk came.
    bytes: mpsc::Receiver<(Instant, Vec<u8>)>,
    /// The stop flag of the reader thread.
    reader_stop: Arc<AtomicBool>,
    /// The hold flag of the reader thread. While it is set, the thread
    /// reads nothing, as a terminal that stalls.
    reader_hold: Arc<AtomicBool>,
    /// The time of the last chunk.
    last_chunk: Option<Instant>,
    /// The longest time between two chunks since the last reset.
    longest_gap: Duration,
    /// The reader thread. It holds its own copy of the master end.
    reader: Option<JoinHandle<()>>,
    /// The screen of the terminal.
    screen: PaneGrid,
    /// Every byte of the output.
    raw: Vec<u8>,
    /// The bells of the output.
    bells: u32,
}

/// The settings of a terminal that a test compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub struct Modes {
    /// The input flags.
    pub input: u64,
    /// The output flags.
    pub output: u64,
    /// The control flags.
    pub control: u64,
    /// The local flags.
    pub local: u64,
}

#[allow(dead_code)]
impl PtyClient {
    /// Start `lptr` with arguments on a new pty of a size.
    ///
    /// `data_dir` is the data directory of the command. `env` adds
    /// variables. The locale is C, and no detach key variable passes
    /// unless `env` names one.
    pub fn spawn(
        data_dir: &Path,
        args: &[&str],
        env: &[(&str, &str)],
        cols: u16,
        rows: u16,
    ) -> Self {
        Self::spawn_inner(data_dir, args, env, (cols, rows), Layout::Controlling)
    }

    /// Start another program with arguments on a new pty of a size.
    ///
    /// The program gets the pty as its controlling terminal and its three
    /// streams, as [`PtyClient::spawn`] gives it to `lptr`. The fake agent
    /// fixture runs its scripts this way.
    pub fn spawn_program(
        program: &Path,
        args: &[&str],
        env: &[(&str, &str)],
        cols: u16,
        rows: u16,
    ) -> Self {
        Self::spawn_with(
            program,
            program,
            args,
            env,
            (cols, rows),
            Layout::Controlling,
        )
    }

    /// Start `lptr` as [`PtyClient::spawn`] does, with the keys on a pty
    /// of their own.
    ///
    /// The standard input is the slave end of a second pty. The standard
    /// output and error stay on the pty of the screen, which also stays
    /// the controlling terminal. The keys of the test go into the second
    /// pty. [`PtyClient::hang_up_input`] closes its master end.
    pub fn spawn_with_input_pty(
        data_dir: &Path,
        args: &[&str],
        env: &[(&str, &str)],
        cols: u16,
        rows: u16,
    ) -> Self {
        Self::spawn_inner(data_dir, args, env, (cols, rows), Layout::OwnInput)
    }

    /// Start `lptr` as [`PtyClient::spawn`] does, on a pty that is not its
    /// controlling terminal.
    ///
    /// The standard input, output, and error share the one pty. The
    /// command starts a session of its own and takes no controlling
    /// terminal. [`PtyClient::hang_up`] closes every master end of the pty
    /// in this process. The kernel then hangs the pty up, and no SIGHUP
    /// comes.
    pub fn spawn_without_control(
        data_dir: &Path,
        args: &[&str],
        env: &[(&str, &str)],
        cols: u16,
        rows: u16,
    ) -> Self {
        Self::spawn_inner(data_dir, args, env, (cols, rows), Layout::NoControl)
    }

    /// Start `lptr` as [`PtyClient::spawn`] does, with the pty for the
    /// error output alone.
    ///
    /// The standard input is empty. The standard output goes to a pipe,
    /// which [`PtyClient::take_stdout`] gives to the test. The pty of
    /// the error output is the controlling terminal.
    pub fn spawn_error_only(
        data_dir: &Path,
        args: &[&str],
        env: &[(&str, &str)],
        cols: u16,
        rows: u16,
    ) -> Self {
        Self::spawn_inner(data_dir, args, env, (cols, rows), Layout::ErrorOnly)
    }

    /// Take the pipe of the standard output, when the command has one.
    ///
    /// The test must read the pipe while the command runs. A full pipe
    /// otherwise stops the command.
    pub fn take_stdout(&mut self) -> Option<std::process::ChildStdout> {
        self.child.as_mut().and_then(|child| child.stdout.take())
    }

    /// Start `lptr` on a new pty in one layout.
    fn spawn_inner(
        data_dir: &Path,
        args: &[&str],
        env: &[(&str, &str)],
        size: (u16, u16),
        layout: Layout,
    ) -> Self {
        let lptr = assert_cmd::cargo::cargo_bin("lptr");
        Self::spawn_with(&lptr, data_dir, args, env, size, layout)
    }

    /// Start one program on a new pty in one layout.
    fn spawn_with(
        program: &Path,
        data_dir: &Path,
        args: &[&str],
        env: &[(&str, &str)],
        (cols, rows): (u16, u16),
        layout: Layout,
    ) -> Self {
        let (master, slave) = open_pty(Some((cols, rows)));
        let input = (layout == Layout::OwnInput).then(|| open_pty(None));
        let control = layout != Layout::NoControl;
        let stdio = || Stdio::from(slave.try_clone().expect("the slave end must copy"));
        let error_only = layout == Layout::ErrorOnly;
        let stdin = match &input {
            Some((_, input_slave)) => Stdio::from(
                input_slave
                    .try_clone()
                    .expect("the slave end of the key pty must copy"),
            ),
            None if error_only => Stdio::null(),
            None => stdio(),
        };
        let stdout = if error_only { Stdio::piped() } else { stdio() };
        // The descriptor of the pty that becomes the controlling
        // terminal.
        let terminal_fd: libc::c_int = if error_only { 2 } else { 1 };
        let mut command = Command::new(program);
        command
            .args(args)
            .env("LPTR_DATA_DIR", data_dir)
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env("TERM", "xterm-256color")
            .env_remove("LPTR_DETACH_KEYS")
            // A client writes log lines to stderr under `RUST_LOG`. A
            // case sets the variable itself.
            .env_remove("RUST_LOG")
            .stdin(stdin)
            .stdout(stdout)
            .stderr(stdio());
        for (key, value) in env {
            command.env(key, value);
        }
        // SAFETY: the hook runs in the child between the fork and the
        // exec. `setsid` and `ioctl` are async-signal-safe, and the hook
        // allocates nothing. `terminal_fd` is the pty of the screen, so
        // that pty becomes the controlling terminal. Without the
        // control, the new session has no controlling terminal.
        unsafe {
            command.pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if control && libc::ioctl(terminal_fd, libc::TIOCSCTTY as _, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().expect("the lptr binary must start");
        let tracked = super::fixture_log::Tracked::child(&command, &child);
        tracked.log_start();
        // The command holds its own copy of the slave end of the key pty.
        let input = input.map(|(input_master, _)| File::from(input_master));
        let master = File::from(master);
        let reader = master.try_clone().expect("the master end must copy");
        assert!(
            usize::try_from(reader.as_raw_fd()).is_ok_and(|fd| fd < libc::FD_SETSIZE),
            "the master end must fit a select set"
        );
        let (bytes_tx, bytes) = mpsc::channel();
        let reader_stop = Arc::new(AtomicBool::new(false));
        let reader_hold = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&reader_stop);
        let hold = Arc::clone(&reader_hold);
        let reader = std::thread::spawn(move || read_master(reader, &stop, &hold, &bytes_tx));
        Self {
            master: Some(master),
            slave,
            input,
            child: Some(child),
            tracked: Some(tracked),
            bytes,
            reader_stop,
            reader_hold,
            last_chunk: None,
            longest_gap: Duration::ZERO,
            reader: Some(reader),
            screen: PaneGrid::new(cols, rows, 1000),
            raw: Vec::new(),
            bells: 0,
        }
    }

    /// The settings of a pty before any command ran on it.
    pub fn modes_of_new_pty() -> Modes {
        let (_master, slave) = open_pty(None);
        modes_of(slave.as_raw_fd())
    }

    /// The settings of the terminal now.
    ///
    /// macOS reads them through the master end. The exit of the command
    /// there revokes every descriptor of its controlling terminal, also the
    /// slave end of this harness. The master end of macOS shows the
    /// settings of the pty. Linux reads them through the slave end: the
    /// master end of Linux has settings of its own.
    pub fn modes(&self) -> Modes {
        #[cfg(target_os = "macos")]
        let fd = self
            .master
            .as_ref()
            .expect("the master end must be open")
            .as_raw_fd();
        #[cfg(not(target_os = "macos"))]
        let fd = self.slave.as_raw_fd();
        modes_of(fd)
    }

    /// Type bytes into the terminal.
    pub fn type_bytes(&mut self, bytes: &[u8]) {
        let keys = self
            .input
            .as_mut()
            .or(self.master.as_mut())
            .expect("the pty of the keys must be open");
        keys.write_all(bytes).expect("the keys must go in");
        keys.flush().expect("the keys must go in");
    }

    /// Hang up the key pty of [`PtyClient::spawn_with_input_pty`].
    ///
    /// The call closes the master end of that pty, and the kernel hangs
    /// the pty up. The command then reads the end of its input. The pty is
    /// no controlling terminal, so no SIGHUP comes.
    pub fn hang_up_input(&mut self) {
        let input = self
            .input
            .take()
            .expect("the keys must have a pty of their own");
        drop(input);
    }

    /// Hang up the pty of the screen.
    ///
    /// The call stops the reader thread and closes the master end. With no
    /// typing in the background, no other master end of the pty exists.
    /// The kernel then hangs the pty up. The output that came before stays
    /// on the screen. In the layout of
    /// [`PtyClient::spawn_without_control`], the pty is no controlling
    /// terminal, so no SIGHUP comes.
    pub fn hang_up(&mut self) {
        self.stop_reader();
        let master = self.master.take().expect("the pty must be open");
        drop(master);
    }

    /// Stop the reader thread and wait for its end.
    ///
    /// Its copy of the master end closes then.
    fn stop_reader(&mut self) {
        self.reader_stop.store(true, Ordering::Relaxed);
        if let Some(reader) = self.reader.take() {
            reader.join().expect("the reader thread must end");
        }
    }

    /// Type bytes into the terminal on a thread of their own.
    ///
    /// The write waits while the command reads nothing, and the test goes
    /// on meanwhile. The channel gives the time at which the last byte went
    /// in. A write that fails sends nothing.
    pub fn type_in_background(&self, bytes: Vec<u8>) -> mpsc::Receiver<Instant> {
        let keys = self
            .input
            .as_ref()
            .or(self.master.as_ref())
            .expect("the pty of the keys must be open");
        let mut master = keys.try_clone().expect("the master end must copy");
        let (done_tx, done) = mpsc::channel();
        std::thread::spawn(move || {
            if master.write_all(&bytes).is_ok() && master.flush().is_ok() {
                let _ = done_tx.send(Instant::now());
            }
        });
        done
    }

    /// Feed every byte that came so far into the screen.
    pub fn pump(&mut self) {
        while let Ok((at, chunk)) = self.bytes.try_recv() {
            self.take(at, &chunk);
        }
    }

    /// Set the size of the terminal, as a person who resizes a window.
    ///
    /// The kernel sends SIGWINCH to the foreground process group of the
    /// pty. The screen of the harness takes the new size too.
    pub fn resize(&mut self, cols: u16, rows: u16) {
        self.pump();
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `size` is a live local of the shape that TIOCSWINSZ
        // reads. The descriptor is the open slave end of the pty.
        let answer = unsafe { libc::ioctl(self.slave.as_raw_fd(), libc::TIOCSWINSZ as _, &size) };
        assert_eq!(answer, 0, "the pty must take the size");
        self.screen.resize(cols, rows);
    }

    /// Stop or resume the reads of the screen, as a terminal that stalls.
    ///
    /// While the reads stop, the pty fills, and a write of the command
    /// waits. Nothing is lost: the bytes wait in the pty.
    pub fn hold_reads(&self, held: bool) {
        self.reader_hold.store(held, Ordering::Relaxed);
    }

    /// Start a new measure of the longest time between two chunks.
    pub fn reset_gap(&mut self) {
        self.pump();
        self.last_chunk = None;
        self.longest_gap = Duration::ZERO;
    }

    /// The longest time between two chunks of the output since the last
    /// [`PtyClient::reset_gap`].
    pub fn longest_gap(&mut self) -> Duration {
        self.pump();
        self.longest_gap
    }

    /// Feed one chunk of the output into the screen.
    fn take(&mut self, at: Instant, chunk: &[u8]) {
        if let Some(last) = self.last_chunk {
            self.longest_gap = self.longest_gap.max(at.saturating_duration_since(last));
        }
        self.last_chunk = Some(at);
        let replies = self.screen.feed(chunk);
        self.bells = self.bells.saturating_add(replies.bells());
        self.raw.extend_from_slice(chunk);
    }

    /// The cursor of the screen now.
    pub fn screen_cursor(&mut self) -> Cursor {
        self.pump();
        self.screen.cursor()
    }

    /// Report whether the screen shows its cursor now.
    pub fn cursor_visible(&mut self) -> bool {
        self.pump();
        self.screen.modes() & mode::CURSOR_VISIBLE != 0
    }

    /// The mode bits of the screen now.
    pub fn screen_modes(&mut self) -> u32 {
        self.pump();
        self.screen.modes()
    }

    /// The cursor style of the screen now.
    pub fn cursor_style(&mut self) -> CursorStyle {
        self.pump();
        self.screen.cursor_style()
    }

    /// The number of bells that the output held so far.
    pub fn bells(&mut self) -> u32 {
        self.pump();
        self.bells
    }

    /// The state of the screen now.
    pub fn state(&mut self) -> State {
        self.pump();
        self.screen.state()
    }

    /// The text of every row of the screen, one row per line.
    pub fn screen_text(&mut self) -> String {
        let state = self.state();
        (0..state.rows)
            .map(|row| state.text(row))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// The text of every row of the screen, joined without breaks.
    pub fn joined_text(&mut self) -> String {
        let state = self.state();
        (0..state.rows).map(|row| state.text(row)).collect()
    }

    /// Every byte of the output as text.
    pub fn raw_text(&mut self) -> String {
        self.pump();
        String::from_utf8_lossy(&self.raw).into_owned()
    }

    /// Wait until the screen meets a test, with a bound.
    pub fn wait_screen(&mut self, bound: Duration, mut test: impl FnMut(&State) -> bool) -> bool {
        let deadline = Instant::now() + bound;
        loop {
            let state = self.state();
            if test(&state) {
                return true;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            if let Ok((at, chunk)) = self.bytes.recv_timeout(left.min(Duration::from_millis(20))) {
                self.take(at, &chunk);
            }
        }
    }

    /// Wait until the screen holds a text, with a bound.
    pub fn wait_text(&mut self, text: &str, bound: Duration) -> bool {
        self.wait_screen(bound, |state| {
            (0..state.rows).any(|row| state.text(row).contains(text))
        })
    }

    /// Report whether the command still runs.
    pub fn running(&mut self) -> bool {
        match self.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(None)),
            None => false,
        }
    }

    /// The process ID of the command.
    pub fn pid(&self) -> i32 {
        self.child
            .as_ref()
            .and_then(|child| i32::try_from(child.id()).ok())
            .unwrap_or(0)
    }

    /// Wait for the end of the command, with a bound.
    pub fn wait_exit(&mut self, bound: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + bound;
        loop {
            self.pump();
            let child = self.child.as_mut()?;
            if let Ok(Some(status)) = child.try_wait() {
                self.child = None;
                if let Some(tracked) = self.tracked.take() {
                    tracked.log_stop(super::fixture_log::End::of(status));
                }
                // The last output of the command is on its way.
                std::thread::sleep(Duration::from_millis(100));
                self.pump();
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The raw descriptor of the master end, or -1 after a hangup.
    pub fn master_fd(&self) -> i32 {
        self.master.as_ref().map_or(-1, AsRawFd::as_raw_fd)
    }
}

impl Drop for PtyClient {
    fn drop(&mut self) {
        self.reader_stop.store(true, Ordering::Relaxed);
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let end = super::fixture_log::End::of_wait(child.wait());
            if let Some(tracked) = self.tracked.take() {
                tracked.log_stop(end);
            }
        }
    }
}

/// Read the master end until its end or until the stop flag is set.
///
/// Each wait for output lasts at most [`READ_WAIT_US`], so the thread
/// sees the flag in time. While the hold flag is set, the thread reads
/// nothing. Each chunk goes out with the time at which it came. The wait uses `select`: on macOS, `poll` does
/// not support a terminal device. The end of the thread closes its copy
/// of the master end. The caller checked that the descriptor is below
/// `FD_SETSIZE`.
fn read_master(
    mut master: File,
    stop: &AtomicBool,
    hold: &AtomicBool,
    bytes: &mpsc::Sender<(Instant, Vec<u8>)>,
) {
    let fd = master.as_raw_fd();
    let mut buf = [0u8; 8192];
    while !stop.load(Ordering::Relaxed) {
        if hold.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(10));
            continue;
        }
        // SAFETY: `fd_set` holds plain numbers. A zeroed value of that
        // shape is valid.
        let mut ready: libc::fd_set = unsafe { std::mem::zeroed() };
        // SAFETY: `ready` is a live local of the shape that the two
        // functions change, and `fd` is below `FD_SETSIZE`.
        unsafe {
            libc::FD_ZERO(&mut ready);
            libc::FD_SET(fd, &mut ready);
        }
        let mut wait = libc::timeval {
            tv_sec: 0,
            tv_usec: READ_WAIT_US,
        };
        // SAFETY: `ready` and `wait` are live locals of the shapes that
        // `select` reads and writes. Null sets are allowed.
        let answer = unsafe {
            libc::select(
                fd + 1,
                &mut ready,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut wait,
            )
        };
        if answer == 0 {
            continue;
        }
        if answer == -1 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        match master.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(read) => {
                if bytes.send((Instant::now(), buf[..read].to_vec())).is_err() {
                    return;
                }
            }
        }
    }
}

/// Open a new pty and return its master and slave ends.
///
/// `size` is the number of columns and rows. Without it the pty gets the
/// size of the system default. Both ends close at an exec. A command gets
/// the slave end through its standard streams alone. Only this process
/// thus holds the master end, and its close hangs the pty up.
fn open_pty(size: Option<(u16, u16)>) -> (OwnedFd, OwnedFd) {
    let mut master_fd: libc::c_int = -1;
    let mut slave_fd: libc::c_int = -1;
    let mut size = size.map(|(cols, rows)| libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    });
    let size_ptr = size
        .as_mut()
        .map_or(std::ptr::null_mut(), std::ptr::from_mut);
    // SAFETY: the two numbers and the size are live locals of the shapes
    // that `openpty` writes and reads. Null names and a null size are
    // allowed.
    let answer = unsafe {
        libc::openpty(
            &mut master_fd,
            &mut slave_fd,
            std::ptr::null_mut(),
            std::ptr::null_mut::<libc::termios>(),
            size_ptr,
        )
    };
    assert_eq!(answer, 0, "the pty must open");
    // SAFETY: `openpty` succeeded, so both numbers name open descriptors
    // that nothing else owns.
    let (master, slave) = unsafe {
        (
            OwnedFd::from_raw_fd(master_fd),
            OwnedFd::from_raw_fd(slave_fd),
        )
    };
    for fd in [&master, &slave] {
        // SAFETY: `fcntl` takes a number and two flags and touches no
        // memory. The number names an open descriptor of this value.
        let answer = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
        assert_ne!(answer, -1, "the pty must stay in this process");
    }
    (master, slave)
}

/// Read the settings of a terminal through one open descriptor.
fn modes_of(fd: libc::c_int) -> Modes {
    // SAFETY: `termios` holds plain numbers and arrays. A zeroed value of
    // that shape is valid, and `tcgetattr` writes every field.
    let mut settings: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `settings` is a live local of the shape that `tcgetattr`
    // writes. The caller names an open descriptor of this process.
    let answer = unsafe { libc::tcgetattr(fd, &mut settings) };
    assert_eq!(answer, 0, "the settings must read");
    Modes {
        input: flag_bits(settings.c_iflag),
        output: flag_bits(settings.c_oflag),
        control: flag_bits(settings.c_cflag),
        local: flag_bits(settings.c_lflag),
    }
}

/// Widen one flag word of the terminal settings to 64 bits.
///
/// `tcflag_t` is 32 bits wide on Linux and 64 bits wide on Apple
/// targets. A cast covers both widths; `u64::from` is an identity on
/// the wide form and clippy rejects it there.
#[allow(
    clippy::unnecessary_cast,
    reason = "the width of `tcflag_t` differs by target"
)]
fn flag_bits(flag: libc::tcflag_t) -> u64 {
    flag as u64
}
