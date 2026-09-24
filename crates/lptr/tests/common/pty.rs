//! The pty harness: a test that owns both ends of a pty as the terminal
//! of `lptr`.
//!
//! The harness runs one `lptr` command with the slave end of a pty as its
//! standard input, output, and error, and as its controlling terminal.
//! It reads the master end and feeds every byte into a pane grid. The
//! screen of that grid is the screen that a person would see. The keys of
//! the test go into the master end. A test can also give the keys a
//! second pty of their own, and hang that pty up.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use lptr_grid::testing::State;
use lptr_grid::{Cursor, CursorStyle, PaneGrid, mode};

/// The bound of one wait of the harness.
#[allow(dead_code)]
pub const PTY_BOUND: Duration = Duration::from_secs(20);

/// One `lptr` command on a pty.
#[allow(dead_code)]
pub struct PtyClient {
    /// The master end: the keys go in, the screen comes out.
    master: File,
    /// The slave end, kept open for the terminal settings.
    slave: OwnedFd,
    /// The master end of the key pty, when the keys have a pty of their
    /// own. The keys then go in here.
    input: Option<File>,
    /// The command.
    child: Option<Child>,
    /// The bytes that the reader thread took from the master end.
    bytes: mpsc::Receiver<Vec<u8>>,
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
        Self::spawn_inner(data_dir, args, env, (cols, rows), false)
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
        Self::spawn_inner(data_dir, args, env, (cols, rows), true)
    }

    /// Start `lptr` on a new pty, with or without a key pty of its own.
    fn spawn_inner(
        data_dir: &Path,
        args: &[&str],
        env: &[(&str, &str)],
        (cols, rows): (u16, u16),
        own_input: bool,
    ) -> Self {
        let (master, slave) = open_pty(Some((cols, rows)));
        // Only this process may hold the master end of the key pty. Its
        // close then hangs the pty up.
        let input = own_input.then(|| {
            let (input_master, input_slave) = open_pty(None);
            // SAFETY: `fcntl` takes a number and two flags and touches no
            // memory. The number names an open descriptor of this value.
            let answer =
                unsafe { libc::fcntl(input_master.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
            assert_ne!(answer, -1, "the key pty must stay in this process");
            (input_master, input_slave)
        });
        let stdio = || Stdio::from(slave.try_clone().expect("the slave end must copy"));
        let stdin = match &input {
            Some((_, input_slave)) => Stdio::from(
                input_slave
                    .try_clone()
                    .expect("the slave end of the key pty must copy"),
            ),
            None => stdio(),
        };
        let mut command = Command::new(assert_cmd::cargo::cargo_bin("lptr"));
        command
            .args(args)
            .env("LPTR_DATA_DIR", data_dir)
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env("TERM", "xterm-256color")
            .env_remove("LPTR_DETACH_KEYS")
            .stdin(stdin)
            .stdout(stdio())
            .stderr(stdio());
        for (key, value) in env {
            command.env(key, value);
        }
        // SAFETY: the hook runs in the child between the fork and the
        // exec. `setsid` and `ioctl` are async-signal-safe, and the hook
        // allocates nothing. The standard output is the pty of the
        // screen, so that pty becomes the controlling terminal.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(1, libc::TIOCSCTTY as _, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().expect("the lptr binary must start");
        // The command holds its own copy of the slave end of the key pty.
        let input = input.map(|(input_master, _)| File::from(input_master));
        let master = File::from(master);
        let mut reader = master.try_clone().expect("the master end must copy");
        let (bytes_tx, bytes) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => return,
                    Ok(read) => {
                        if bytes_tx.send(buf[..read].to_vec()).is_err() {
                            return;
                        }
                    }
                }
            }
        });
        Self {
            master,
            slave,
            input,
            child: Some(child),
            bytes,
            screen: PaneGrid::new(cols, rows, 1000),
            raw: Vec::new(),
            bells: 0,
        }
    }

    /// The settings of a pty before any command ran on it.
    pub fn modes_of_new_pty() -> Modes {
        let (_master, slave) = open_pty(None);
        modes_of(&slave)
    }

    /// The settings of the terminal now.
    pub fn modes(&self) -> Modes {
        modes_of(&self.slave)
    }

    /// Type bytes into the terminal.
    pub fn type_bytes(&mut self, bytes: &[u8]) {
        let keys = self.input.as_mut().unwrap_or(&mut self.master);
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

    /// Type bytes into the terminal on a thread of their own.
    ///
    /// The write waits while the command reads nothing, and the test goes
    /// on meanwhile. The channel gives the time at which the last byte went
    /// in. A write that fails sends nothing.
    pub fn type_in_background(&self, bytes: Vec<u8>) -> mpsc::Receiver<Instant> {
        let keys = self.input.as_ref().unwrap_or(&self.master);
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
        while let Ok(chunk) = self.bytes.try_recv() {
            self.take(&chunk);
        }
    }

    /// Feed one chunk of the output into the screen.
    fn take(&mut self, chunk: &[u8]) {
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
            if let Ok(chunk) = self.bytes.recv_timeout(left.min(Duration::from_millis(20))) {
                self.take(&chunk);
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

    /// The raw descriptor of the master end.
    pub fn master_fd(&self) -> i32 {
        self.master.as_raw_fd()
    }
}

impl Drop for PtyClient {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Open a new pty and return its master and slave ends.
///
/// `size` is the number of columns and rows. Without it the pty gets the
/// size of the system default.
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
    unsafe {
        (
            OwnedFd::from_raw_fd(master_fd),
            OwnedFd::from_raw_fd(slave_fd),
        )
    }
}

/// Read the settings of a terminal.
fn modes_of(fd: &OwnedFd) -> Modes {
    // SAFETY: `termios` holds plain numbers and arrays. A zeroed value of
    // that shape is valid, and `tcgetattr` writes every field.
    let mut settings: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `settings` is a live local of the shape that `tcgetattr`
    // writes.
    let answer = unsafe { libc::tcgetattr(fd.as_raw_fd(), &mut settings) };
    assert_eq!(answer, 0, "the settings must read");
    Modes {
        input: u64::from(settings.c_iflag),
        output: u64::from(settings.c_oflag),
        control: u64::from(settings.c_cflag),
        local: u64::from(settings.c_lflag),
    }
}
