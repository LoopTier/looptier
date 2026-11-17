//! The pty and the shell of one pane.
//!
//! The holder opens a new pty for each pane. The shell runs in a child
//! that leads a new session, with the pty as its controlling terminal and
//! as its standard input and outputs. The child marks the input of the
//! pty as UTF-8 and sets the default action of each signal, as tmux does.
//! The command is `<shell> -l`. The child keeps the environment of the
//! holder, plus `TERM` and `COLORTERM`. No service manager takes part.
//!
//! The start form of an Agent session runs `<shell> -l -c <joined>`.
//! `<joined>` is `exec` and each word of the program in single quotes, so
//! the shell replaces itself with the program. The profile of the user
//! thus sets the search path and the keys of the provider first. The
//! variables of the program apply after `TERM` and `COLORTERM`.
//!
//! Every check runs before any process starts: the start directory, the
//! shell, then the pty. A failure maps to one error code of the session
//! protocol.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::process::Stdio;

use crate::session_msg::{
    ERR_PTY_UNAVAILABLE, ERR_RESOURCE_EXHAUSTED, ERR_SHELL_INVALID, PaneProgram, SizeTooLarge,
};
use crate::spawn::{CwdError, DescriptorSweep, reset_signals};

/// The terminal type of every pane.
pub const PANE_TERM: &str = "xterm-256color";

/// The color depth that every pane announces.
pub const PANE_COLORTERM: &str = "truecolor";

/// The number of columns of a pane without a client size.
pub const DEFAULT_COLS: u16 = 80;

/// The number of rows of a pane without a client size.
pub const DEFAULT_ROWS: u16 = 24;

/// Why a pane did not start.
#[derive(Debug, thiserror::Error)]
pub enum StartError {
    /// The size is outside the limits of a pane.
    #[error(transparent)]
    Size(#[from] SizeTooLarge),

    /// The start directory does not serve the shell.
    #[error(transparent)]
    Cwd(#[from] CwdError),

    /// The shell does not exist or cannot run.
    #[error("the shell does not exist or cannot run")]
    ShellInvalid,

    /// The pty did not open.
    #[error("the pty did not open: {0}")]
    PtyUnavailable(#[source] io::Error),

    /// The system has no free process or descriptor for the pane.
    #[error("the system has no room for the pane: {0}")]
    ResourceExhausted(#[source] io::Error),
}

impl StartError {
    /// The error code of the session protocol.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Size(error) => error.code(),
            Self::Cwd(error) => error.code(),
            Self::ShellInvalid => ERR_SHELL_INVALID,
            Self::PtyUnavailable(_) => ERR_PTY_UNAVAILABLE,
            Self::ResourceExhausted(_) => ERR_RESOURCE_EXHAUSTED,
        }
    }
}

/// Check that a shell exists and that this user can run it.
///
/// The path names a file, and the holder user has the right to run it.
pub fn check_shell(shell: &Path) -> Result<(), StartError> {
    let Ok(entry) = std::fs::metadata(shell) else {
        return Err(StartError::ShellInvalid);
    };
    if !entry.is_file() {
        return Err(StartError::ShellInvalid);
    }
    let Ok(path) = std::ffi::CString::new(shell.as_os_str().as_encoded_bytes()) else {
        return Err(StartError::ShellInvalid);
    };
    // SAFETY: `path` is a valid string with a closing zero byte. `access`
    // reads it and touches no other memory.
    let answer = unsafe { libc::access(path.as_ptr(), libc::X_OK) };
    if answer != 0 {
        return Err(StartError::ShellInvalid);
    }
    Ok(())
}

/// The two ends of a new pty.
#[derive(Debug)]
pub(crate) struct Opened {
    /// The end of the holder. Reads and writes do not block.
    pub master: OwnedFd,
    /// The end of the shell.
    pub slave: OwnedFd,
}

/// Open a new pty with a first size.
///
/// Both ends close on exec, so no other child keeps them. A full
/// descriptor table gives [`StartError::ResourceExhausted`], and every
/// other failure gives [`StartError::PtyUnavailable`].
pub(crate) fn open_pty(cols: u16, rows: u16) -> Result<Opened, StartError> {
    #[cfg(test)]
    if let Some(errno) = tests::take_fault(tests::Step::OpenPty) {
        return Err(open_error(io::Error::from_raw_os_error(errno)));
    }
    let mut master: libc::c_int = -1;
    let mut slave: libc::c_int = -1;
    let mut size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: the two numbers and the size are live locals of the shapes
    // that `openpty` writes and reads. The name and the terminal settings
    // are null, which the call allows.
    let answer = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut::<libc::termios>(),
            // Linux reads the size through a constant pointer, and macOS
            // through a mutable one. A mutable raw pointer serves both.
            std::ptr::from_mut(&mut size),
        )
    };
    if answer != 0 {
        return Err(open_error(io::Error::last_os_error()));
    }
    // SAFETY: `openpty` succeeded, so both numbers name open descriptors
    // that nothing else owns.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    set_flag(&master, libc::F_GETFD, libc::F_SETFD, libc::FD_CLOEXEC).map_err(open_error)?;
    set_flag(&slave, libc::F_GETFD, libc::F_SETFD, libc::FD_CLOEXEC).map_err(open_error)?;
    set_flag(&master, libc::F_GETFL, libc::F_SETFL, libc::O_NONBLOCK).map_err(open_error)?;
    Ok(Opened { master, slave })
}

/// Start `<shell> -l` on the slave end of a pty.
///
/// The child calls `setsid` and makes the pty its controlling terminal.
/// It then marks the input of the pty as UTF-8. It sets the default action
/// of each signal and an empty signal mask, as tmux does. Its standard
/// input and outputs are the slave end. The call closes the slave end of
/// the holder after the start.
///
/// The start uses the `Command` of the runtime with a hook before the
/// exec. The standard library builds every argument before the fork. The
/// child then runs only calls that are safe after a fork. The command sets
/// no process group: `setsid` fails in a process that already leads a
/// group.
pub(crate) fn spawn_shell(
    shell: &Path,
    cwd: &Path,
    slave: OwnedFd,
) -> Result<tokio::process::Child, StartError> {
    let mut command = tokio::process::Command::new(shell);
    command.arg("-l");
    spawn_on_pty(command, cwd, slave)
}

/// Start a pane program through `<shell> -l -c` on the slave end of a
/// pty.
///
/// The command text is [`join_program`] of the path and the arguments.
/// The child has the rules of [`spawn_shell`]. They are the new session,
/// the controlling terminal, and the UTF-8 input. They are also the
/// signal reset and the descriptor sweep. Its environment is the one of the holder, `TERM`,
/// `COLORTERM`, and then the variables of the program in order. A later
/// variable of the same name wins.
pub(crate) fn spawn_program(
    shell: &Path,
    program: &PaneProgram,
    cwd: &Path,
    slave: OwnedFd,
) -> Result<tokio::process::Child, StartError> {
    let mut command = tokio::process::Command::new(shell);
    command
        .arg("-l")
        .arg("-c")
        .arg(join_program(&program.path, &program.args));
    let mut command = spawn_command_env(command);
    for (name, value) in &program.env {
        command.env(name, value);
    }
    spawn_prepared(command, cwd, slave)
}

/// Join the path and the arguments of a pane program for `sh -c`.
///
/// The text is `exec` and each word in single quotes. A `'` inside a
/// word becomes `'\''`: the quote ends, an escaped quote follows, and the
/// quote starts again. The shell thus reads each word as it is, with
/// spaces, quotes, and any other character. The `exec` makes the shell
/// replace itself with the program.
///
/// [`crate::spawn::join_words`] joins the words of an exec child with one
/// space and no quotes. That form is for a command line that the user
/// typed. This form is for the words of an Agent entry.
pub fn join_program(path: &str, args: &[String]) -> String {
    let mut text = String::from("exec");
    for word in std::iter::once(path).chain(args.iter().map(String::as_str)) {
        text.push_str(" '");
        text.push_str(&word.replace('\'', "'\\''"));
        text.push('\'');
    }
    text
}

/// Set the two pane variables on a command.
fn spawn_command_env(mut command: tokio::process::Command) -> tokio::process::Command {
    command
        .env("TERM", PANE_TERM)
        .env("COLORTERM", PANE_COLORTERM);
    command
}

/// Start a command of a pane on the slave end of a pty.
fn spawn_on_pty(
    command: tokio::process::Command,
    cwd: &Path,
    slave: OwnedFd,
) -> Result<tokio::process::Child, StartError> {
    spawn_prepared(spawn_command_env(command), cwd, slave)
}

/// Start a command of a pane whose environment is set.
///
/// See [`spawn_shell`] for the rules of the child.
fn spawn_prepared(
    mut command: tokio::process::Command,
    cwd: &Path,
    slave: OwnedFd,
) -> Result<tokio::process::Child, StartError> {
    #[cfg(test)]
    if let Some(errno) = tests::take_fault(tests::Step::Spawn) {
        return Err(spawn_error(io::Error::from_raw_os_error(errno)));
    }
    let sweep = DescriptorSweep::plan()
        .map_err(|error| StartError::ResourceExhausted(io::Error::other(error.to_string())))?;
    let stdin = slave.try_clone().map_err(spawn_error)?;
    let stdout = slave.try_clone().map_err(spawn_error)?;
    command
        .current_dir(cwd)
        .stdin(Stdio::from(stdin))
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(slave));
    // SAFETY: the hook runs in the child, between the fork and the exec.
    // The standard input of the child is the slave end at this point. The
    // hook calls `setsid`, `ioctl`, `tcgetattr`, and `tcsetattr`, which
    // POSIX names async-signal-safe. It then runs the signal reset and the
    // descriptor sweep, whose own contracts allow this place. It allocates
    // nothing and takes no lock.
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            set_utf8_input(0)?;
            reset_signals()?;
            sweep.run()
        });
    }
    // The command owns the three slave handles, and it drops them after
    // the start. The holder then keeps no slave end.
    let child = command.spawn().map_err(spawn_error)?;
    #[cfg(test)]
    tests::count_spawn();
    Ok(child)
}

/// Mark the input of a terminal as UTF-8, as tmux does for each pane.
///
/// With `IUTF8` set, the line discipline of the kernel erases a whole
/// UTF-8 character at a backspace in canonical mode. The child of a pane
/// calls this function after the fork, on its standard input. It calls
/// only `tcgetattr` and `tcsetattr`, which POSIX names async-signal-safe,
/// and it allocates nothing.
///
/// tmux sets the flag only where the system defines it (`spawn.c`). This
/// build sets it on Linux, Android, macOS, and iOS. On every other system
/// the function keeps the settings.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
fn set_utf8_input(fd: libc::c_int) -> io::Result<()> {
    let mut settings = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: `settings` is a live local of the shape that `tcgetattr`
    // writes. The call writes the whole value when it passes.
    if unsafe { libc::tcgetattr(fd, settings.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `tcgetattr` passed, so it wrote every field.
    let mut settings = unsafe { settings.assume_init() };
    settings.c_iflag |= libc::IUTF8;
    // SAFETY: `settings` is a live local of the shape that `tcsetattr`
    // reads.
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &settings) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Keep the settings of a terminal on every other system.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
fn set_utf8_input(_fd: libc::c_int) -> io::Result<()> {
    Ok(())
}

/// Set one flag of a descriptor.
fn set_flag(fd: &OwnedFd, get: libc::c_int, set: libc::c_int, flag: libc::c_int) -> io::Result<()> {
    // SAFETY: `fcntl` takes the number of a live descriptor and plain
    // numbers. It touches no memory of this process.
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), get) };
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: as above.
    if unsafe { libc::fcntl(fd.as_raw_fd(), set, flags | flag) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Make reads and writes of one descriptor return at once.
///
/// The flag belongs to the open file, so it holds for every copy of the
/// descriptor. An adopted master end gets it again after a restart.
pub(crate) fn set_nonblocking(fd: &OwnedFd) -> io::Result<()> {
    set_flag(fd, libc::F_GETFL, libc::F_SETFL, libc::O_NONBLOCK)
}

/// Map a failed pty open.
fn open_error(error: io::Error) -> StartError {
    match error.raw_os_error() {
        Some(libc::EMFILE) | Some(libc::ENFILE) => StartError::ResourceExhausted(error),
        _ => StartError::PtyUnavailable(error),
    }
}

/// Map a failed shell start.
///
/// A shell that the system cannot run is invalid. Every other failure is
/// a lack of processes, memory, or descriptors.
fn spawn_error(error: io::Error) -> StartError {
    match error.raw_os_error() {
        Some(libc::ENOENT) | Some(libc::EACCES) | Some(libc::ENOEXEC) | Some(libc::ENOTDIR)
        | Some(libc::ELOOP) => StartError::ShellInvalid,
        _ => StartError::ResourceExhausted(error),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;

    /// The step of a pane start that a test fails.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum Step {
        /// The open of the pty.
        OpenPty,
        /// The start of the shell.
        Spawn,
        /// The registration of the master end with the reactor.
        Register,
    }

    thread_local! {
        /// The next fault of this thread: the step and its error number.
        static FAULT: Cell<Option<(Step, i32)>> = const { Cell::new(None) };
        /// The number of shells that this thread started.
        static SPAWNS: Cell<usize> = const { Cell::new(0) };
    }

    /// Count one shell that this thread started.
    pub(crate) fn count_spawn() {
        SPAWNS.with(|spawns| spawns.set(spawns.get() + 1));
    }

    /// The number of shells that this thread started.
    pub(crate) fn spawn_count() -> usize {
        SPAWNS.with(Cell::get)
    }

    /// Fail the next run of one step on this thread.
    pub(crate) fn inject_fault(step: Step, errno: i32) {
        FAULT.with(|fault| fault.set(Some((step, errno))));
    }

    /// Take the fault of one step, when a test set it.
    pub(crate) fn take_fault(step: Step) -> Option<i32> {
        FAULT.with(|fault| match fault.get() {
            Some((wanted, errno)) if wanted == step => {
                fault.set(None);
                Some(errno)
            }
            _ => None,
        })
    }

    /// A failed pty open and a failed fork map to their codes, and no
    /// session and no registry entry remain.
    ///
    /// The test hook fails one step of the start. A pty that did not open
    /// gives `pty_unavailable`, a full descriptor table and a failed fork
    /// give `resource_exhausted`. After each failure the session table
    /// is empty, and a later start works.
    ///
    /// The Service fills its registry with the terminal sessions from the
    /// watch feed of the holder alone. The feed gives the list at its start,
    /// then `session_added` and `session_removed`. A feed runs through the
    /// whole case. It gets no event for a failed start. A new feed after the
    /// failures lists no session. The start without a fault gives one
    /// `session_added` with the ID of that session.
    ///
    /// Falsification: map every open failure to `PtyUnavailable` in
    /// `open_error`. The full-table case then gives the wrong code, and
    /// its assertion goes RED. Let `SessionTable::insert` announce
    /// nothing: the feed then gets no event for the start, and the wait
    /// for it goes RED. The feed thus sees every change of the table.
    #[tokio::test]
    async fn open_failure_maps_codes() {
        use crate::holder::pane::ClientQueue;
        use crate::session_msg::{SessionMsg, decode};
        use std::sync::Arc;
        use std::time::Duration;

        /// Take the next event of a feed, with a bound.
        async fn next(feed: &ClientQueue) -> Vec<u8> {
            tokio::time::timeout(Duration::from_secs(5), feed.next())
                .await
                .expect("an event must come")
                .expect("the feed must stay open")
                .to_vec()
        }

        let holder = crate::holder::Holder::for_tests();
        let feed = ClientQueue::new();
        holder
            .table()
            .watch(
                Arc::clone(&feed),
                crate::holder::socket::HOLDER_PROTOCOL.max,
            )
            .expect("the feed must start");
        let first = next(&feed).await;
        assert!(
            matches!(decode(&first), Ok(SessionMsg::Sessions { list, more: false, .. }) if list.is_empty()),
            "the list of the feed is empty"
        );
        let cases = [
            (Step::OpenPty, libc::ENXIO, ERR_PTY_UNAVAILABLE),
            (Step::OpenPty, libc::EMFILE, ERR_RESOURCE_EXHAUSTED),
            (Step::Spawn, libc::EAGAIN, ERR_RESOURCE_EXHAUSTED),
            (Step::Spawn, libc::ENOMEM, ERR_RESOURCE_EXHAUSTED),
        ];
        for (step, errno, code) in cases {
            inject_fault(step, errno);
            let error = holder
                .create_session(crate::holder::NewSession::for_tests(None))
                .expect_err("the start must fail");
            assert_eq!(error, code, "{step:?} with errno {errno}");
            assert_eq!(
                holder.session_count(),
                0,
                "no session may remain after {step:?}"
            );
            assert_eq!(feed.len(), 0, "the feed gets no event after {step:?}");
        }
        let fresh = ClientQueue::new();
        holder
            .table()
            .watch(
                Arc::clone(&fresh),
                crate::holder::socket::HOLDER_PROTOCOL.max,
            )
            .expect("the feed must start");
        let listed = next(&fresh).await;
        assert!(
            matches!(decode(&listed), Ok(SessionMsg::Sessions { list, more: false, .. }) if list.is_empty()),
            "a new feed lists no session after the failures"
        );

        // The hook is spent, so the next start works.
        let started = holder
            .create_session(crate::holder::NewSession::for_tests(None))
            .expect("a start without a fault must pass");
        assert_eq!(holder.session_count(), 1);
        assert_eq!(started.name, "0");
        let added = next(&feed).await;
        assert!(
            matches!(decode(&added), Ok(SessionMsg::SessionAdded { session }) if session.id == started.session),
            "the start gives session_added"
        );
        assert_eq!(feed.len(), 0, "the start gives one event only");
        holder.close_all().await;
        assert_eq!(holder.session_count(), 0);
    }
}
