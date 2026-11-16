//! The restart in place of the holder.
//!
//! Before the exec of a new binary, the holder runs the state check. The
//! check runs `<exe> --data-dir <abs> holder formats` as a child with the
//! bound [`STATE_CHECK_BOUND`]. The child prints one line:
//! `state <min>-<max> holder <min>-<max>` (see
//! [`formats_line`](crate::holder::state::formats_line)). The check passes
//! when the state range holds [`STATE_FORMAT`] and the holder range holds
//! [`RESTART_VERSION`]. A child that fails, prints another line, or passes
//! the bound fails the check with [`ERR_STATE_VERSION`].
//!
//! A binary of an earlier build has no `formats` command. Its parser exits
//! with code 2, so a downgrade fails the check.
//!
//! The module also holds the steps of the restart around the exec. The
//! state keeper is a child of one `fork(2)`: it writes the encoded document
//! into a pipe and exits. Between the fork and its exit it calls only
//! `write(2)` and `_exit(2)`, which signal-safety(7) lists. The new image
//! reads the pipe from its start. The kept descriptors lose close-on-exec,
//! and SIGTERM and SIGINT are blocked, right before `execve(2)`. A failed
//! `execve` returns here, and the undo sets the flags and the mask back.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::holder::socket::RESTART_VERSION;
use crate::holder::state::STATE_FORMAT;
use crate::session_msg::{ERR_RESTART_FAILED, ERR_STATE_VERSION};

/// The bound of the quiesce of a restart. In it the keys that wait reach
/// the pty, and each exec child parks its pipe readers.
pub const QUIESCE_BOUND: Duration = Duration::from_secs(5);

/// The time that the panes get for their drain after a connection did not
/// end within [`QUIESCE_BOUND`].
///
/// A pane whose keys drain answers within this time, and the restart gives
/// `restart_failed`. A pane whose program reads no keys does not, and the
/// restart gives `input_stalled`.
pub const STALL_PROBE: Duration = Duration::from_millis(200);

/// The phase of a [`Gate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// No restart runs. Every piece of work passes.
    Open,
    /// The quiesce of a restart started. A new one-shot request does not
    /// pass. The end of an exec child still passes.
    Closed,
    /// The quiesce waits for the export. No work passes.
    Sealed,
}

/// The state of a [`Gate`]: its phase and the work that passed it.
#[derive(Debug)]
struct GateState {
    /// The phase.
    phase: Phase,
    /// The number of passes that are not dropped.
    running: usize,
}

/// The gate of the work that must end before the export of a restart in
/// place.
///
/// Two kinds of work pass the gate. The first kind is a one-shot request
/// of a client, from its request to its answer. The second kind is a reap.
/// The end of an exec child is one, with its end record and its last
/// message. The reap of a stopped shell is one. Each pass of the reaper of
/// adopted processes is one too.
/// The quiesce closes the gate and waits until the passed work ended.
/// It then seals the gate and waits again. The table then changes no
/// more, and the export reads a still state. A restart that fails opens
/// the gate again, and the work that waited goes on.
#[derive(Debug)]
pub struct Gate {
    /// The phase and the count of the passes.
    state: tokio::sync::watch::Sender<GateState>,
}

/// One piece of work that passed a [`Gate`]. The drop ends it.
#[derive(Debug)]
pub struct GatePass(Arc<Gate>);

impl Drop for GatePass {
    fn drop(&mut self) {
        self.0.state.send_modify(|state| {
            state.running = state.running.saturating_sub(1);
        });
    }
}

impl Gate {
    /// Build an open gate.
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: tokio::sync::watch::channel(GateState {
                phase: Phase::Open,
                running: 0,
            })
            .0,
        })
    }

    /// Pass the gate when `allowed` holds for its phase.
    fn try_pass(self: &Arc<Self>, allowed: fn(Phase) -> bool) -> Option<GatePass> {
        let passed = self.state.send_if_modified(|state| {
            if allowed(state.phase) {
                state.running = state.running.saturating_add(1);
                true
            } else {
                false
            }
        });
        passed.then(|| GatePass(Arc::clone(self)))
    }

    /// Pass the gate when `allowed` holds for its phase. Wait until it
    /// holds.
    async fn pass(self: &Arc<Self>, allowed: fn(Phase) -> bool) -> GatePass {
        let mut seen = self.state.subscribe();
        loop {
            if let Some(pass) = self.try_pass(allowed) {
                return pass;
            }
            // The gate owns the sender, so the wait ends only at a change.
            let _ = seen.wait_for(|state| allowed(state.phase)).await;
        }
    }

    /// Pass a one-shot request through an open gate. During a quiesce
    /// the answer is nothing.
    pub fn try_request(self: &Arc<Self>) -> Option<GatePass> {
        self.try_pass(|phase| phase == Phase::Open)
    }

    /// Pass a piece of work through an open gate. Wait while a quiesce
    /// runs.
    pub async fn request(self: &Arc<Self>) -> GatePass {
        self.pass(|phase| phase == Phase::Open).await
    }

    /// Pass a reap: the end of an exec child, or the reap of a stopped
    /// shell. One pass of the reaper of adopted processes is a reap too.
    /// Wait while the gate is sealed.
    pub async fn child_end(self: &Arc<Self>) -> GatePass {
        self.pass(|phase| phase != Phase::Sealed).await
    }

    /// Close the gate to new one-shot requests.
    pub fn close(&self) {
        self.state.send_modify(|state| state.phase = Phase::Closed);
    }

    /// Seal the gate: no work passes.
    pub fn seal(&self) {
        self.state.send_modify(|state| state.phase = Phase::Sealed);
    }

    /// Open the gate after a restart that failed.
    pub fn open(&self) {
        self.state.send_modify(|state| state.phase = Phase::Open);
    }

    /// Wait until every pass is dropped.
    pub async fn idle(&self) {
        let mut seen = self.state.subscribe();
        let _ = seen.wait_for(|state| state.running == 0).await;
    }
}

/// Check that the new binary is a file that the holder user can run.
///
/// A path that names no file, a directory, or a file without the run
/// permission gives [`ERR_RESTART_FAILED`].
pub fn check_binary(exe: &Path) -> Result<(), &'static str> {
    let file = std::fs::metadata(exe).map_err(|_| ERR_RESTART_FAILED)?;
    if !file.is_file() {
        return Err(ERR_RESTART_FAILED);
    }
    let path = CString::new(exe.as_os_str().as_bytes()).map_err(|_| ERR_RESTART_FAILED)?;
    // SAFETY: `path` is a valid string with a closing zero byte. `access`
    // reads it and touches no other memory.
    if unsafe { libc::access(path.as_ptr(), libc::X_OK) } != 0 {
        return Err(ERR_RESTART_FAILED);
    }
    Ok(())
}

/// Set or clear close-on-exec on each descriptor.
///
/// The first failure stops the call. The caller sets every flag back on
/// its undo path.
pub fn set_cloexec(fds: &[RawFd], on: bool) -> io::Result<()> {
    for fd in fds {
        // SAFETY: `fcntl` takes plain numbers and touches no memory of this
        // process. A closed number gives an error.
        let flags = unsafe { libc::fcntl(*fd, libc::F_GETFD) };
        if flags == -1 {
            return Err(io::Error::last_os_error());
        }
        let flags = if on {
            flags | libc::FD_CLOEXEC
        } else {
            flags & !libc::FD_CLOEXEC
        };
        // SAFETY: as above.
        if unsafe { libc::fcntl(*fd, libc::F_SETFD, flags) } == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Set close-on-exec on each descriptor, as the undo of a restart and the
/// load of the new image need it.
///
/// The call tries every descriptor, also after a failure, and it gives the
/// first error. A failure on one descriptor thus leaves no other one
/// without the flag.
pub fn restore_cloexec(fds: &[RawFd]) -> io::Result<()> {
    let mut answer = Ok(());
    for fd in fds {
        if let Err(error) = set_cloexec(&[*fd], true)
            && answer.is_ok()
        {
            answer = Err(error);
        }
    }
    answer
}

/// Report whether close-on-exec is set on one descriptor.
pub fn cloexec(fd: RawFd) -> io::Result<bool> {
    // SAFETY: `fcntl` takes plain numbers and touches no memory.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(flags & libc::FD_CLOEXEC != 0)
}

/// The set of SIGTERM and SIGINT.
fn stop_signals() -> libc::sigset_t {
    // SAFETY: `sigset_t` holds plain numbers. `sigemptyset` writes every
    // field of the live local, and `sigaddset` sets two bits in it.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        set
    }
}

/// Block or unblock SIGTERM and SIGINT in the calling thread.
///
/// The thread that calls `execve(2)` gives its mask to the new image
/// (signal(7)). The new image unblocks both after its handlers exist.
pub fn block_stop_signals(block: bool) -> io::Result<()> {
    let set = stop_signals();
    let how = if block {
        libc::SIG_BLOCK
    } else {
        libc::SIG_UNBLOCK
    };
    // SAFETY: `set` is a live local of the shape that the call reads. The
    // old mask is not asked for.
    let answer = unsafe { libc::pthread_sigmask(how, &set, std::ptr::null_mut()) };
    if answer != 0 {
        return Err(io::Error::from_raw_os_error(answer));
    }
    Ok(())
}

/// Report whether SIGTERM is blocked in the calling thread.
pub fn sigterm_blocked() -> io::Result<bool> {
    // SAFETY: `current` is a live local of the shape that the call writes.
    // No new mask is set.
    unsafe {
        let mut current: libc::sigset_t = std::mem::zeroed();
        let answer = libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut current);
        if answer != 0 {
            return Err(io::Error::from_raw_os_error(answer));
        }
        Ok(libc::sigismember(&current, libc::SIGTERM) == 1)
    }
}

/// The state keeper of one restart: its process ID and the read end of
/// its pipe.
#[derive(Debug)]
pub struct Keeper {
    /// The process ID of the keeper.
    pub pid: libc::pid_t,
    /// The read end of the pipe. The new image reads the document here.
    pub read_end: OwnedFd,
}

impl Keeper {
    /// Start the state keeper with the encoded document `bytes`.
    ///
    /// The pipe opens with close-on-exec on both ends. The keeper first
    /// closes its copy of the read end. It writes every byte and exits with
    /// code 0, or with code 1 after a failed write. The parent closes its
    /// write end at once. The reader thus meets the end of the pipe after
    /// the keeper exits.
    pub fn start(bytes: &[u8]) -> io::Result<Self> {
        let mut ends = [0 as libc::c_int; 2];
        // SAFETY: `ends` is a live array of two numbers, which `pipe`
        // writes.
        if unsafe { libc::pipe(ends.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `pipe` passed, so both numbers name new descriptors that
        // nothing else owns.
        let (read_end, write_end) =
            unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
        set_cloexec(&[read_end.as_raw_fd(), write_end.as_raw_fd()], true)?;
        let fd = write_end.as_raw_fd();
        let read_fd = read_end.as_raw_fd();
        let (data, len) = (bytes.as_ptr(), bytes.len());
        // SAFETY: the child calls only `write` and `_exit`, both
        // async-signal-safe (signal-safety(7)). It allocates nothing, takes
        // no lock, and touches only `bytes`, which the fork copied. The
        // parent goes on as before.
        let pid = unsafe { libc::fork() };
        if pid == -1 {
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            // SAFETY: `close` is async-signal-safe (signal-safety(7)). The
            // child then holds no reader of its own. A write to a pipe whose
            // reader ended thus fails, and the keeper exits. A new image that
            // ends before its load thus leaves no keeper behind.
            unsafe { libc::close(read_fd) };
            let mut written = 0_usize;
            while written < len {
                // SAFETY: the range `written..len` lies inside `bytes`.
                let answer = unsafe { libc::write(fd, data.add(written).cast(), len - written) };
                if answer > 0 {
                    written += answer.unsigned_abs();
                } else if answer == 0
                    || io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
                {
                    // SAFETY: `_exit` ends the child at once.
                    unsafe { libc::_exit(1) };
                }
            }
            // SAFETY: `_exit` ends the child at once.
            unsafe { libc::_exit(0) };
        }
        drop(write_end);
        Ok(Self { pid, read_end })
    }

    /// End the keeper after a restart that failed, and reap it.
    pub fn end(self) {
        kill_and_reap(self.pid);
    }
}

/// The bound of the wait of the new image for the end of its state keeper.
///
/// The keeper exits right after its last write. The new image read every
/// byte before the wait, so the keeper ends within a short time.
pub const KEEPER_REAP_BOUND: Duration = Duration::from_secs(2);

// The wait for the keeper must stay shorter than the quiesce bound. The
// restart of a holder thus keeps to its time. A longer bound fails the
// build.
const _: () = assert!(KEEPER_REAP_BOUND.as_millis() < QUIESCE_BOUND.as_millis());

/// The pause between two steps of the wait for the state keeper.
const KEEPER_REAP_STEP: Duration = Duration::from_millis(5);

/// Reap the state keeper `pid` in the new image of a restart.
///
/// The call reaps with `waitpid(WNOHANG)` steps within
/// [`KEEPER_REAP_BOUND`]. A keeper that still runs at the bound gets
/// SIGKILL, and the call then reaps it. The gate of a restart does not hold
/// this reap. The answer is true when the bound passed.
///
/// A process ID of 0 or below names no single child. The call then does
/// nothing and answers false.
pub fn reap_keeper(pid: libc::pid_t) -> bool {
    let Some(id) = u32::try_from(pid).ok().filter(|id| *id > 0) else {
        return false;
    };
    let deadline = std::time::Instant::now() + KEEPER_REAP_BOUND;
    loop {
        match crate::spawn::reap_now(id) {
            crate::spawn::Reaped::Ended(_) | crate::spawn::Reaped::NoChild => return false,
            crate::spawn::Reaped::Running => {}
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(KEEPER_REAP_STEP);
    }
    kill_and_reap(pid);
    true
}

/// Send SIGKILL to the child `pid` and reap it.
fn kill_and_reap(pid: libc::pid_t) {
    // SAFETY: `kill` and `waitpid` take plain numbers. The process is a
    // child of this process, and no other code reaps it.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        let mut status = 0;
        while libc::waitpid(pid, &mut status, 0) == -1
            && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
        {}
    }
}

/// The arguments of the new image, built before the exec.
#[derive(Debug)]
pub struct ExecArgs {
    /// The path of the new binary.
    path: CString,
    /// Every argument, the binary path first.
    args: Vec<CString>,
}

impl ExecArgs {
    /// Build `<exe> --data-dir <abs> holder run --resume-fd <n> --keeper-pid <pid>`.
    pub fn new(
        exe: &Path,
        data_dir: &Path,
        resume_fd: RawFd,
        keeper_pid: libc::pid_t,
    ) -> io::Result<Self> {
        let text = |bytes: &[u8]| {
            CString::new(bytes).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
        };
        let path = text(exe.as_os_str().as_bytes())?;
        let args = vec![
            path.clone(),
            text(b"--data-dir")?,
            text(data_dir.as_os_str().as_bytes())?,
            text(b"holder")?,
            text(b"run")?,
            text(b"--resume-fd")?,
            text(resume_fd.to_string().as_bytes())?,
            text(b"--keeper-pid")?,
            text(keeper_pid.to_string().as_bytes())?,
        ];
        Ok(Self { path, args })
    }

    /// Run `execve(2)` with the environment of this process. The call
    /// returns only when the exec failed, with its error.
    pub fn exec(&self) -> io::Error {
        let mut argv: Vec<*const libc::c_char> = self.args.iter().map(|arg| arg.as_ptr()).collect();
        argv.push(std::ptr::null());
        // SAFETY: `path` and each argument are valid strings with a closing
        // zero byte, and `argv` ends with a null pointer. All live past the
        // call. `execv` passes the environment of this process unchanged.
        unsafe { libc::execv(self.path.as_ptr(), argv.as_ptr()) };
        io::Error::last_os_error()
    }
}

/// The bound of the state check child.
pub const STATE_CHECK_BOUND: Duration = Duration::from_secs(2);

/// The most bytes of the answer of the state check that the holder reads.
const LINE_LIMIT: u64 = 256;

/// Why the state check of a new binary failed.
#[derive(Debug, thiserror::Error)]
pub enum StateCheckError {
    /// The child did not start.
    #[error("the state check did not start: {0}")]
    Start(#[source] std::io::Error),

    /// The child passed the bound of the check.
    #[error("the state check passed its bound of {} ms", STATE_CHECK_BOUND.as_millis())]
    Bound,

    /// The child failed.
    #[error("the state check ended with {0}")]
    Status(ExitStatus),

    /// The child printed another line.
    #[error("the state check printed another line")]
    Line,

    /// The ranges of the new binary do not hold the format of this image
    /// or the restart version.
    #[error("the new binary reads the state formats {state:?} and the holder range {holder:?}")]
    Ranges {
        /// The state formats of the new binary.
        state: (u32, u32),
        /// The holder protocol range of the new binary.
        holder: (u32, u32),
    },
}

impl StateCheckError {
    /// The error code of the session protocol: always
    /// [`ERR_STATE_VERSION`].
    pub fn code(&self) -> &'static str {
        ERR_STATE_VERSION
    }
}

/// Run the state check of the new binary `exe` for `data_dir`.
///
/// The child gets the null device as its input and its error output. The
/// call reads at most [`LINE_LIMIT`] bytes of its output. At the bound the
/// call drops the child, which ends it with SIGKILL.
pub async fn check_state(exe: &Path, data_dir: &Path) -> Result<(), StateCheckError> {
    let mut child = Command::new(exe)
        .arg("--data-dir")
        .arg(data_dir)
        .args(["holder", "formats"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(StateCheckError::Start)?;
    let stdout = child.stdout.take();
    let run = async {
        let mut line = Vec::new();
        if let Some(stdout) = stdout {
            // A failed read leaves a short line, which the parse refuses.
            let _ = stdout.take(LINE_LIMIT).read_to_end(&mut line).await;
        }
        let status = child.wait().await;
        (status, line)
    };
    let (status, line) = tokio::time::timeout(STATE_CHECK_BOUND, run)
        .await
        .map_err(|_| StateCheckError::Bound)?;
    let status = status.map_err(StateCheckError::Start)?;
    if !status.success() {
        return Err(StateCheckError::Status(status));
    }
    let (state, holder) = parse_formats(&line).ok_or(StateCheckError::Line)?;
    let holds = |(min, max): (u32, u32), value: u32| (min..=max).contains(&value);
    if holds(state, STATE_FORMAT) && holds(holder, RESTART_VERSION) {
        Ok(())
    } else {
        Err(StateCheckError::Ranges { state, holder })
    }
}

/// Read the line `state <min>-<max> holder <min>-<max>` and one line end.
fn parse_formats(line: &[u8]) -> Option<((u32, u32), (u32, u32))> {
    let text = std::str::from_utf8(line).ok()?.strip_suffix('\n')?;
    let mut words = text.split(' ');
    let state = match (words.next(), words.next()) {
        (Some("state"), Some(range)) => parse_range(range)?,
        _ => return None,
    };
    let holder = match (words.next(), words.next()) {
        (Some("holder"), Some(range)) => parse_range(range)?,
        _ => return None,
    };
    words.next().is_none().then_some((state, holder))
}

/// Read `<min>-<max>` with `min <= max`.
fn parse_range(range: &str) -> Option<(u32, u32)> {
    let (min, max) = range.split_once('-')?;
    let min: u32 = min.parse().ok()?;
    let max: u32 = max.parse().ok()?;
    (min <= max).then_some((min, max))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::Instant;

    use crate::holder::state::formats_line;

    /// The keeper reap takes a keeper that ended, and it ends a keeper
    /// that runs past the bound.
    ///
    /// A child that exits 0 at once is reaped within the bound, and no
    /// SIGKILL goes. A child that sleeps gets SIGKILL at the bound and is
    /// reaped. After each call, the wait of the handle finds no child.
    ///
    /// Falsification: let `reap_keeper` return at once. The children then
    /// stay, and the assertions on the waits go RED.
    /// The keeper reap does nothing for a process ID of 0.
    ///
    /// A child of the test ends and waits unreaped. The reap of process ID
    /// 0 answers false, and the child still waits.
    ///
    /// Falsification: drop the test of the ID. `waitpid(0)` then reaps the
    /// child of the test, and the last probe goes RED. The mutant ends in
    /// that reap, so it sends no SIGKILL.
    #[test]
    fn the_keeper_reap_refuses_process_id_zero() {
        let mut ended = std::process::Command::new("true")
            .spawn()
            .expect("true must start");
        let reported = || {
            crate::spawn::probe_child(ended.id()).ok() == Some(crate::spawn::ChildProbe::Reported)
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while !reported() {
            assert!(Instant::now() < deadline, "the child ends");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!reap_keeper(0), "process ID 0 gives false");
        assert!(reported(), "the child still waits unreaped");
        ended.wait().expect("the test reaps its child");
    }

    #[test]
    fn the_keeper_reap_takes_an_ended_and_a_stuck_keeper() {
        let mut quick = std::process::Command::new("true")
            .spawn()
            .expect("true must start");
        let pid = libc::pid_t::try_from(quick.id()).expect("a process ID fits");
        assert!(!reap_keeper(pid), "an ended keeper needs no SIGKILL");
        // The wait of the handle finds no child: `ECHILD`.
        assert!(quick.try_wait().is_err(), "the ended keeper is reaped");
        let mut stuck = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep must start");
        let pid = libc::pid_t::try_from(stuck.id()).expect("a process ID fits");
        let started = Instant::now();
        assert!(reap_keeper(pid), "a stuck keeper gets SIGKILL");
        assert!(
            started.elapsed() >= KEEPER_REAP_BOUND,
            "the wait runs to the bound"
        );
        assert!(stuck.try_wait().is_err(), "the stuck keeper is reaped");
    }

    /// The restore sets close-on-exec on each descriptor, also after a
    /// failure on another one, and it gives the error.
    ///
    /// The list holds a closed number first and an open descriptor without
    /// the flag second. The restore fails, and the open descriptor has the
    /// flag.
    ///
    /// Falsification: let `restore_cloexec` stop at the first failure. The
    /// open descriptor then keeps no flag, and that assertion goes RED.
    #[test]
    fn the_restore_sets_each_flag_and_gives_the_error() {
        let file = std::fs::File::open("/dev/null").expect("the null device must open");
        let closed = std::fs::File::open("/dev/null")
            .expect("the null device must open")
            .as_raw_fd();
        set_cloexec(&[file.as_raw_fd()], false).expect("the flag clears");
        assert_eq!(cloexec(file.as_raw_fd()).ok(), Some(false));
        let restored = restore_cloexec(&[closed, file.as_raw_fd()]);
        assert!(restored.is_err(), "the closed number gives the error");
        assert_eq!(
            cloexec(file.as_raw_fd()).ok(),
            Some(true),
            "the open descriptor has the flag again"
        );
        restore_cloexec(&[file.as_raw_fd()]).expect("an open descriptor restores");
    }

    /// Write an executable script into `dir`.
    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("the script must write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("the script must be executable");
        path
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
    }

    /// A binary that prints the line of this build passes. A binary of
    /// another state format, or of a holder range below the restart
    /// version, fails with `state_version`. So does a binary that prints
    /// another line.
    ///
    /// Falsification: let the check ignore the state range. The binary of
    /// format 2 then passes, and that assertion goes RED.
    #[test]
    fn the_state_check_refuses_another_format() {
        let dir = tempfile::tempdir().expect("a folder");
        let same = script(dir.path(), "same", &format!("echo '{}'", formats_line()));
        let other = script(dir.path(), "other", "echo 'state 2-2 holder 1-4'");
        let old_range = script(dir.path(), "old-range", "echo 'state 1-1 holder 1-3'");
        let wide = script(dir.path(), "wide", "echo 'state 1-3 holder 1-9'");
        let noise = script(dir.path(), "noise", "echo 'state 1-1 holder 1-4 extra'");
        let data = dir.path().join("data");
        runtime().block_on(async {
            check_state(&same, &data)
                .await
                .expect("the same build passes");
            check_state(&wide, &data)
                .await
                .expect("a wider range passes");
            let refused = check_state(&other, &data).await.expect_err("format 2");
            assert!(
                matches!(refused, StateCheckError::Ranges { state: (2, 2), .. }),
                "{refused}"
            );
            assert_eq!(refused.code(), ERR_STATE_VERSION);
            let refused = check_state(&old_range, &data).await.expect_err("range 1-3");
            assert!(
                matches!(refused, StateCheckError::Ranges { holder: (1, 3), .. }),
                "{refused}"
            );
            let refused = check_state(&noise, &data).await.expect_err("another line");
            assert!(matches!(refused, StateCheckError::Line), "{refused}");
            assert_eq!(refused.code(), ERR_STATE_VERSION);
        });
    }

    /// An older binary has no `formats` command: its parser exits 2 with
    /// a usage line. It fails the check with `state_version`. A binary
    /// that hangs fails at the bound of 2 s; the test allows 3 s.
    ///
    /// Falsification: let the check pass a bound of 10 s in place of
    /// [`STATE_CHECK_BOUND`]. The sleeping binary then fails only after
    /// 5 s, and the time assertion goes RED.
    #[test]
    fn the_state_check_refuses_an_older_binary() {
        let dir = tempfile::tempdir().expect("a folder");
        let older = script(
            dir.path(),
            "older",
            "echo \"error: unrecognized subcommand 'formats'\" >&2\nexit 2",
        );
        let sleeper = script(dir.path(), "sleeper", "exec sleep 5");
        let data = dir.path().join("data");
        runtime().block_on(async {
            let refused = check_state(&older, &data)
                .await
                .expect_err("an older binary");
            assert!(
                matches!(refused, StateCheckError::Status(status) if status.code() == Some(2)),
                "{refused}"
            );
            assert_eq!(refused.code(), ERR_STATE_VERSION);

            let started = Instant::now();
            let refused = check_state(&sleeper, &data)
                .await
                .expect_err("a binary that hangs");
            let waited = started.elapsed();
            assert!(matches!(refused, StateCheckError::Bound), "{refused}");
            assert_eq!(refused.code(), ERR_STATE_VERSION);
            assert!(waited >= STATE_CHECK_BOUND, "the check waited {waited:?}");
            assert!(
                waited < Duration::from_secs(3),
                "the check waited {waited:?}"
            );

            let missing = check_state(&dir.path().join("missing"), &data)
                .await
                .expect_err("no binary");
            assert!(matches!(missing, StateCheckError::Start(_)), "{missing}");
            assert_eq!(missing.code(), ERR_STATE_VERSION);
        });
    }

    #[test]
    fn the_formats_line_parses() {
        assert_eq!(
            parse_formats(b"state 1-1 holder 1-4\n"),
            Some(((1, 1), (1, 4)))
        );
        assert_eq!(parse_formats(b"state 1-1 holder 1-4"), None);
        assert_eq!(parse_formats(b"state 2-1 holder 1-4\n"), None);
        assert_eq!(parse_formats(b"holder 1-4 state 1-1\n"), None);
        assert_eq!(parse_formats(b"state 1-1  holder 1-4\n"), None);
    }
}
