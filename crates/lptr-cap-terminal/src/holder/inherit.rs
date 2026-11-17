//! The intake of the new image of a restart in place.
//!
//! The exec of a restart keeps the descriptors that the holder state
//! document names (see [`StateDocument::descriptors`]). The new image takes
//! each one as an owned value before it builds its runtime or opens any
//! other descriptor. A number that is not open at that time refuses the
//! load. The runtime thus never gets a number that the document names, and
//! no descriptor gets two owners. The import then takes each descriptor out
//! of the set by its number, once.
//!
//! Each refusal is a [`HolderError::Restore`] with the code
//! [`ERR_RESTART_FAILED`]. Its text names descriptor numbers alone.
//!
//! [`StateDocument::descriptors`]: crate::holder::state::StateDocument::descriptors

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fmt;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStringExt;
use std::path::Path;

use crate::holder::state::StateDocument;
use crate::holder::{HolderError, activation, restart, socket};
use crate::session_msg::ERR_RESTART_FAILED;
use crate::spawn;

/// The descriptors of one holder state document, owned by the new image of
/// a restart in place.
///
/// A descriptor that no part of the import takes closes at the drop of the
/// set.
#[derive(Debug, Default)]
pub struct Inherited {
    /// The owned descriptors, keyed by the number of the document.
    fds: BTreeMap<RawFd, OwnedFd>,
}

impl Inherited {
    /// Take each descriptor number of `numbers` as an owned value.
    ///
    /// The call reads the flags of each number with `fcntl(F_GETFD)` before
    /// it owns the number. A number that is not open refuses the take. So
    /// does a number with close-on-exec set. The old image cleared the flag
    /// on each descriptor that it kept. This image opens each of its own
    /// descriptors with the flag. The call never owns a refused number, so
    /// the refusal leaves it open. A number that comes twice refuses the
    /// take too. The descriptors that the call took before a refusal close.
    ///
    /// # Safety
    ///
    /// Each open number of `numbers` without close-on-exec names a
    /// descriptor that no value of this process owns. The exec of a restart
    /// in place gives exactly that. Other threads may run, such as those of
    /// the Go runtime of the embedded overlay. Each descriptor that they or
    /// this image opened has close-on-exec, so the call refuses it and owns
    /// it not.
    pub unsafe fn take(numbers: &[RawFd]) -> Result<Self, HolderError> {
        let mut fds = BTreeMap::new();
        for &fd in numbers {
            if fds.contains_key(&fd) {
                return Err(refused(format_args!("the descriptor {fd} comes twice")));
            }
            // SAFETY: `fcntl` takes plain numbers and touches no memory of
            // this process. A closed number gives an error.
            let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
            if flags == -1 {
                return Err(refused(format_args!("the descriptor {fd} is not open")));
            }
            // A descriptor of this image, such as one of the Go runtime,
            // has the flag. It stays with its owner.
            if flags & libc::FD_CLOEXEC != 0 {
                return Err(refused(format_args!(
                    "the descriptor {fd} has close-on-exec, so the old image did not keep it"
                )));
            }
            // SAFETY: the number is open without close-on-exec, so it came
            // through the exec. The contract of this call gives it no other
            // owner. The set holds it once.
            fds.insert(fd, unsafe { OwnedFd::from_raw_fd(fd) });
        }
        Ok(Self { fds })
    }

    /// Hold descriptors that this process opened, for a test.
    #[cfg(test)]
    pub(crate) fn from_owned(fds: impl IntoIterator<Item = OwnedFd>) -> Self {
        Self {
            fds: fds.into_iter().map(|fd| (fd.as_raw_fd(), fd)).collect(),
        }
    }

    /// Borrow the descriptor of the number `fd`, for a check.
    pub fn get(&self, fd: RawFd) -> Result<BorrowedFd<'_>, HolderError> {
        self.fds
            .get(&fd)
            .map(AsFd::as_fd)
            .ok_or_else(|| missing(fd))
    }

    /// Take the descriptor of the number `fd` out of the set.
    ///
    /// A number that the set does not hold gives an error. A second take
    /// of one number thus gives an error too.
    pub fn remove(&mut self, fd: RawFd) -> Result<OwnedFd, HolderError> {
        self.fds.remove(&fd).ok_or_else(|| missing(fd))
    }

    /// Set close-on-exec on each descriptor of the set.
    ///
    /// The exec of the restart cleared the flag on each one. With the flag,
    /// no child of this image inherits one. An error refuses the load. The
    /// call tries every descriptor first (see
    /// [`restart::restore_cloexec`]).
    pub fn set_cloexec(&self) -> Result<(), HolderError> {
        let numbers: Vec<RawFd> = self.fds.keys().copied().collect();
        restart::restore_cloexec(&numbers)
            .map_err(|error| refused(format_args!("close-on-exec does not set: {error}")))
    }

    /// The number of descriptors that the set still holds.
    pub fn len(&self) -> usize {
        self.fds.len()
    }

    /// Report whether the set holds no descriptor.
    pub fn is_empty(&self) -> bool {
        self.fds.is_empty()
    }
}

/// Check each descriptor of `document` before the load.
///
/// - The lock is the lock file of `data_dir`, and a non-blocking exclusive
///   `flock(2)` on it succeeds. The lock of `flock` belongs to the open
///   file, so the lock of the old image passes.
/// - The listener is a listening Unix stream socket, bound to the holder
///   socket path of `data_dir`.
/// - The request connection and each kept exec connection are Unix stream
///   sockets that do not listen.
/// - Each pane master is a terminal.
/// - Each output pipe of a running child is a pipe.
///
/// The first failed check refuses the load. Its text names the
/// descriptor number and no path.
pub fn check_descriptors(
    document: &StateDocument,
    inherited: &Inherited,
    data_dir: &Path,
) -> Result<(), HolderError> {
    check_lock(inherited.get(document.lock_fd)?, data_dir)?;
    check_listener(inherited.get(document.listener_fd)?, data_dir)?;
    check_connection(inherited.get(document.request_fd)?)?;
    let mut children = Vec::new();
    for session in &document.sessions {
        check_terminal(inherited.get(session.pane.master_fd)?)?;
        children.extend(&session.children);
    }
    children.extend(document.ephemeral.iter().map(|ephemeral| &ephemeral.child));
    children.extend(&document.orphans);
    for child in children {
        if let Some(running) = &child.running {
            check_pipe(inherited.get(running.stdout_fd)?)?;
            check_pipe(inherited.get(running.stderr_fd)?)?;
        }
        if let Some(fd) = child.exec_fd {
            check_connection(inherited.get(fd)?)?;
        }
    }
    Ok(())
}

/// Check each process of `document` and the state keeper `keeper_pid`
/// before the load.
///
/// The keeper must be a process ID above 0 that the document does not
/// name. The decode refused a process ID that two entries name. Each
/// process ID must then be a child of this process. `waitid(2)` with
/// `WNOWAIT` proves it, and the child stays unreaped (see
/// [`spawn::probe_child`]).
///
/// Each stored group must be the group of its own leader. An exec child
/// starts with `process_group(0)` (`Job::start`). Its leader thus leads a
/// new group, and the ID of that group is the process ID of the leader. A
/// stored group of another number is refused. `getpgid(2)` of the leader
/// must then give the stored group. A leader that ended waits unreaped
/// until its group is empty. On macOS `getpgid` finds no such process
/// (`ESRCH`). The proof of the child then stands for the group. No other
/// process can lead a group with the ID of a child that waits unreaped. A
/// pane shell calls `setsid` and leads its own session. The document stores
/// no group for it.
///
/// The first failed check refuses the load. Its text names the process ID
/// alone.
pub fn check_processes(document: &StateDocument, keeper_pid: i32) -> Result<(), HolderError> {
    let keeper = u32::try_from(keeper_pid)
        .ok()
        .filter(|pid| *pid > 0)
        .ok_or_else(|| {
            refused(format_args!(
                "the state keeper has the process ID {keeper_pid}"
            ))
        })?;
    document.refuse_process(keeper).map_err(refused)?;
    let mut probes = BTreeMap::new();
    for pid in document.process_ids().into_iter().chain([keeper]) {
        let probe = spawn::probe_child(pid).map_err(|_| {
            refused(format_args!(
                "the process {pid} is not a child of the holder"
            ))
        })?;
        probes.insert(pid, probe);
    }
    for (pid, pgid) in document.groups() {
        let foreign = || {
            refused(format_args!(
                "the group {pgid} is not the group of its leader {pid}"
            ))
        };
        let leader = libc::pid_t::try_from(pid).map_err(|_| foreign())?;
        if leader != pgid {
            return Err(foreign());
        }
        // SAFETY: `getpgid` takes a plain number and touches no memory.
        let group = unsafe { libc::getpgid(leader) };
        let unknown = group == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
        let ended = probes.get(&pid) == Some(&spawn::ChildProbe::Reported);
        if group != pgid && !(unknown && ended) {
            return Err(foreign());
        }
    }
    Ok(())
}

/// Read the status of the file of `fd` with `fstat(2)`.
fn file_status(fd: BorrowedFd<'_>) -> Option<libc::stat> {
    // SAFETY: `libc::stat` holds plain numbers, so a zeroed value is valid.
    let mut status: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `status` is a live local of the shape that `fstat` writes,
    // and the descriptor is open for the borrow.
    (unsafe { libc::fstat(fd.as_raw_fd(), &mut status) } == 0).then_some(status)
}

/// Check that `fd` is the lock file of `data_dir`, and take its lock.
fn check_lock(fd: BorrowedFd<'_>, data_dir: &Path) -> Result<(), HolderError> {
    let number = fd.as_raw_fd();
    let not_the_lock = || {
        refused(format_args!(
            "the descriptor {number} is not the holder lock of the data directory"
        ))
    };
    let path = CString::new(socket::lock_path(data_dir).into_os_string().into_vec())
        .map_err(|_| not_the_lock())?;
    // SAFETY: `libc::stat` holds plain numbers, so a zeroed value is valid.
    let mut file: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is a valid string with a closing zero byte. `file` is
    // a live local of the shape that `stat` writes. The call opens no
    // descriptor.
    if unsafe { libc::stat(path.as_ptr(), &mut file) } != 0 {
        return Err(not_the_lock());
    }
    let status = file_status(fd).ok_or_else(not_the_lock)?;
    if status.st_mode & libc::S_IFMT != libc::S_IFREG
        || status.st_dev != file.st_dev
        || status.st_ino != file.st_ino
    {
        return Err(not_the_lock());
    }
    // SAFETY: `flock` takes plain numbers and touches no memory. The
    // descriptor is open for the borrow.
    if unsafe { libc::flock(number, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(refused(format_args!(
            "the descriptor {number} does not hold the holder lock: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// Check that `fd` is a listening Unix stream socket on the holder socket
/// path of `data_dir`.
///
/// A holder binds the socket path of its data directory as the command
/// line gave it. Both paths thus resolve against the working directory,
/// which the exec keeps.
fn check_listener(fd: BorrowedFd<'_>, data_dir: &Path) -> Result<(), HolderError> {
    let number = fd.as_raw_fd();
    let not_the_listener = || {
        refused(format_args!(
            "the descriptor {number} is not the holder socket of the data directory"
        ))
    };
    let kind = activation::socket_option(number, libc::SO_TYPE, "SO_TYPE")
        .map_err(|_| not_the_listener())?;
    let listening = activation::listening(number).map_err(|_| not_the_listener())?;
    if kind != libc::SOCK_STREAM || !listening {
        return Err(not_the_listener());
    }
    let bound = activation::bound_path(number)
        .ok()
        .flatten()
        .and_then(|path| std::path::absolute(path).ok());
    let expected = std::path::absolute(socket::socket_path(data_dir)).ok();
    if bound.is_none() || bound != expected {
        return Err(not_the_listener());
    }
    Ok(())
}

/// Check that `fd` is the end of a Unix stream connection: a Unix stream
/// socket that does not listen.
///
/// The call reads `SO_TYPE`, the listening state, and the family of the own
/// address with `getsockname(2)`. It reads no peer. A kept connection whose
/// peer closed thus passes on every system. Linux answers `getpeername` for
/// it, but macOS can answer `ENOTCONN`.
fn check_connection(fd: BorrowedFd<'_>) -> Result<(), HolderError> {
    let number = fd.as_raw_fd();
    let not_a_connection = || {
        refused(format_args!(
            "the descriptor {number} is no Unix stream connection"
        ))
    };
    let kind = activation::socket_option(number, libc::SO_TYPE, "SO_TYPE")
        .map_err(|_| not_a_connection())?;
    let listening = activation::listening(number).map_err(|_| not_a_connection())?;
    if kind != libc::SOCK_STREAM || listening {
        return Err(not_a_connection());
    }
    // SAFETY: `libc::sockaddr_storage` holds plain numbers, so a zeroed
    // value is valid.
    let mut own: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_storage>())
        .map_err(|_| not_a_connection())?;
    // SAFETY: `own` and `len` live for the call, and `len` holds the size
    // of `own`. The call writes at most `len` bytes to `own`.
    let answer = unsafe {
        libc::getsockname(
            number,
            (&mut own as *mut libc::sockaddr_storage).cast(),
            &mut len,
        )
    };
    if answer != 0 || i32::from(own.ss_family) != libc::AF_UNIX {
        return Err(not_a_connection());
    }
    Ok(())
}

/// Check that `fd` is a terminal: the master end of a pty.
fn check_terminal(fd: BorrowedFd<'_>) -> Result<(), HolderError> {
    // SAFETY: `isatty` takes a plain number and touches no memory.
    if unsafe { libc::isatty(fd.as_raw_fd()) } != 1 {
        return Err(refused(format_args!(
            "the descriptor {} is no terminal",
            fd.as_raw_fd()
        )));
    }
    Ok(())
}

/// Check that `fd` is a pipe.
fn check_pipe(fd: BorrowedFd<'_>) -> Result<(), HolderError> {
    match file_status(fd) {
        Some(status) if status.st_mode & libc::S_IFMT == libc::S_IFIFO => Ok(()),
        _ => Err(refused(format_args!(
            "the descriptor {} is no pipe",
            fd.as_raw_fd()
        ))),
    }
}

/// The refusal of a number that the set does not hold.
fn missing(fd: RawFd) -> HolderError {
    refused(format_args!("the descriptor {fd} is not in the taken set"))
}

/// A refusal of the load with the code [`ERR_RESTART_FAILED`].
pub(crate) fn refused(reason: impl fmt::Display) -> HolderError {
    HolderError::Restore {
        reason: format!("{reason} ({ERR_RESTART_FAILED})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::holder::state::{ChildState, RunningChild, TableState};
    use crate::session_msg::{ChildSummary, ControllerInfo};
    use std::os::unix::net::{UnixListener, UnixStream};

    /// Two connected Unix stream sockets, each with close-on-exec.
    fn connected_streams() -> (UnixStream, UnixStream) {
        let mut fds = [0; 2];
        // SAFETY: `fds` is a live array of two numbers, which `socketpair`
        // writes.
        let answer =
            unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
        assert_eq!(answer, 0, "the sockets must open");
        restart::set_cloexec(&fds, true).expect("the flags must set");
        // SAFETY: both numbers are new descriptors that nothing else owns.
        unsafe {
            (
                UnixStream::from_raw_fd(fds[0]),
                UnixStream::from_raw_fd(fds[1]),
            )
        }
    }

    /// A document of `dir` with the holder descriptors and no entry.
    fn bare_document(dir: &Path, listener: RawFd, lock: RawFd, request: RawFd) -> StateDocument {
        StateDocument {
            writer_build: "build-a".to_string(),
            data_dir: dir.to_path_buf(),
            activated: false,
            listener_fd: listener,
            lock_fd: lock,
            request_fd: request,
            table: TableState::default(),
            last_client: 0,
            sessions: Vec::new(),
            ephemeral: Vec::new(),
            orphans: Vec::new(),
            stopped_shells: Vec::new(),
            quiesced_millis: 0,
        }
    }

    /// A running exec child with the leader `pid` and the stored group
    /// `pgid`. Its descriptor numbers are 0, for a check of its processes.
    fn running_child(pid: u32, pgid: i32) -> ChildState {
        ChildState {
            summary: ChildSummary {
                id: format!("{pid:08x}"),
                session: "0a0a0a0a".to_string(),
                handle: None,
                controller: ControllerInfo {
                    id: String::new(),
                    short_id: String::new(),
                    name: String::new(),
                },
                command: "true".to_string(),
                cwd: "/".to_string(),
                pid,
                created: 0,
                end: None,
                ephemeral: false,
            },
            running: Some(RunningChild {
                pgid,
                stdout_fd: 0,
                stderr_fd: 0,
            }),
            result: None,
            exec_fd: None,
        }
    }

    /// The refusal text of a check, without the common prefix.
    fn reason(answer: Result<(), HolderError>) -> String {
        match answer {
            Ok(()) => "passed".to_string(),
            Err(error) => error.to_string(),
        }
    }

    /// Open the lock file of `dir`, unlocked.
    fn lock_file(dir: &Path) -> std::fs::File {
        std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(socket::lock_path(dir))
            .expect("the lock file must open")
    }

    /// The master end of a new pty.
    fn pty_master() -> OwnedFd {
        // SAFETY: `posix_openpt` takes plain flags and gives a new
        // descriptor or -1.
        let fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
        assert!(fd >= 0, "the pty must open");
        // SAFETY: the descriptor is new, and nothing else owns it.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    /// Each check passes its own kind of descriptor and refuses each other
    /// kind.
    ///
    /// The lock passes on the lock file of the data folder. It is refused
    /// on another file and on a socket. It is refused on the lock file
    /// while another open file holds the lock. The listener passes on the
    /// holder socket path, and it is refused on another path and on a
    /// connection. It is refused on a stream socket that is bound on the
    /// holder socket path and does not listen. A connection passes on a
    /// Unix stream socket, also after its peer closed. It is refused on a
    /// listener, on a Unix datagram socket, on a TCP connection, and on a
    /// file. A pane master passes on a pty and is refused on a pipe. A pipe
    /// passes, and a file is refused.
    ///
    /// Falsification: let `check_lock` skip its `flock`. The held lock then
    /// passes, and that assertion goes RED.
    #[test]
    fn each_descriptor_check_refuses_another_kind() {
        let data = tempfile::tempdir().expect("the data folder must exist");
        let dir = data.path();
        let other = tempfile::NamedTempFile::new_in(dir).expect("a file");
        let file = other.as_file().as_fd();

        let lock = lock_file(dir);
        assert_eq!(reason(check_lock(lock.as_fd(), dir)), "passed");
        // The passed check holds the lock now. The close gives it back.
        drop(lock);
        assert!(reason(check_lock(file, dir)).contains("is not the holder lock"));
        let (left, right) = connected_streams();
        assert!(reason(check_lock(left.as_fd(), dir)).contains("is not the holder lock"));
        let held = lock_file(dir);
        let second = lock_file(dir);
        held.try_lock().expect("the first open takes the lock");
        assert!(
            reason(check_lock(second.as_fd(), dir)).contains("does not hold the holder lock"),
            "a lock that another open file holds"
        );
        drop(held);

        let listener =
            UnixListener::bind(socket::socket_path(dir)).expect("the holder socket must bind");
        assert_eq!(reason(check_listener(listener.as_fd(), dir)), "passed");
        let elsewhere =
            UnixListener::bind(dir.join("other.sock")).expect("another socket must bind");
        assert!(
            reason(check_listener(elsewhere.as_fd(), dir)).contains("is not the holder socket")
        );
        assert!(reason(check_listener(left.as_fd(), dir)).contains("is not the holder socket"));
        assert!(reason(check_listener(file, dir)).contains("is not the holder socket"));
        // The holder path of `dir` is taken, so the bound socket that does
        // not listen uses a second data folder.
        let quiet = tempfile::tempdir().expect("the second data folder must exist");
        let bound = tokio::net::UnixSocket::new_stream().expect("the socket must open");
        bound
            .bind(socket::socket_path(quiet.path()))
            .expect("the holder socket path must bind");
        assert!(
            reason(check_listener(bound.as_fd(), quiet.path()))
                .contains("is not the holder socket"),
            "a bound socket that does not listen"
        );

        assert_eq!(reason(check_connection(left.as_fd())), "passed");
        // The peer of a kept connection can close before the load.
        drop(right);
        assert_eq!(reason(check_connection(left.as_fd())), "passed");
        assert!(reason(check_connection(listener.as_fd())).contains("no Unix stream connection"));
        let datagram = std::os::unix::net::UnixDatagram::unbound().expect("a datagram socket");
        assert!(reason(check_connection(datagram.as_fd())).contains("no Unix stream connection"));
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let tcp_client = std::net::TcpStream::connect(tcp.local_addr().expect("an address"))
            .expect("a loopback connection");
        assert!(reason(check_connection(tcp_client.as_fd())).contains("no Unix stream connection"));
        assert!(reason(check_connection(file)).contains("no Unix stream connection"));

        let master = pty_master();
        assert_eq!(reason(check_terminal(master.as_fd())), "passed");
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        assert!(reason(check_terminal(reader.as_fd())).contains("is no terminal"));
        assert_eq!(reason(check_pipe(reader.as_fd())), "passed");
        assert!(reason(check_pipe(file)).contains("is no pipe"));
    }

    /// The check of a document reaches the holder descriptors and every
    /// descriptor of each entry.
    ///
    /// The document holds the lock, the listener, and the request
    /// connection. It also holds one session with a pty master and one
    /// ephemeral child with two pipes. Its orphan child has two pipes and a
    /// kept connection. That document passes. Each case then swaps one
    /// descriptor for one of another kind, and the check refuses it:
    ///
    /// - A pipe as the master of the session.
    /// - A file as an output pipe of the ephemeral child.
    /// - A file as the kept connection of the orphan.
    /// - A file as an output pipe of the orphan.
    ///
    /// Falsification: let `check_descriptors` skip one of three parts: the
    /// terminal check, the ephemeral walk, or the connection check. The
    /// matching case then passes, and its assertion goes RED.
    #[test]
    fn the_descriptor_check_covers_each_entry_of_the_document() {
        use crate::holder::state::{EphemeralState, PaneState, SessionState};
        use crate::session_msg::SessionSummary;
        let data = tempfile::tempdir().expect("the data folder must exist");
        let dir = data.path();
        let lock = OwnedFd::from(lock_file(dir));
        let listener = OwnedFd::from(
            UnixListener::bind(socket::socket_path(dir)).expect("the holder socket must bind"),
        );
        let (request, _service) = connected_streams();
        let (exec, _client) = connected_streams();
        let master = pty_master();
        let (stdout, _out) = std::io::pipe().expect("a pipe");
        let (stderr, _err) = std::io::pipe().expect("a pipe");
        let (short_out, _short_out) = std::io::pipe().expect("a pipe");
        let (short_err, _short_err) = std::io::pipe().expect("a pipe");
        let (not_a_pty, _writer) = std::io::pipe().expect("a pipe");
        let file = OwnedFd::from(tempfile::tempfile().expect("a file"));
        let owned: Vec<OwnedFd> = vec![
            lock,
            listener,
            OwnedFd::from(request),
            OwnedFd::from(exec),
            master,
            OwnedFd::from(stdout),
            OwnedFd::from(stderr),
            OwnedFd::from(short_out),
            OwnedFd::from(short_err),
            OwnedFd::from(not_a_pty),
            file,
        ];
        let n: Vec<RawFd> = owned.iter().map(AsRawFd::as_raw_fd).collect();
        let (lock_fd, listener_fd, request_fd, exec_fd, master_fd) = (n[0], n[1], n[2], n[3], n[4]);
        let (stdout_fd, stderr_fd, short_out_fd, short_err_fd) = (n[5], n[6], n[7], n[8]);
        let (pipe_fd, file_fd) = (n[9], n[10]);
        let session = |master_fd: RawFd| SessionState {
            summary: SessionSummary {
                id: "0a0a0a0a".to_string(),
                name: "work".to_string(),
                shell: "/bin/sh".to_string(),
                start_dir: "/".to_string(),
                created: 0,
                creator: ControllerInfo {
                    id: String::new(),
                    short_id: String::new(),
                    name: String::new(),
                },
                shell_pid: 4241,
                attached: 0,
                state: "running".to_string(),
                kind: "terminal".to_string(),
                agent: None,
                command: None,
            },
            clients: Vec::new(),
            pane: PaneState {
                pane: 1,
                master_fd,
                shell_pid: 4241,
                cols: 80,
                rows: 24,
                snapshot: Default::default(),
                history: Vec::new(),
                scrolled: 0,
                pending: Default::default(),
                input: Default::default(),
                slots: Vec::new(),
                next_order: 0,
            },
            children: Vec::new(),
        };
        let ephemeral = |stdout_fd: RawFd| EphemeralState {
            session: "0e0e0e0e".to_string(),
            child: ChildState {
                running: Some(RunningChild {
                    pgid: 6161,
                    stdout_fd,
                    stderr_fd: short_err_fd,
                }),
                ..running_child(6161, 6161)
            },
        };
        let orphan = |stdout_fd: RawFd, exec_fd: RawFd| ChildState {
            running: Some(RunningChild {
                pgid: 5151,
                stdout_fd,
                stderr_fd,
            }),
            exec_fd: Some(exec_fd),
            ..running_child(5151, 5151)
        };
        let document = |master: RawFd, short: RawFd, out: RawFd, kept: RawFd| {
            let mut document = bare_document(dir, listener_fd, lock_fd, request_fd);
            document.sessions = vec![session(master)];
            document.ephemeral = vec![ephemeral(short)];
            document.orphans = vec![orphan(out, kept)];
            document
        };
        let inherited = Inherited::from_owned(owned);
        let check = |document: &StateDocument| reason(check_descriptors(document, &inherited, dir));
        assert_eq!(
            check(&document(master_fd, short_out_fd, stdout_fd, exec_fd)),
            "passed"
        );
        assert!(
            check(&document(pipe_fd, short_out_fd, stdout_fd, exec_fd))
                .contains(&format!("the descriptor {pipe_fd} is no terminal")),
            "the master of a session is checked"
        );
        assert!(
            check(&document(master_fd, file_fd, stdout_fd, exec_fd))
                .contains(&format!("the descriptor {file_fd} is no pipe")),
            "the output pipe of an ephemeral child is checked"
        );
        assert!(
            check(&document(master_fd, short_out_fd, stdout_fd, file_fd)).contains(&format!(
                "the descriptor {file_fd} is no Unix stream connection"
            )),
            "the kept connection of an orphan is checked"
        );
        assert!(
            check(&document(master_fd, short_out_fd, file_fd, exec_fd))
                .contains(&format!("the descriptor {file_fd} is no pipe")),
            "the output pipe of an orphan is checked"
        );
    }

    /// Each process of the document and the keeper must be a child. Each
    /// stored group must be the group of its own leader.
    ///
    /// The leader of a running child leads its own group, as an exec child
    /// does. A second child stays in the group of the test, as the keeper
    /// does. A leader that ended waits unreaped. Such a document passes.
    /// The check refuses a keeper of process ID 0. It refuses a keeper
    /// that the document names, and a keeper that is no child. It refuses
    /// a stopped shell that is no child. It refuses a stored group that is
    /// not the process ID of its leader. It refuses a leader that is not in
    /// its stored group.
    ///
    /// Falsification: let `check_processes` skip the `getpgid` test. The
    /// leader outside its stored group then passes, and that assertion goes
    /// RED.
    #[test]
    fn the_process_check_proves_each_child_and_each_group() {
        use std::os::unix::process::CommandExt;
        let sleep = |own_group: bool| {
            let mut command = std::process::Command::new("sleep");
            command.arg("30");
            if own_group {
                command.process_group(0);
            }
            command.spawn().expect("sleep must start")
        };
        let mut leader = sleep(true);
        let mut keeper = sleep(false);
        let mut ended = std::process::Command::new("true")
            .process_group(0)
            .spawn()
            .expect("true must start");
        let (leader_pid, keeper_pid, ended_pid) = (leader.id(), keeper.id(), ended.id());
        // The child ends. `WNOWAIT` leaves it unreaped, as a leader whose
        // group still runs.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while spawn::probe_child(ended_pid).ok() != Some(spawn::ChildProbe::Reported) {
            assert!(std::time::Instant::now() < deadline, "the child ends");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let group = |pid: u32| i32::try_from(pid).expect("a process ID fits");
        let keeper_arg = group(keeper_pid);
        let dir = Path::new("/");
        let mut document = bare_document(dir, 3, 4, 5);
        document.orphans = vec![
            running_child(leader_pid, group(leader_pid)),
            running_child(ended_pid, group(ended_pid)),
        ];
        assert_eq!(reason(check_processes(&document, keeper_arg)), "passed");

        assert!(
            reason(check_processes(&document, 0)).contains("the state keeper has the process ID 0")
        );
        assert!(
            reason(check_processes(&document, group(leader_pid))).contains("twice"),
            "the keeper is the leader of a child"
        );
        let parent = std::process::id();
        assert!(
            reason(check_processes(&document, group(parent)))
                .contains(&format!("the process {parent} is not a child")),
            "a keeper that is no child"
        );
        let mut foreign_shell = document.clone();
        foreign_shell.stopped_shells = vec![parent];
        assert!(
            reason(check_processes(&foreign_shell, keeper_arg))
                .contains(&format!("the process {parent} is not a child")),
            "a stopped shell that is no child"
        );
        let mut other_group = document.clone();
        other_group.orphans[0] = running_child(leader_pid, group(ended_pid));
        assert!(
            reason(check_processes(&other_group, keeper_arg))
                .contains("is not the group of its leader"),
            "a stored group that is not the leader"
        );
        // The keeper is in the group of the test. A stored group with its
        // own process ID is thus not its group.
        let mut no_own_group = bare_document(dir, 3, 4, 5);
        no_own_group.orphans = vec![running_child(keeper_pid, group(keeper_pid))];
        assert!(
            reason(check_processes(&no_own_group, group(leader_pid))).contains(&format!(
                "the group {keeper_pid} is not the group of its leader"
            )),
            "a leader outside its stored group"
        );

        for child in [&mut leader, &mut keeper] {
            child.kill().expect("the child must end");
        }
        for child in [&mut leader, &mut keeper, &mut ended] {
            child.wait().expect("the child must be reaped");
        }
    }

    /// The set gives close-on-exec back to each descriptor that it holds.
    ///
    /// Falsification: let `Inherited::set_cloexec` skip the restore. The
    /// copy then keeps no flag, and the assertion goes RED.
    #[test]
    fn the_set_gives_close_on_exec_back_to_each_descriptor() {
        let file = std::fs::File::open("/dev/null").expect("the null device must open");
        let copy = file
            .as_fd()
            .try_clone_to_owned()
            .expect("the copy must open");
        let number = copy.as_raw_fd();
        restart::set_cloexec(&[number], false).expect("the flag clears");
        let taken = Inherited::from_owned([copy]);
        taken.set_cloexec().expect("the flag sets");
        assert_eq!(restart::cloexec(number).ok(), Some(true));
    }

    /// A descriptor with close-on-exec refuses the take, and it stays open.
    ///
    /// The test opens a descriptor with the flag, as the Go runtime and
    /// the standard library open theirs. The take refuses it with
    /// `restart_failed`. The descriptor is still open after the refusal, and
    /// its owner closes it once.
    ///
    /// Falsification: let the take skip its test of the flag. It then owns
    /// the number, and the drop of the set at the refusal of the second
    /// number closes it. The assertion that it is open goes RED.
    #[test]
    fn the_take_refuses_a_descriptor_with_close_on_exec_and_leaves_it_open() {
        let file = std::fs::File::open("/dev/null").expect("the null device must open");
        let own = file.as_raw_fd();
        assert_eq!(restart::cloexec(own).ok(), Some(true), "the flag is set");
        let closed = {
            let gone = std::fs::File::open("/dev/null").expect("the null device must open");
            gone.as_raw_fd()
        };
        assert_ne!(own, closed);
        // SAFETY: the first number has close-on-exec, and the second is
        // closed. The take must refuse both before it owns either.
        let refused =
            unsafe { Inherited::take(&[own, closed]) }.expect_err("a number with the flag");
        assert_eq!(
            refused.to_string(),
            format!(
                "the holder state does not load: the descriptor {own} has close-on-exec, so the old image did not keep it (restart_failed)"
            )
        );
        assert_eq!(
            restart::cloexec(own).ok(),
            Some(true),
            "the descriptor is still open after the refusal"
        );
        drop(file);
    }

    /// A closed number refuses the take, and a number that comes twice
    /// refuses it too. Each open number is taken once: a second removal
    /// gives an error.
    ///
    /// Falsification: let the take skip its test of an open number. The
    /// closed number is then taken, and the first assertion goes RED.
    #[test]
    fn the_take_refuses_a_closed_number_and_takes_each_number_once() {
        let file = std::fs::File::open("/dev/null").expect("the null device must open");
        let closed = {
            let gone = std::fs::File::open("/dev/null").expect("the null device must open");
            gone.as_raw_fd()
        };
        // SAFETY: the number is closed, so the take must refuse it before
        // it takes any ownership.
        let refused = unsafe { Inherited::take(&[closed]) }.expect_err("a closed number");
        assert_eq!(
            refused.to_string(),
            format!(
                "the holder state does not load: the descriptor {closed} is not open (restart_failed)"
            )
        );

        let copy = file
            .as_fd()
            .try_clone_to_owned()
            .expect("the copy must open");
        let number = copy.as_raw_fd();
        // An inherited descriptor has no close-on-exec.
        restart::set_cloexec(&[number], false).expect("the flag clears");
        // The set takes the number. The copy is no longer the owner.
        std::mem::forget(copy);
        // SAFETY: the copy above was given up, so the set is the only
        // owner of the number.
        let refused =
            unsafe { Inherited::take(&[number, number]) }.expect_err("a number that comes twice");
        assert!(refused.to_string().contains("comes twice"), "{refused}");
        // The refusal closed the number that it took.
        // SAFETY: `fcntl` takes plain numbers and touches no memory.
        assert_eq!(unsafe { libc::fcntl(number, libc::F_GETFD) }, -1);

        let copy = file
            .as_fd()
            .try_clone_to_owned()
            .expect("the copy must open");
        let number = copy.as_raw_fd();
        restart::set_cloexec(&[number], false).expect("the flag clears");
        std::mem::forget(copy);
        // SAFETY: as above.
        let mut taken = unsafe { Inherited::take(&[number]) }.expect("an open number");
        assert_eq!(taken.len(), 1);
        assert!(taken.get(number).is_ok());
        let owned = taken.remove(number).expect("the first removal");
        assert_eq!(owned.as_raw_fd(), number);
        assert!(taken.remove(number).is_err(), "a second removal");
        assert!(taken.is_empty());
    }
}
