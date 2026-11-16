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
    /// A number that is not open refuses the take. A number that comes
    /// twice refuses it too. The descriptors that the call took before the
    /// refusal close.
    ///
    /// # Safety
    ///
    /// Each open number of `numbers` names a descriptor that no value of
    /// this process owns. The exec of a restart in place gives exactly
    /// that, before the new image opens a descriptor of its own.
    pub unsafe fn take(numbers: &[RawFd]) -> Result<Self, HolderError> {
        let mut fds = BTreeMap::new();
        for &fd in numbers {
            if fds.contains_key(&fd) {
                return Err(refused(format_args!("the descriptor {fd} comes twice")));
            }
            // SAFETY: `fcntl` takes plain numbers and touches no memory of
            // this process. A closed number gives an error.
            if unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
                return Err(refused(format_args!("the descriptor {fd} is not open")));
            }
            // SAFETY: the number is open, and the contract of this call
            // gives it no other owner. The set holds it once.
            fds.insert(fd, unsafe { OwnedFd::from_raw_fd(fd) });
        }
        Ok(Self { fds })
    }

    /// Hold descriptors that this process opened, for a test.
    #[cfg(test)]
    pub(crate) fn from_owned(fds: impl IntoIterator<Item = OwnedFd>) -> Self {
        use std::os::fd::AsRawFd;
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
/// - The request connection and each kept exec connection are connected
///   Unix stream sockets.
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
    // SAFETY: `path` is a valid string with a closing zero byte, and `file`
    // is a live local of the shape that `stat` writes. The call opens no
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
    let listening = activation::socket_option(number, libc::SO_ACCEPTCONN, "SO_ACCEPTCONN")
        .map_err(|_| not_the_listener())?;
    if kind != libc::SOCK_STREAM || listening == 0 {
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

/// Check that `fd` is a connected Unix stream socket.
///
/// `getpeername(2)` fails on a socket that is not connected, a listening
/// socket included.
fn check_connection(fd: BorrowedFd<'_>) -> Result<(), HolderError> {
    let number = fd.as_raw_fd();
    let not_a_connection = || {
        refused(format_args!(
            "the descriptor {number} is no connected Unix stream socket"
        ))
    };
    let kind = activation::socket_option(number, libc::SO_TYPE, "SO_TYPE")
        .map_err(|_| not_a_connection())?;
    let listening = activation::socket_option(number, libc::SO_ACCEPTCONN, "SO_ACCEPTCONN")
        .map_err(|_| not_a_connection())?;
    if kind != libc::SOCK_STREAM || listening != 0 {
        return Err(not_a_connection());
    }
    // SAFETY: `libc::sockaddr_storage` holds plain numbers, so a zeroed
    // value is valid.
    let mut peer: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_storage>())
        .map_err(|_| not_a_connection())?;
    // SAFETY: `peer` and `len` live for the call, and `len` holds the size
    // of `peer`. The call writes at most `len` bytes to `peer`.
    let answer = unsafe {
        libc::getpeername(
            number,
            (&mut peer as *mut libc::sockaddr_storage).cast(),
            &mut len,
        )
    };
    if answer != 0 || i32::from(peer.ss_family) != libc::AF_UNIX {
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
    /// on another file, on a socket, and on the lock file while another
    /// open file holds the lock. The listener passes on the holder socket
    /// path, and it is refused on another path and on a connection. A
    /// connection passes on a connected Unix socket. It is refused on a
    /// listener, on an unconnected socket, on a TCP connection, and on a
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
        let (left, right) = UnixStream::pair().expect("a socket pair");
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

        assert_eq!(reason(check_connection(left.as_fd())), "passed");
        assert!(reason(check_connection(listener.as_fd())).contains("no connected Unix"));
        // SAFETY: `socket` takes plain numbers and gives a new descriptor.
        let lone = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
        assert!(lone >= 0, "a socket must open");
        // SAFETY: the descriptor is new, and nothing else owns it.
        let lone = unsafe { OwnedFd::from_raw_fd(lone) };
        assert!(reason(check_connection(lone.as_fd())).contains("no connected Unix"));
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let tcp_client = std::net::TcpStream::connect(tcp.local_addr().expect("an address"))
            .expect("a loopback connection");
        assert!(reason(check_connection(tcp_client.as_fd())).contains("no connected Unix"));
        assert!(reason(check_connection(file)).contains("no connected Unix"));

        let master = pty_master();
        assert_eq!(reason(check_terminal(master.as_fd())), "passed");
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        assert!(reason(check_terminal(reader.as_fd())).contains("is no terminal"));
        assert_eq!(reason(check_pipe(reader.as_fd())), "passed");
        assert!(reason(check_pipe(file)).contains("is no pipe"));
        drop(right);
    }

    /// The check of a document reaches the holder descriptors and every
    /// descriptor of a child.
    ///
    /// A document with the lock, the listener, the request connection, and
    /// one orphan child with two pipes and a kept connection passes. With a
    /// file in place of the output pipe of the child, the check refuses it.
    ///
    /// Falsification: let `check_descriptors` skip the children. The file
    /// then passes, and the last assertion goes RED.
    #[test]
    fn the_descriptor_check_covers_each_entry_of_the_document() {
        let data = tempfile::tempdir().expect("the data folder must exist");
        let dir = data.path();
        let lock = OwnedFd::from(lock_file(dir));
        let listener = OwnedFd::from(
            UnixListener::bind(socket::socket_path(dir)).expect("the holder socket must bind"),
        );
        let (request, _service) = UnixStream::pair().expect("a socket pair");
        let (exec, _client) = UnixStream::pair().expect("a socket pair");
        let (stdout, _out) = std::io::pipe().expect("a pipe");
        let (stderr, _err) = std::io::pipe().expect("a pipe");
        let file = OwnedFd::from(tempfile::tempfile().expect("a file"));
        let numbers = [&lock, &listener].map(AsRawFd::as_raw_fd).to_vec();
        let (request, exec, stdout, stderr) = (
            OwnedFd::from(request),
            OwnedFd::from(exec),
            OwnedFd::from(stdout),
            OwnedFd::from(stderr),
        );
        let (exec_fd, stderr_fd) = (exec.as_raw_fd(), stderr.as_raw_fd());
        let child = |stdout_fd: RawFd| ChildState {
            summary: ChildSummary {
                id: "0000a0a0".to_string(),
                session: "0a0a0a0a".to_string(),
                handle: None,
                controller: ControllerInfo {
                    id: String::new(),
                    short_id: String::new(),
                    name: String::new(),
                },
                command: "true".to_string(),
                cwd: "/".to_string(),
                pid: 5151,
                created: 0,
                end: None,
                ephemeral: false,
            },
            running: Some(RunningChild {
                pgid: 5151,
                stdout_fd,
                stderr_fd,
            }),
            result: None,
            exec_fd: Some(exec_fd),
        };
        let mut document = StateDocument {
            writer_build: "build-a".to_string(),
            data_dir: dir.to_path_buf(),
            activated: false,
            listener_fd: numbers[1],
            lock_fd: numbers[0],
            request_fd: request.as_raw_fd(),
            table: TableState::default(),
            last_client: 0,
            sessions: Vec::new(),
            ephemeral: Vec::new(),
            orphans: vec![child(stdout.as_raw_fd())],
            stopped_shells: Vec::new(),
            quiesced_millis: 0,
        };
        let file_fd = file.as_raw_fd();
        let inherited =
            Inherited::from_owned([lock, listener, request, exec, stdout, stderr, file]);
        assert_eq!(
            reason(check_descriptors(&document, &inherited, dir)),
            "passed"
        );
        document.orphans = vec![child(file_fd)];
        assert!(
            reason(check_descriptors(&document, &inherited, dir))
                .contains(&format!("the descriptor {file_fd} is no pipe")),
            "the output pipe of the child is checked"
        );
    }

    /// A closed number refuses the take, and a number that comes twice
    /// refuses it too. Each open number is taken once: a second removal
    /// gives an error.
    ///
    /// Falsification: let the take skip its test of an open number. The
    /// closed number is then taken, and the first assertion goes RED.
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
