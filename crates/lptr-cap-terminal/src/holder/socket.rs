//! The socket and the lock of the session holder.
//!
//! The holder listens on `<data-dir>/holder.sock`. The socket file has the
//! mode 0600, and the data directory has the mode 0700. The holder holds an
//! exclusive lock on `<data-dir>/holder.lock` for its whole life, so the
//! lock decides between two starts. The loser sees the held lock and exits.
//!
//! Every connection carries one frame per message: a big-endian `u32`
//! length and one CBOR body of the session protocol, the framing of the
//! IPC socket of the Service. The two ends first check the user of the
//! peer, then send `hello { min, max, build }` in both directions. They use
//! the highest version that both ranges hold.

use std::fmt;
use std::fs::{self, File};
use std::io;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, Interest};
use tokio::net::{UnixListener, UnixStream};

use crate::holder::HolderError;
use crate::session_msg::{self, SessionMsg};

/// The socket file name inside the data directory.
pub const SOCKET_NAME: &str = "holder.sock";

/// The lock file name inside the data directory.
pub const LOCK_NAME: &str = "holder.lock";

/// The holder protocol range of this build.
///
/// The range is a version of the holder socket, apart from the wire
/// protocol version. A Service and a holder of two builds meet when their
/// ranges share one version. Version 2 adds the `session_changed` event
/// of the watch feed (see [`SESSION_CHANGED_VERSION`]). It also adds the
/// notice before the close of a feed that fell behind (see
/// [`WATCH_LAGGED_VERSION`]), and the notice before the close of a feed
/// that the holder could not set up (see [`WATCH_FAILED_VERSION`]).
/// Version 3 adds the start form, the kind of a session, and the
/// key-sequence input (see [`PROGRAM_VERSION`]). Version 4 adds the
/// restart request, the stop request, the restart event, and the rejoin
/// (see [`RESTART_VERSION`]).
pub const HOLDER_PROTOCOL: VersionRange = VersionRange { min: 1, max: 4 };

/// The first holder protocol version that serves the restart in place
/// and the stop of the holder.
///
/// From this version on, the Service may send `holder_restart` and
/// `holder_stop`. The holder sends `holder_restarting` on each attach
/// connection and each watch feed before a restart. `session_attach`
/// takes `rejoin`, the client ID of the image before the restart. A
/// holder whose range ends below this version cannot restart in place.
pub const RESTART_VERSION: u32 = 4;

/// The first holder protocol version that serves the start form and the
/// key-sequence input.
///
/// From this version on, `session_new` takes `kind`, `agent`, and
/// `program`. The summary of a session carries `kind`, `agent`, and
/// `command`. `session_input` writes keys to a pane with no client. A
/// connection of an earlier version never carries these messages. The
/// client refuses them with `holder_version`, and so does the holder.
pub const PROGRAM_VERSION: u32 = 3;

/// The first holder protocol version whose watch feed carries
/// `session_changed`.
///
/// The holder sends the event at each attach and each detach of a client.
/// A feed of an earlier version gets no such event. The `attached` count
/// of its mirror then keeps the value of the last session event.
pub const SESSION_CHANGED_VERSION: u32 = 2;

/// The first holder protocol version whose watch feed carries the lag
/// notice.
///
/// A watcher that falls 1 024 events behind loses its feed. A feed of
/// this version or later then gets `error` with the code
/// [`ERR_WATCH_LAGGED`](crate::session_msg::ERR_WATCH_LAGGED) after the
/// events that wait. The holder then closes the feed. A feed of an
/// earlier version gets the close alone.
pub const WATCH_LAGGED_VERSION: u32 = 2;

/// The first holder protocol version whose watch feed carries the setup
/// notice.
///
/// A holder that cannot set up a feed closes it. A feed of this version
/// or later first gets `error` with the code
/// [`ERR_WATCH_FAILED`](crate::session_msg::ERR_WATCH_FAILED) in place of
/// the list. A feed of an earlier version gets the close alone.
pub const WATCH_FAILED_VERSION: u32 = 2;

/// The build text that this end sends in its `hello`.
///
/// It is the build text of the build crate: the package version, the
/// commit, and the changed-tree mark. Two builds of one version and two
/// commits thus read as two builds.
pub const BUILD: &str = lptr_build::BUILD;

/// The bound of the `hello` exchange of one connection.
///
/// Both ends send their `hello` at once, so a live peer answers in far
/// less time. A peer that stays silent loses the connection.
///
/// This bound stays because the exchange comes before any request. No
/// Controller can hold it back with its credit, so only a stalled peer
/// passes the bound.
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(5);

/// A range of holder protocol versions, both ends included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionRange {
    /// The lowest version.
    pub min: u32,
    /// The highest version.
    pub max: u32,
}

impl VersionRange {
    /// Return the highest version that both ranges hold.
    ///
    /// The answer is nothing when the ranges do not meet. The two ends
    /// then refuse the connection with `holder_version`.
    pub fn common_max(self, other: VersionRange) -> Option<u32> {
        let low = self.min.max(other.min);
        let high = self.max.min(other.max);
        (low <= high).then_some(high)
    }
}

impl fmt::Display for VersionRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}..={}", self.min, self.max)
    }
}

/// What the `hello` exchange of one connection agreed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Agreed {
    /// The holder protocol version of the connection.
    pub version: u32,
    /// The range of the peer.
    pub peer: VersionRange,
    /// The build text of the peer.
    pub peer_build: String,
}

/// The path of the holder socket in a data directory.
pub fn socket_path(data_dir: &Path) -> PathBuf {
    data_dir.join(SOCKET_NAME)
}

/// The path of the holder lock in a data directory.
pub fn lock_path(data_dir: &Path) -> PathBuf {
    data_dir.join(LOCK_NAME)
}

/// Create the data directory when it is missing, and set its mode to 0700.
///
/// The Service keeps the same mode on the directory. The holder sets it
/// too, so a holder that starts first never binds in an open directory.
pub fn ensure_data_dir(data_dir: &Path) -> Result<(), HolderError> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(data_dir)
        .map_err(io_error("create the data directory", data_dir))?;
    fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700))
        .map_err(io_error("set the mode of the data directory", data_dir))
}

/// The exclusive lock of one holder.
///
/// The lock stays held while the value lives. The process exit releases
/// it too, so a holder that dies leaves no stale lock.
#[derive(Debug)]
pub struct HolderLock {
    /// The open lock file. The advisory lock belongs to this handle.
    _file: File,
}

impl HolderLock {
    /// The descriptor of the lock, for the restart in place.
    pub fn raw_fd(&self) -> std::os::fd::RawFd {
        std::os::fd::AsRawFd::as_raw_fd(&self._file)
    }

    /// Take the lock that the image before a restart in place held.
    ///
    /// The lock of `flock(2)` belongs to the open file, and it stays
    /// across `execve(2)`. The descriptor thus still holds it.
    pub fn from_fd(fd: OwnedFd) -> Self {
        Self {
            _file: File::from(fd),
        }
    }
}

/// Take the holder lock of a data directory.
///
/// The answer is nothing when another process holds the lock. That
/// process is the holder of the data directory.
pub fn take_lock(data_dir: &Path) -> Result<Option<HolderLock>, HolderError> {
    let path = lock_path(data_dir);
    let file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(io_error("open the holder lock", &path))?;
    // A lock file of an earlier run can carry another mode.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .map_err(io_error("set the mode of the holder lock", &path))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(HolderLock { _file: file })),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(source)) => Err(HolderError::Io {
            context: format!("lock {}", path.display()),
            source,
        }),
    }
}

/// Report whether a holder holds the lock of a data directory.
///
/// The call takes the lock in shared mode for an instant and gives it
/// back. A free lock means that no holder runs, so a caller can answer
/// "no holder" with no connect. Under a socket unit, a connect starts a
/// holder. Every connect that must not start one thus tests the lock
/// first.
///
/// A missing lock file is a free lock. The call never creates the file.
/// The shared lock and the exclusive lock of [`take_lock`] are both
/// `flock(2)` locks on Linux and on macOS. The two calls thus exclude each
/// other, also inside one process.
pub fn lock_held(data_dir: &Path) -> Result<bool, HolderError> {
    let path = lock_path(data_dir);
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(source) => {
            return Err(HolderError::Io {
                context: format!("open the holder lock {}", path.display()),
                source,
            });
        }
    };
    match file.try_lock_shared() {
        // The close of the file gives the shared lock back.
        Ok(()) => Ok(false),
        Err(fs::TryLockError::WouldBlock) => Ok(true),
        Err(fs::TryLockError::Error(source)) => Err(HolderError::Io {
            context: format!("test the holder lock {}", path.display()),
            source,
        }),
    }
}

/// Bind the holder socket and set its mode to 0600.
///
/// The call removes a stale socket file first. The lock argument proves
/// that this process holds the holder lock, so no live holder loses its
/// socket.
pub fn bind(data_dir: &Path, _lock: &HolderLock) -> Result<UnixListener, HolderError> {
    let path = socket_path(data_dir);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(HolderError::Io {
                context: format!("remove the stale socket {}", path.display()),
                source,
            });
        }
    }
    let listener = UnixListener::bind(&path).map_err(io_error("bind the holder socket", &path))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .map_err(io_error("set the mode of the holder socket", &path))?;
    Ok(listener)
}

/// Take the listening socket that systemd passed to the holder.
///
/// The socket unit owns the socket file, so the call removes no file and
/// sets no mode. The unit sets the mode 0600 (`SocketMode=`). The lock
/// argument proves that this process holds the holder lock, as for
/// [`bind`]. A holder with this listener never calls [`remove_socket`].
pub fn inherited_listener(fd: OwnedFd, _lock: &HolderLock) -> Result<UnixListener, HolderError> {
    let listener = std::os::unix::net::UnixListener::from(fd);
    listener
        .set_nonblocking(true)
        .map_err(|source| HolderError::Io {
            context: "set the socket of systemd non-blocking".to_string(),
            source,
        })?;
    UnixListener::from_std(listener).map_err(|source| HolderError::Io {
        context: "register the socket of systemd".to_string(),
        source,
    })
}

/// Remove the holder socket file.
///
/// The holder calls this at its end, while it still holds the lock. A
/// socket file that is already gone is no error. An activated holder
/// never calls it: the socket unit owns the file.
pub fn remove_socket(data_dir: &Path) {
    let _ = fs::remove_file(socket_path(data_dir));
}

/// Check that the peer of a connection runs as the expected user.
///
/// The check reads the credentials of the kernel, and it reads no byte
/// of the connection. A caller drops a refused connection at once. A
/// peer of another user then gets no byte, and this end reads no byte of
/// it.
pub fn check_peer(stream: &UnixStream, expected_uid: u32) -> Result<(), HolderError> {
    let credentials = stream.peer_cred().map_err(|source| HolderError::Io {
        context: "read the credentials of the peer".to_string(),
        source,
    })?;
    if credentials.uid() != expected_uid {
        return Err(HolderError::ForeignPeer {
            uid: credentials.uid(),
        });
    }
    Ok(())
}

/// A watch of the peer close of one local connection.
///
/// The watch reads no byte. The messages that wait in the socket thus
/// keep their order for the reader. It watches a copy of the
/// descriptor, which the reactor registers on its own. The readiness of
/// the copy is thus apart from the readiness of the connection. A clear
/// on the copy therefore never stalls a read of the connection.
///
/// The holder watches a client while its keys wait for room. The Service
/// watches its local client while a message waits for the credit of the
/// Target.
#[derive(Debug)]
pub struct CloseWatch {
    /// The registered copy of the descriptor. A copy that the reactor
    /// did not take gives no watch.
    copy: Option<AsyncFd<OwnedFd>>,
}

impl CloseWatch {
    /// Watch the peer close of one connection.
    ///
    /// The call runs inside a runtime with the I/O driver. A copy that
    /// the system or the reactor refuses gives a watch that never ends.
    /// The caller then waits as it did without the watch.
    pub fn new(connection: &UnixStream) -> Self {
        let copy = connection
            .as_fd()
            .try_clone_to_owned()
            .and_then(|copy| AsyncFd::with_interest(copy, Interest::READABLE))
            .ok();
        Self { copy }
    }

    /// Wait until the peer closes its end of the connection.
    ///
    /// A socket with unread messages is readable at once. The wait then
    /// clears that state on the copy alone, and it waits for the next
    /// change of the socket. New data wakes it once more. The close of
    /// the peer sets the read-closed state and ends the wait. The wait
    /// is cancel safe, and a later call watches on.
    ///
    /// The read-closed state comes from `EPOLLRDHUP` or `EPOLLHUP` on
    /// Linux, and from `EV_EOF` of the read filter on macOS.
    pub async fn closed(&self) {
        let Some(copy) = &self.copy else {
            return std::future::pending().await;
        };
        loop {
            let Ok(mut guard) = copy.readable().await else {
                return std::future::pending().await;
            };
            if guard.ready().is_read_closed() {
                return;
            }
            // Nothing reads through the copy. The clear only makes the
            // copy wait for the next change of the socket.
            guard.clear_ready();
        }
    }
}

/// Wait until the peer closes its end of a connection.
///
/// The call sets up a [`CloseWatch`] at its first poll and waits on it.
/// A caller that polls it only when it must wait thus never copies the
/// descriptor on the fast path.
pub async fn peer_closed(connection: &UnixStream) {
    CloseWatch::new(connection).closed().await;
}

/// Read one message of the session protocol.
pub async fn read_msg<R>(reader: &mut R) -> Result<SessionMsg, HolderError>
where
    R: AsyncRead + Unpin,
{
    let body = lptr_ipc::read_frame(reader).await.map_err(frame_error)?;
    Ok(session_msg::decode(&body)?)
}

/// Write one message of the session protocol.
pub async fn write_msg<W>(writer: &mut W, msg: &SessionMsg) -> Result<(), HolderError>
where
    W: AsyncWrite + Unpin,
{
    let body = session_msg::encode(msg)?;
    lptr_ipc::write_frame(writer, &body)
        .await
        .map_err(frame_error)?;
    writer.flush().await.map_err(|source| HolderError::Io {
        context: "flush the holder connection".to_string(),
        source,
    })
}

/// Run the `hello` exchange of one connection.
///
/// Both ends call this at the start of a connection. Each end sends its
/// range, reads the range of the peer, and picks the highest version that
/// both ranges hold. The exchange carries the bound [`HELLO_TIMEOUT`].
///
/// A peer range that does not meet `ours` fails the exchange with
/// [`HolderError::Version`], and the caller closes the connection. A
/// first message that is no `hello` fails the exchange too.
pub async fn exchange_hello<S>(stream: &mut S, ours: VersionRange) -> Result<Agreed, HolderError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    exchange_hello_as(stream, ours, BUILD).await
}

/// Run the `hello` exchange as [`exchange_hello`] does, with the build
/// text `build` in the own `hello`.
pub async fn exchange_hello_as<S>(
    stream: &mut S,
    ours: VersionRange,
    build: &str,
) -> Result<Agreed, HolderError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let exchange = async {
        let hello = SessionMsg::Hello {
            min: ours.min,
            max: ours.max,
            build: build.to_string(),
        };
        write_msg(stream, &hello).await?;
        match read_msg(stream).await? {
            SessionMsg::Hello { min, max, build } => {
                let peer = VersionRange { min, max };
                let version = ours
                    .common_max(peer)
                    .ok_or(HolderError::Version { ours, peer })?;
                Ok(Agreed {
                    version,
                    peer,
                    peer_build: build,
                })
            }
            other => Err(HolderError::Unexpected {
                got: other.kind(),
                expected: "hello",
            }),
        }
    };
    tokio::time::timeout(HELLO_TIMEOUT, exchange)
        .await
        .map_err(|_| HolderError::Timeout {
            waited: HELLO_TIMEOUT,
        })?
}

/// Read and drop every byte that a peer still sends, up to the end.
///
/// A test reads the end of a closed connection with it.
#[cfg(test)]
async fn read_to_end<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).await?;
    Ok(rest)
}

/// Map a frame error of the IPC codec.
fn frame_error(error: lptr_ipc::CodecError) -> HolderError {
    match error {
        lptr_ipc::CodecError::ConnectionClosed => HolderError::Closed,
        other => HolderError::Frame(other),
    }
}

/// Build the mapper of one failed file operation.
fn io_error(action: &'static str, path: &Path) -> impl FnOnce(io::Error) -> HolderError {
    let context = format!("{action} {}", path.display());
    move |source| HolderError::Io { context, source }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::holder::{Holder, serve_connection};
    use crate::session_msg::{ERR_HOLDER_VERSION, HolderState};
    use crate::spawn::service_uid;
    use std::os::fd::AsFd;

    /// Open one local connection and return its two ends.
    ///
    /// The ends belong to this process, so the kernel names this user as
    /// the peer of each end.
    async fn connected() -> (UnixStream, UnixStream) {
        let dir = tempfile::tempdir().expect("the temporary directory must open");
        let path = dir.path().join("probe.sock");
        let listener = UnixListener::bind(&path).expect("the probe socket must bind");
        let (client, accepted) = tokio::join!(UnixStream::connect(&path), listener.accept());
        let client = client.expect("the connect must pass");
        let (server, _) = accepted.expect("the accept must pass");
        (client, server)
    }

    /// Read the mode bits of a path.
    fn mode(path: &Path) -> u32 {
        fs::metadata(path)
            .expect("the path must exist")
            .permissions()
            .mode()
            & 0o7777
    }

    /// The `hello` range rule picks the common maximum or refuses.
    ///
    /// The table covers equal ranges, overlapping ranges in both orders,
    /// and ranges that do not meet. The socket part runs the exchange
    /// against the connection handler of the holder, whose range is
    /// 1..=4. A client of 1..=5 agrees on version 4, and a client of 1..=1
    /// on version 1. A client of 5..=5 gets the error code
    /// `holder_version`, and the holder closes the connection.
    ///
    /// Falsification: let `common_max` answer `self.max`. The ranges
    /// 1..=2 and 2..=3 then give 2 from one side only. The ranges 1..=1
    /// and 2..=2 give a version, and the table goes RED.
    #[tokio::test]
    async fn hello_ranges() {
        let range = |min, max| VersionRange { min, max };
        let table = [
            (range(1, 1), range(1, 1), Some(1)),
            (range(1, 2), range(2, 3), Some(2)),
            (range(2, 3), range(1, 2), Some(2)),
            (range(1, 5), range(3, 4), Some(4)),
            (range(1, 1), range(2, 2), None),
            (range(2, 2), range(1, 1), None),
        ];
        for (ours, theirs, expected) in table {
            assert_eq!(
                ours.common_max(theirs),
                expected,
                "the common maximum of {ours} and {theirs}"
            );
            assert_eq!(
                theirs.common_max(ours),
                expected,
                "the rule must be the same from both ends: {theirs} and {ours}"
            );
        }
        assert_eq!(HOLDER_PROTOCOL, range(1, 4), "the holder range");

        // Clients with a range that meets the holder range.
        for (ours, expected) in [(range(1, 5), 4), (range(1, 1), 1)] {
            let (mut client, server) = connected().await;
            let holder = tokio::spawn(serve_connection(Holder::for_tests(), server, service_uid()));
            let agreed = exchange_hello(&mut client, ours)
                .await
                .expect("the ranges meet");
            assert_eq!(
                agreed.version, expected,
                "the common maximum of {ours} and 1..=4"
            );
            assert_eq!(agreed.peer, HOLDER_PROTOCOL);
            assert_eq!(agreed.peer_build, BUILD);
            drop(client);
            holder.await.expect("the handler must end");
        }

        // A client with a range that does not meet the holder range.
        let (mut client, server) = connected().await;
        let holder = tokio::spawn(serve_connection(Holder::for_tests(), server, service_uid()));
        let error = exchange_hello(&mut client, range(5, 5))
            .await
            .expect_err("the ranges do not meet");
        match &error {
            HolderError::Version { ours, peer } => {
                assert_eq!(*ours, range(5, 5));
                assert_eq!(*peer, HOLDER_PROTOCOL);
            }
            other => panic!("expected the version refusal, got {other:?}"),
        }
        assert_eq!(error.code(), Some(ERR_HOLDER_VERSION));
        tokio::time::timeout(Duration::from_secs(5), holder)
            .await
            .expect("the holder must close the connection at once")
            .expect("the handler must end");
        let rest = read_to_end(&mut client).await.expect("the read must end");
        assert!(
            rest.is_empty(),
            "the holder must send nothing after its hello: {rest:?}"
        );
    }

    /// A peer of another user gets no byte, and the holder reads no byte.
    ///
    /// The expected user of the check is the test hook. The case passes
    /// a user ID that differs from the user of the peer. A second handle
    /// of the holder end keeps the connection open. It then shows that
    /// the whole `hello` of the peer is still unread after the refusal.
    /// A control connection with the right user gets the `hello` of the
    /// holder.
    ///
    /// The mode part binds a real holder socket in a fresh data
    /// directory. The directory has the mode 0700, and the socket and the
    /// lock file have the mode 0600.
    ///
    /// Falsification: remove the call of `check_peer` in
    /// `serve_connection`. The holder then reads the `hello` of the
    /// peer and answers it, and the unread-bytes assertion goes RED.
    #[tokio::test]
    async fn foreign_uid_refused() {
        let hello = SessionMsg::Hello {
            min: 1,
            max: 1,
            build: "peer".to_string(),
        };

        let (mut client, server) = connected().await;
        write_msg(&mut client, &hello)
            .await
            .expect("the hello must go out");
        let sent = {
            let body = session_msg::encode(&hello).expect("the hello must encode");
            4 + body.len()
        };
        let spy = server
            .as_fd()
            .try_clone_to_owned()
            .expect("the second handle must open");
        let foreign = service_uid().wrapping_add(1);
        tokio::time::timeout(
            Duration::from_secs(5),
            serve_connection(Holder::for_tests(), server, foreign),
        )
        .await
        .expect("the refusal must not wait for the peer");

        // The holder read no byte: the whole hello is still in the socket.
        let spy = std::os::unix::net::UnixStream::from(spy);
        spy.set_nonblocking(true)
            .expect("the second handle must turn non-blocking");
        let mut unread = vec![0u8; sent + 16];
        let got = std::io::Read::read(&mut &spy, &mut unread).expect("the bytes must be there");
        assert_eq!(got, sent, "the holder must read no byte of the peer");

        // The holder wrote no byte, and the connection closes with the
        // last handle.
        drop(spy);
        let rest = tokio::time::timeout(Duration::from_secs(5), read_to_end(&mut client))
            .await
            .expect("the connection must close")
            .expect("the read must end");
        assert!(
            rest.is_empty(),
            "a peer of another user must get no byte: {rest:?}"
        );

        // The control: the right user gets the hello of the holder.
        let (mut client, server) = connected().await;
        let holder = tokio::spawn(serve_connection(Holder::for_tests(), server, service_uid()));
        let agreed = exchange_hello(&mut client, HOLDER_PROTOCOL)
            .await
            .expect("the user of the peer matches");
        assert_eq!(agreed.version, HOLDER_PROTOCOL.max);
        write_msg(&mut client, &SessionMsg::SessionList { controller: None })
            .await
            .expect("the request must go out");
        let answer = read_msg(&mut client).await.expect("the answer must come");
        assert_eq!(
            answer,
            SessionMsg::Sessions {
                holder: HolderState::Running,
                list: Vec::new(),
                children: Vec::new(),
                more: false,
            }
        );
        holder.await.expect("the handler must end");

        // The modes of the files of a real holder.
        let tmp = tempfile::tempdir().expect("the temporary directory must open");
        let data_dir = tmp.path().join("data");
        ensure_data_dir(&data_dir).expect("the data directory must exist");
        let lock = take_lock(&data_dir)
            .expect("the lock must open")
            .expect("no other holder runs");
        let listener = bind(&data_dir, &lock).expect("the socket must bind");
        assert_eq!(mode(&data_dir), 0o700, "the data directory mode");
        assert_eq!(mode(&socket_path(&data_dir)), 0o600, "the socket mode");
        assert_eq!(mode(&lock_path(&data_dir)), 0o600, "the lock file mode");
        assert!(
            take_lock(&data_dir).expect("the lock must open").is_none(),
            "a second holder must lose the lock"
        );

        // A directory with a wider mode gets the mode 0700.
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o755))
            .expect("the mode must change");
        ensure_data_dir(&data_dir).expect("the data directory must exist");
        assert_eq!(mode(&data_dir), 0o700, "the holder must narrow the mode");

        drop(listener);
        remove_socket(&data_dir);
        drop(lock);
        assert!(
            take_lock(&data_dir).expect("the lock must open").is_some(),
            "the lock must be free after the holder"
        );
    }
}
