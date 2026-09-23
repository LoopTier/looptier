//! The session holder.
//!
//! The holder is one process per data directory, apart from the Service.
//! It owns the terminal sessions of the Point, so it outlives a detach, a
//! lost Session, and a restart of the Service. The `lptr` binary runs it
//! as the hidden subcommand `holder`. The Service starts it through
//! [`crate::client::connect_or_start`] and never stops it.
//!
//! The holder answers on [`socket::SOCKET_NAME`] in the data directory.
//! Each connection starts with the user check and the `hello` exchange of
//! [`socket`]. One request follows. A request that this holder does not
//! serve closes the connection. The holder stays resident with zero
//! terminal sessions, and it ends on SIGTERM or SIGINT. No state of the
//! holder is written to a file.

pub mod socket;

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::net::UnixStream;
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinSet;

use crate::session_msg::{ERR_HOLDER_VERSION, HolderState, SessionMsg, SessionMsgError};
use crate::spawn::{SpawnError, service_uid};
use socket::{HolderLock, VersionRange};

/// The bound for the first request after the `hello` exchange.
///
/// The value equals the pre-request bound of the IPC socket of the
/// Service. The Service sends its request at once, so a connection
/// without a request is a stalled peer.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The bound of one answer write.
///
/// A peer that reads nothing loses the connection after this time. The
/// other connections of the holder do not wait for it.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// The pause after a failed accept.
///
/// A full descriptor table fails every accept. The pause keeps the loop
/// from a busy spin until a descriptor is free again.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// The bound for the tasks of the runtime at the end of the holder.
const SHUTDOWN_BOUND: Duration = Duration::from_secs(1);

/// Run the session holder of one data directory.
///
/// The call takes the holder lock first. When another holder holds it,
/// the call returns at once without an error. The lock decides a race of
/// two starts, and the loser exits quietly. The winner binds the socket
/// and serves until SIGTERM or SIGINT. At the end it removes the socket
/// file while it still holds the lock.
///
/// The call builds its own runtime, so the caller runs it outside one.
pub fn run(data_dir: &Path) -> Result<(), HolderError> {
    socket::ensure_data_dir(data_dir)?;
    let Some(lock) = socket::take_lock(data_dir)? else {
        return Ok(());
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|source| HolderError::Io {
            context: "build the holder runtime".to_string(),
            source,
        })?;
    let result = runtime.block_on(serve(data_dir, &lock, service_uid()));
    runtime.shutdown_timeout(SHUTDOWN_BOUND);
    socket::remove_socket(data_dir);
    drop(lock);
    result
}

/// Accept connections until SIGTERM or SIGINT.
///
/// The signal handlers exist before the socket. A signal that comes
/// after the bind therefore always ends the loop in order.
async fn serve(data_dir: &Path, lock: &HolderLock, expected_uid: u32) -> Result<(), HolderError> {
    let mut terminate = signal(SignalKind::terminate()).map_err(|source| HolderError::Io {
        context: "listen for SIGTERM".to_string(),
        source,
    })?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(|source| HolderError::Io {
        context: "listen for SIGINT".to_string(),
        source,
    })?;
    let listener = socket::bind(data_dir, lock)?;
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = terminate.recv() => break,
            _ = interrupt.recv() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    connections.spawn(serve_connection(stream, expected_uid));
                }
                Err(_) => tokio::time::sleep(ACCEPT_BACKOFF).await,
            },
            // Collect the tasks that ended, so the set stays small.
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    // No terminal session exists in this holder, so no pty needs a close.
    connections.shutdown().await;
    Ok(())
}

/// Serve one connection of the holder socket.
///
/// The user check runs before any read. A peer of another user loses the
/// connection at once: this end reads no byte and sends no byte. The
/// `hello` exchange follows, then one request. `session_list` gets the
/// list of the terminal sessions. Every other message closes the
/// connection.
///
/// `expected_uid` is the user of the holder. A test passes another value
/// to reach the refusal.
pub(crate) async fn serve_connection(stream: UnixStream, expected_uid: u32) {
    if socket::check_peer(&stream, expected_uid).is_err() {
        return;
    }
    let mut stream = stream;
    if socket::exchange_hello(&mut stream, socket::HOLDER_PROTOCOL)
        .await
        .is_err()
    {
        return;
    }
    let request = match tokio::time::timeout(REQUEST_TIMEOUT, socket::read_msg(&mut stream)).await {
        Ok(Ok(request)) => request,
        _ => return,
    };
    if let SessionMsg::SessionList { .. } = request {
        // This holder keeps no terminal session yet, so the list is
        // empty.
        let answer = SessionMsg::Sessions {
            holder: HolderState::Running,
            list: Vec::new(),
            more: false,
        };
        let _ = tokio::time::timeout(WRITE_TIMEOUT, socket::write_msg(&mut stream, &answer)).await;
    }
}

/// Why the holder or its client failed.
#[derive(Debug, thiserror::Error)]
pub enum HolderError {
    /// An operation of the operating system failed.
    #[error("{context}: {source}")]
    Io {
        /// What the holder or the client did.
        context: String,
        /// The error of the operating system.
        #[source]
        source: io::Error,
    },

    /// No holder answers on the socket of the data directory.
    #[error("no session holder answers at {}", path.display())]
    NotRunning {
        /// The path of the holder socket.
        path: PathBuf,
    },

    /// A started holder did not answer inside the bound.
    #[error("no session holder answered within {} ms of the start", waited.as_millis())]
    StartTimeout {
        /// The bound of the wait.
        waited: Duration,
    },

    /// The two holder protocol ranges do not meet.
    #[error("the holder protocol ranges do not meet: this end {ours}, the peer {peer}")]
    Version {
        /// The range of this end.
        ours: VersionRange,
        /// The range of the peer.
        peer: VersionRange,
    },

    /// The peer runs as another user.
    #[error("the peer runs as user {uid}, not as the user of this process")]
    ForeignPeer {
        /// The user ID of the peer.
        uid: u32,
    },

    /// The peer closed the connection.
    #[error("the peer closed the connection")]
    Closed,

    /// The peer did not answer inside the bound.
    #[error("the peer did not answer within {} ms", waited.as_millis())]
    Timeout {
        /// The bound of the wait.
        waited: Duration,
    },

    /// The peer sent a message out of order.
    #[error("the peer sent {got} where {expected} belongs")]
    Unexpected {
        /// The type word of the message that came.
        got: &'static str,
        /// The type word of the message that belongs there.
        expected: &'static str,
    },

    /// A frame of the connection failed.
    #[error("the holder frame failed: {0}")]
    Frame(#[source] lptr_ipc::CodecError),

    /// A message failed the codec of the session protocol.
    #[error(transparent)]
    Message(#[from] SessionMsgError),

    /// The start of a holder could not plan the close of the inherited
    /// descriptors.
    #[error("the holder start cannot close the inherited descriptors: {0}")]
    Descriptors(#[source] SpawnError),
}

impl HolderError {
    /// The error code of the session protocol for this error.
    ///
    /// Only the version refusal has a code of its own. The caller maps
    /// every other error by its own rule.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Version { .. } => Some(ERR_HOLDER_VERSION),
            _ => None,
        }
    }
}
