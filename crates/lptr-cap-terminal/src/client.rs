//! The client end of the session holder socket.
//!
//! The Service connects to the holder of its data directory. When no
//! holder answers, the Service starts one and connects again. The holder
//! lock decides a race of two starts, so every caller reaches the one
//! holder. The start calls no service manager: it forks, calls `setsid`,
//! and runs the binary again as `holder`.

use std::io;
use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::holder::HolderError;
use crate::holder::socket::{self, Agreed, HOLDER_PROTOCOL};
use crate::session_msg::{SessionMsg, SessionSummary};
use crate::spawn::{DescriptorSweep, reset_signals, service_uid};

/// The bound of the wait for a started holder.
///
/// A holder binds its socket within milliseconds of its start. The bound
/// covers a loaded host, and a caller never waits longer for a holder.
pub const START_BOUND: Duration = Duration::from_secs(5);

/// The pause between two connect attempts after a start.
const RETRY_STEP: Duration = Duration::from_millis(20);

/// One open connection to the session holder.
///
/// The user check and the `hello` exchange passed. The next message of
/// this end is one request of the session protocol.
#[derive(Debug)]
pub struct HolderConnection {
    /// The connection.
    stream: UnixStream,
    /// What the `hello` exchange agreed.
    agreed: Agreed,
    /// The process ID of the holder, as the kernel reports it.
    holder_pid: Option<i32>,
}

impl HolderConnection {
    /// The holder protocol version of this connection.
    pub fn version(&self) -> u32 {
        self.agreed.version
    }

    /// The build text of the holder.
    pub fn holder_build(&self) -> &str {
        &self.agreed.peer_build
    }

    /// The process ID of the holder, when the kernel reports one.
    pub fn holder_pid(&self) -> Option<i32> {
        self.holder_pid
    }

    /// Report whether the holder of this connection serves the start
    /// form and the key-sequence input.
    pub fn serves_programs(&self) -> bool {
        self.agreed.version >= socket::PROGRAM_VERSION
    }

    /// Send one message to the holder.
    ///
    /// A message of a later holder protocol version never goes out on
    /// this connection. The call then gives [`HolderError::NeedsVersion`]
    /// with the code `holder_version`. An older holder would read the
    /// start form as a plain `session_new` and start a shell.
    pub async fn send(&mut self, msg: &SessionMsg) -> Result<(), HolderError> {
        let needed = msg.needs_version();
        if needed > self.agreed.version {
            return Err(HolderError::NeedsVersion {
                needed,
                agreed: self.agreed.version,
            });
        }
        socket::write_msg(&mut self.stream, msg).await
    }

    /// Write keys to the pane of one session, and wait for the answer.
    ///
    /// `session` is a selector: a name, or `$` and an ID. `data` holds at
    /// most [`MAX_DATA_BYTES`](crate::session_msg::MAX_DATA_BYTES). The
    /// answer is the session ID. An `error` of the holder gives its code
    /// in [`InputError::Holder`]: `input_stalled` or `session_not_found`.
    /// More calls may follow on the same connection, in order. A holder
    /// before protocol version 3 gets nothing.
    pub async fn input(&mut self, session: &str, data: Vec<u8>) -> Result<String, InputError> {
        self.send(&SessionMsg::SessionInput {
            session: session.to_string(),
            data,
        })
        .await?;
        match self.recv().await? {
            SessionMsg::SessionInputDone { session } => Ok(session),
            SessionMsg::Error { code, .. } => Err(InputError::Holder(code)),
            other => Err(InputError::Connection(HolderError::Unexpected {
                got: other.kind(),
                expected: "session_input_done",
            })),
        }
    }

    /// Ask the holder to stop, and read its answer.
    ///
    /// The holder lists its sessions of both kinds and decides in one
    /// step: with `dry_run` it stops nothing. Else it stops with `force`,
    /// and also when no session runs. The answer holds the list and the
    /// decision. A stopped holder closes every pty and then ends. A
    /// holder before protocol version 4 gets nothing (see
    /// [`HolderConnection::send`]). An `error` of the holder gives
    /// [`StopError::Holder`] with its code.
    pub async fn stop(
        &mut self,
        force: bool,
        dry_run: bool,
    ) -> Result<HolderStopAnswer, StopError> {
        self.send(&SessionMsg::HolderStop { force, dry_run })
            .await?;
        let sessions = self.read_list().await?;
        match self.recv().await? {
            SessionMsg::HolderStopped { stopped, .. } => Ok(HolderStopAnswer { sessions, stopped }),
            other => Err(StopError::Connection(HolderError::Unexpected {
                got: other.kind(),
                expected: "holder_stopped",
            })),
        }
    }

    /// Ask the holder to run the checks of a restart to `exe` alone, and
    /// read the result and the sessions.
    ///
    /// The answer is the error code of the check that failed, or nothing,
    /// and the sessions of both kinds. A holder before protocol version 4
    /// gets nothing (see [`HolderConnection::send`]).
    pub async fn restart_check(
        &mut self,
        exe: &str,
    ) -> Result<(Option<String>, Vec<SessionSummary>), StopError> {
        self.send(&SessionMsg::HolderRestart {
            exe: exe.to_string(),
            force: false,
            dry_run: true,
        })
        .await?;
        let code = match self.recv().await? {
            SessionMsg::HolderRestartChecked { code, .. } => code,
            SessionMsg::Error { code, .. } => return Err(StopError::Holder(code)),
            other => {
                return Err(StopError::Connection(HolderError::Unexpected {
                    got: other.kind(),
                    expected: "holder_restart_checked",
                }));
            }
        };
        let sessions = self.read_list().await?;
        Ok((code, sessions))
    }

    /// Ask the holder for its sessions, and read the list.
    ///
    /// The list holds the sessions of both kinds, in the order of their
    /// start. Every holder protocol version serves it. An `error` of the
    /// holder gives [`StopError::Holder`] with its code.
    pub async fn list(&mut self) -> Result<Vec<SessionSummary>, StopError> {
        self.send(&SessionMsg::SessionList { controller: None })
            .await?;
        self.read_list().await
    }

    /// Read one list answer: a `sessions` and its `sessions_more` parts.
    async fn read_list(&mut self) -> Result<Vec<SessionSummary>, StopError> {
        let mut sessions = Vec::new();
        let mut listed = false;
        loop {
            let (list, more) = match self.recv().await? {
                SessionMsg::Sessions { list, more, .. } if !listed => (list, more),
                SessionMsg::SessionsMore { list, more, .. } if listed => (list, more),
                SessionMsg::Error { code, .. } if !listed => return Err(StopError::Holder(code)),
                other => {
                    return Err(StopError::Connection(HolderError::Unexpected {
                        got: other.kind(),
                        expected: "sessions",
                    }));
                }
            };
            listed = true;
            sessions.extend(list);
            if !more {
                return Ok(sessions);
            }
        }
    }

    /// Receive one message from the holder.
    pub async fn recv(&mut self) -> Result<SessionMsg, HolderError> {
        socket::read_msg(&mut self.stream).await
    }

    /// Take the connection, for a relay that copies frames itself.
    pub fn into_stream(self) -> UnixStream {
        self.stream
    }
}

/// The answer of a holder to `holder_stop`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolderStopAnswer {
    /// The sessions of the holder, of both kinds, at the decision.
    pub sessions: Vec<SessionSummary>,
    /// Whether the holder stops.
    pub stopped: bool,
}

/// Why a holder stop or a holder list got no answer.
#[derive(Debug, thiserror::Error)]
pub enum StopError {
    /// The holder answered an `error` with this code.
    #[error("the holder refused the request: {0}")]
    Holder(String),
    /// The connection failed or carried a message out of order.
    #[error(transparent)]
    Connection(#[from] HolderError),
}

/// Why a key-sequence input did not reach the pane.
#[derive(Debug, thiserror::Error)]
pub enum InputError {
    /// The holder answered with an error code of the session protocol.
    #[error("the holder refused the input: {0}")]
    Holder(String),
    /// The connection failed, or the holder runs an older protocol.
    #[error(transparent)]
    Connection(#[from] HolderError),
}

/// Connect to the running holder of a data directory.
///
/// The call starts no holder. It tests the holder lock first: a free lock
/// gives [`HolderError::NotRunning`] with no connect. Under a socket unit
/// a connect would start a holder. The test thus keeps every caller of
/// this call from a start. A missing socket and a socket without a listener
/// give the same error. The call checks that the holder runs as the user
/// of this process, then runs the `hello` exchange.
pub async fn connect(data_dir: &Path) -> Result<HolderConnection, HolderError> {
    if !socket::lock_held(data_dir)? {
        return Err(HolderError::NotRunning {
            path: socket::socket_path(data_dir),
        });
    }
    connect_socket(data_dir).await
}

/// Connect to the holder socket of a data directory, with no lock test.
///
/// Under a socket unit, this connect starts the holder. systemd holds the
/// listening socket, and it starts the holder at the first connect. A
/// caller that may start a holder uses this call. A missing socket and a
/// socket without a listener give [`HolderError::NotRunning`].
pub async fn connect_socket(data_dir: &Path) -> Result<HolderConnection, HolderError> {
    let path = socket::socket_path(data_dir);
    let stream = match UnixStream::connect(&path).await {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Err(HolderError::NotRunning { path });
        }
        Err(source) => {
            return Err(HolderError::Io {
                context: format!("connect to {}", path.display()),
                source,
            });
        }
    };
    socket::check_peer(&stream, service_uid())?;
    let holder_pid = stream
        .peer_cred()
        .ok()
        .and_then(|credentials| credentials.pid());
    let mut stream = stream;
    let agreed = socket::exchange_hello(&mut stream, HOLDER_PROTOCOL).await?;
    Ok(HolderConnection {
        stream,
        agreed,
        holder_pid,
    })
}

/// The process ID of the peer of the holder socket of a data directory.
///
/// The call connects and reads the credentials of the kernel. It runs no
/// `hello` exchange and sends no byte, so a holder of any protocol range
/// answers. A peer of another user fails with
/// [`HolderError::ForeignPeer`]. A missing socket and a socket without a
/// listener give [`HolderError::NotRunning`]. The answer is nothing when
/// the kernel names no process.
pub async fn socket_peer_pid(data_dir: &Path) -> Result<Option<i32>, HolderError> {
    let path = socket::socket_path(data_dir);
    let stream = match UnixStream::connect(&path).await {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            return Err(HolderError::NotRunning { path });
        }
        Err(source) => {
            return Err(HolderError::Io {
                context: format!("connect to {}", path.display()),
                source,
            });
        }
    };
    socket::check_peer(&stream, service_uid())?;
    Ok(stream
        .peer_cred()
        .ok()
        .and_then(|credentials| credentials.pid()))
}

/// Connect to the holder of a data directory, and start one when none
/// answers.
///
/// `exe` is the `lptr` binary; the Service passes its own path. The call
/// connects first. When no holder answers, it starts `exe --data-dir
/// <data-dir> holder`. It then connects again every 20 milliseconds until
/// [`START_BOUND`] passes. Two callers can start two holders at once. The
/// holder lock lets one of them run, and the other exits at once.
///
/// A started process that ends while no socket answers gets one more
/// start. That covers the handover from a holder that just stopped. The
/// new holder can meet the lock of the old one and exit. The old one then
/// lets the lock go. When no holder answers within the bound, the
/// error names the exit of the last started process, if it ended.
pub async fn connect_or_start(
    data_dir: &Path,
    exe: &Path,
) -> Result<HolderConnection, HolderError> {
    // The call may start a holder, so it needs no lock test. The test
    // would also take the shared lock at the lock take of the started
    // holder. That holder would then exit.
    match connect_socket(data_dir).await {
        Err(HolderError::NotRunning { .. }) => {}
        other => return other,
    }
    let mut exited = start(data_dir, exe)?;
    let mut retried = false;
    let deadline = Instant::now() + START_BOUND;
    loop {
        match connect_socket(data_dir).await {
            Err(HolderError::NotRunning { .. }) if Instant::now() < deadline => {
                if !retried && exited.try_recv().is_ok() {
                    retried = true;
                    exited = start(data_dir, exe)?;
                }
                tokio::time::sleep(RETRY_STEP).await;
            }
            Err(HolderError::NotRunning { .. }) => {
                return Err(match exited.try_recv() {
                    Ok(status) => HolderError::StartExited {
                        status,
                        waited: START_BOUND,
                    },
                    Err(_) => HolderError::StartTimeout {
                        waited: START_BOUND,
                    },
                });
            }
            other => return other,
        }
    }
}

/// Start one holder process for a data directory.
///
/// The child calls `setsid`, so it leads a new session and a new process
/// group. A signal to the Service, its process group, or its terminal
/// therefore never reaches the holder. The standard input and the two
/// outputs are the null device, and the working directory is `/`. The
/// child keeps the environment of the Service. It keeps no descriptor of
/// the Service above the standard three. It starts with the default action
/// of each signal and an empty signal mask. A signal that the Service
/// ignores or blocks thus has no effect on the holder.
///
/// The start uses the `Command` of the runtime with a hook before the
/// exec, not a bare fork. A bare fork in a process with many threads can
/// copy a lock that another thread holds. The child can then stall.
/// The standard library builds the program, the arguments, and the
/// environment before the fork. The child then runs only calls that are
/// safe after a fork: `dup2`, `chdir`, the hook, and the exec.
///
/// One fork is enough. The runtime reaps the holder when it ends, so no
/// zombie stays while the Service runs. A double fork would give the same
/// session with one more process. The command sets no process group:
/// `setsid` fails in a process that already leads a group.
///
/// The answer gives the exit status of the started process when it ends.
fn start(data_dir: &Path, exe: &Path) -> Result<oneshot::Receiver<ExitStatus>, HolderError> {
    // The child runs in `/`, so a relative path would name another
    // directory there.
    let data_dir = std::path::absolute(data_dir).map_err(|source| HolderError::Io {
        context: format!("resolve the data directory {}", data_dir.display()),
        source,
    })?;
    let sweep = DescriptorSweep::plan().map_err(HolderError::Descriptors)?;
    let mut command = tokio::process::Command::new(exe);
    command
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("holder")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .current_dir("/");
    // SAFETY: the hook runs in the child, between the fork and the exec.
    // It calls `setsid`, which POSIX names async-signal-safe. It then runs
    // the signal reset and the descriptor sweep, whose own contracts allow
    // this place. The hook allocates nothing, takes no lock, and reads one
    // plain value of the parent.
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            reset_signals()?;
            sweep.run()
        });
    }
    let mut child = command.spawn().map_err(|source| HolderError::Io {
        context: format!("start the session holder {}", exe.display()),
        source,
    })?;
    // The task reaps the holder when it ends. A holder that lost the lock
    // ends at once. The winner runs on, and the task waits for it. The
    // task ends with the runtime, and the holder then runs on alone.
    let (exit_tx, exited) = oneshot::channel();
    tokio::spawn(async move {
        if let Ok(status) = child.wait().await {
            let _ = exit_tx.send(status);
        }
    });
    Ok(exited)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A free lock gives `NotRunning` with no connect.
    ///
    /// A listening socket at `holder.sock` counts its accepts, as a socket
    /// unit with no holder does. No process holds the holder lock. The
    /// call gives `NotRunning`, and the socket counts zero accepts. With
    /// the lock held by a holder of the test, the same call connects. A
    /// lock file with no holder reads as free, and so does a missing one.
    ///
    /// Falsification: drop the lock test of `connect`. The connect then
    /// reaches the socket, and the accept count goes RED.
    #[tokio::test]
    async fn a_free_lock_gives_not_running_with_no_connect() {
        use crate::holder::socket::{lock_held, socket_path, take_lock};
        let dir = tempfile::tempdir().expect("the directory must open");
        let data_dir = dir.path();
        assert!(
            !lock_held(data_dir).expect("the test must run"),
            "no lock file"
        );
        let listener =
            tokio::net::UnixListener::bind(socket_path(data_dir)).expect("the socket must bind");
        let accepts = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&accepts);
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = socket::exchange_hello(&mut stream, HOLDER_PROTOCOL).await;
            }
        });

        // A lock file that no holder holds is a free lock.
        drop(take_lock(data_dir).expect("the lock must open"));
        let error = connect(data_dir).await.expect_err("no holder runs");
        assert!(
            matches!(error, HolderError::NotRunning { .. }),
            "the free lock gives not running: {error}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            accepts.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the call never reaches the socket"
        );

        let lock = take_lock(data_dir)
            .expect("the lock must open")
            .expect("no other holder runs");
        assert!(lock_held(data_dir).expect("the test must run"));
        let connection = connect(data_dir)
            .await
            .expect("the held lock lets the connect pass");
        assert_eq!(connection.version(), HOLDER_PROTOCOL.max);
        assert_eq!(accepts.load(std::sync::atomic::Ordering::SeqCst), 1);
        drop(lock);
        server.abort();
    }

    /// A started holder that ends while no socket answers gets one more
    /// start.
    ///
    /// The binary of the test counts its starts and exits at once, so no
    /// holder ever answers. The start then runs twice: not once, and not
    /// three times. The error names the exit of the second process.
    ///
    /// Falsification: drop the second start of `connect_or_start`. The
    /// count is then 1, and its assertion goes RED.
    #[tokio::test]
    async fn exited_start_retries_once() {
        let dir = tempfile::tempdir().expect("the directory must open");
        let count = dir.path().join("count");
        let exe = dir.path().join("fake-holder");
        std::fs::write(
            &exe,
            format!("#!/bin/sh\necho start >> '{}'\nexit 3\n", count.display()),
        )
        .expect("the script must be written");
        std::fs::set_permissions(&exe, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .expect("the script must run");
        let data_dir = dir.path().join("data");
        let error = connect_or_start(&data_dir, &exe)
            .await
            .expect_err("no holder answers");
        let starts = std::fs::read_to_string(&count)
            .unwrap_or_default()
            .lines()
            .count();
        assert_eq!(starts, 2, "one more start after the first one ended");
        assert!(
            matches!(error, HolderError::StartExited { .. }),
            "the error names the exit: {error}"
        );
        assert!(error.to_string().contains("exit status: 3"), "{error}");
    }
}
