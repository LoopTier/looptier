//! Tests of the holder start under a socket unit of systemd.
//!
//! A child process plays the holder that systemd starts. The test binary
//! runs itself again with the filter of [`child_process_entry`], and that
//! case runs the holder of a temporary data directory. The parent passes
//! a socket on descriptor 3 and sets `LISTEN_FDS`, `LISTEN_FDNAMES`, and
//! `LISTEN_PIDFDID`, as systemd v258 and later does (sd_listen_fds(3)). A shell between the two sets `LISTEN_PID` to its
//! own process ID and then runs the test binary in its place. The process
//! ID thus stays, as under systemd.

use std::io::Read;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use lptr_cap_terminal::client::connect;
use lptr_cap_terminal::holder::socket::{ensure_data_dir, lock_held, socket_path};
use lptr_cap_terminal::session_msg::SessionMsg;

/// The variable that makes [`child_process_entry`] run a holder. Its
/// value is the data directory.
const CHILD_VAR: &str = "LPTR_TEST_ACTIVATION_CHILD";

/// The bound of one step of a case.
const STEP: Duration = Duration::from_secs(10);

/// The body of the child process: run the holder of the data directory
/// that [`CHILD_VAR`] names.
///
/// Without the variable the case does nothing, so a plain run of the
/// suite passes it at once. The child prints one error line and exits 1
/// when the holder fails, as the holder command does.
#[test]
fn child_process_entry() {
    let Some(data_dir) = std::env::var_os(CHILD_VAR) else {
        return;
    };
    // SAFETY: the child runs with `--test-threads=1`, so this case is the
    // one test of the process. The main thread of the harness only waits
    // for it, and nothing else reads or writes the environment.
    let result = unsafe { lptr_cap_terminal::holder::run(Path::new(&data_dir)) };
    match result {
        Ok(()) => std::process::exit(0),
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(1);
        }
    }
}

/// The process ID that `LISTEN_PID` names.
#[derive(Clone, Copy)]
enum ListenPid {
    /// The holder process itself.
    Own,
    /// Another process.
    Other,
}

/// One holder child and its data directory.
struct HolderChild {
    /// The child process.
    child: Child,
    /// The data directory. It is absolute.
    data_dir: PathBuf,
}

impl HolderChild {
    /// Start a holder child with `socket` on descriptor 3 and the count 1.
    fn start(data_dir: &Path, socket: RawFd, pid: ListenPid) -> Self {
        Self::start_with(data_dir, Some(socket), pid, Some("1"))
    }

    /// Start a holder child with `socket` on descriptor 3 and `fds` as the
    /// value of `LISTEN_FDS`.
    ///
    /// Without `socket`, descriptor 3 stays as the parent left it. Without
    /// `fds`, the child has no `LISTEN_FDS`.
    fn start_with(
        data_dir: &Path,
        socket: Option<RawFd>,
        pid: ListenPid,
        fds: Option<&str>,
    ) -> Self {
        let exe = std::env::current_exe().expect("the test binary has a path");
        let mut command = Command::new("/bin/sh");
        let script = match pid {
            ListenPid::Own => "LISTEN_PID=$$; export LISTEN_PID; exec \"$0\" \"$@\"",
            ListenPid::Other => "LISTEN_PID=1; export LISTEN_PID; exec \"$0\" \"$@\"",
        };
        command
            .arg("-c")
            .arg(script)
            .arg(&exe)
            .args([
                "--exact",
                "child_process_entry",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD_VAR, data_dir)
            .env_remove("LISTEN_FDS")
            .env("LISTEN_FDNAMES", "lptr-holder.socket")
            .env("LISTEN_PIDFDID", "4242")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if let Some(fds) = fds {
            command.env("LISTEN_FDS", fds);
        }
        let Some(socket) = socket else {
            let child = command.spawn().expect("the holder child must start");
            return Self {
                child,
                data_dir: data_dir.to_path_buf(),
            };
        };
        // SAFETY: the hook runs in the child between the fork and the exec.
        // It calls `dup2` and `fcntl` alone, which POSIX names
        // async-signal-safe. It reads one plain value of the parent.
        unsafe {
            command.pre_exec(move || {
                let result = if socket == 3 {
                    // A copy to itself keeps close-on-exec, so clear it.
                    libc::fcntl(3, libc::F_SETFD, 0)
                } else {
                    libc::dup2(socket, 3)
                };
                if result < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().expect("the holder child must start");
        Self {
            child,
            data_dir: data_dir.to_path_buf(),
        }
    }

    /// Wait until the child holds the holder lock.
    fn wait_for_lock(&mut self) {
        let deadline = Instant::now() + STEP;
        while !lock_held(&self.data_dir).expect("the lock test must run") {
            if let Some(status) = self.child.try_wait().expect("the child must be waitable") {
                panic!(
                    "the holder ended before its lock: {status}: {}",
                    self.stderr()
                );
            }
            assert!(Instant::now() < deadline, "the holder must take its lock");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Wait for the end of the child within [`STEP`].
    fn wait(&mut self) -> ExitStatus {
        let deadline = Instant::now() + STEP;
        loop {
            if let Some(status) = self.child.try_wait().expect("the child must be waitable") {
                return status;
            }
            assert!(Instant::now() < deadline, "the holder must end");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Send SIGTERM to the child.
    fn terminate(&self) {
        let pid = i32::try_from(self.child.id()).expect("a process ID fits");
        // SAFETY: `kill` only sends a signal. The pid is a child of this
        // test that is not reaped yet.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
    }

    /// The standard error of the child, after its end.
    fn stderr(&mut self) -> String {
        let mut text = String::new();
        if let Some(mut pipe) = self.child.stderr.take() {
            let _ = pipe.read_to_string(&mut text);
        }
        text
    }
}

impl Drop for HolderChild {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// A fresh absolute data directory with the mode of the holder.
fn data_dir() -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::TempDir::new().expect("the temporary directory must open");
    let data_dir = std::path::absolute(root.path().join("data")).expect("an absolute path");
    ensure_data_dir(&data_dir).expect("the data directory must exist");
    (root, data_dir)
}

/// A stream socket bound to `path` that does not listen.
fn bound_stream_socket(path: &Path) -> std::os::fd::OwnedFd {
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: `socket` takes plain values and touches no memory.
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    assert!(
        fd >= 0,
        "the socket opens: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: `fd` is a new open descriptor that nothing else owns.
    let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    // Apple targets have no `SOCK_CLOEXEC`, so the flag comes after.
    // SAFETY: `fd` is open, and the call changes one flag of it.
    let result = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    assert_eq!(
        result,
        0,
        "close-on-exec: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: an all-zero `sockaddr_un` is a valid value of the type.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let bytes = path.as_os_str().as_bytes();
    assert!(bytes.len() < address.sun_path.len(), "the path fits");
    for (slot, byte) in address.sun_path.iter_mut().zip(bytes) {
        *slot = *byte as libc::c_char;
    }
    let length = std::mem::size_of::<libc::sa_family_t>() + bytes.len() + 1;
    // SAFETY: `address` lives for the call, and `length` does not pass
    // its size. The kernel only reads the address.
    let result = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&address as *const libc::sockaddr_un).cast(),
            length as libc::socklen_t,
        )
    };
    assert_eq!(result, 0, "the bind: {}", std::io::Error::last_os_error());
    fd
}

/// Connect to the holder of `data_dir` and assert that it lists zero
/// sessions.
async fn assert_no_sessions(data_dir: &Path) {
    let mut connection = connect(data_dir).await.expect("the holder must answer");
    connection
        .send(&SessionMsg::SessionList { controller: None })
        .await
        .expect("the request must go out");
    match tokio::time::timeout(STEP, connection.recv()).await {
        Ok(Ok(SessionMsg::Sessions { list, .. })) => assert!(list.is_empty(), "{list:?}"),
        other => panic!("the holder must answer the list: {other:?}"),
    }
}

/// Start one terminal session with the standard shell, with no client.
async fn new_session(data_dir: &Path, name: &str) {
    let mut connection = connect(data_dir).await.expect("the holder must answer");
    connection
        .send(&SessionMsg::SessionNew {
            name: Some(name.to_string()),
            cwd: None,
            shell: Some("/bin/sh".to_string()),
            cols: 80,
            rows: 24,
            attach: false,
            controller: None,
            kind: None,
            agent: None,
            program: None,
        })
        .await
        .expect("the start must go out");
    match tokio::time::timeout(STEP, connection.recv()).await {
        Ok(Ok(SessionMsg::SessionStarted { .. })) => {}
        other => panic!("the session must start: {other:?}"),
    }
}

/// Run one command as an exec child of a terminal session and collect its
/// standard output.
///
/// The child of a session keeps the environment that the shell of the
/// pane started with. That is the environment of the holder.
async fn exec_output(data_dir: &Path, session: &str, words: &[&str]) -> String {
    let mut connection = connect(data_dir).await.expect("the holder must answer");
    connection
        .send(&SessionMsg::ExecStart {
            session: Some(session.to_string()),
            run_async: false,
            words: words.iter().map(|word| word.to_string()).collect(),
            cwd: None,
            controller: None,
        })
        .await
        .expect("the start must go out");
    let mut output = String::new();
    loop {
        let message = tokio::time::timeout(STEP, connection.recv())
            .await
            .expect("the exec must answer inside the bound")
            .expect("the holder must keep the connection");
        match message {
            SessionMsg::ExecStarted { .. } => {}
            SessionMsg::ExecOutput { fd: 1, data } => {
                output.push_str(&String::from_utf8_lossy(&data))
            }
            SessionMsg::ExecOutput { .. } => {}
            SessionMsg::ExecExit { .. } => return output,
            other => panic!("the holder must send no {}", other.kind()),
        }
    }
}

/// The holder takes the listening socket on descriptor 3.
///
/// The parent binds a listening `AF_UNIX` stream socket at the socket
/// path, as the socket unit does. It passes the socket on descriptor 3. The
/// holder child takes it: a connect lists zero sessions. A new session
/// then starts its shell. The environment of a child of that session,
/// the environment that the shell started with, holds no `LISTEN_`
/// variable. It holds `HOME`, so the read of the environment worked.
///
/// Falsification: drop the removal of the variables in
/// `activation::take`. The exec child then prints `LISTEN_PID`, and the
/// environment assertion goes RED.
#[tokio::test]
async fn activation_takes_descriptor_three() {
    let (_root, data_dir) = data_dir();
    let listener = std::os::unix::net::UnixListener::bind(socket_path(&data_dir))
        .expect("the socket must bind");
    let mut holder = HolderChild::start(&data_dir, listener.as_raw_fd(), ListenPid::Own);
    holder.wait_for_lock();

    let mut connection = connect(&data_dir).await.expect("the holder must answer");
    connection
        .send(&SessionMsg::SessionList { controller: None })
        .await
        .expect("the request must go out");
    match tokio::time::timeout(STEP, connection.recv()).await {
        Ok(Ok(SessionMsg::Sessions { list, .. })) => assert!(list.is_empty(), "{list:?}"),
        other => panic!("the holder must answer the list: {other:?}"),
    }

    new_session(&data_dir, "probe").await;
    let env = exec_output(&data_dir, "probe", &["env"]).await;
    assert!(env.contains("HOME="), "the environment of the child: {env}");
    assert!(
        !env.contains("LISTEN_"),
        "no shell inherits a variable of systemd: {env}"
    );

    holder.terminate();
    assert!(holder.wait().success(), "the holder ends in order");
}

/// Send one `holder_stop` on a new connection and read the answer.
async fn stop_holder(
    data_dir: &Path,
    force: bool,
    dry_run: bool,
) -> lptr_cap_terminal::client::HolderStopAnswer {
    let mut connection = connect(data_dir).await.expect("the holder must answer");
    tokio::time::timeout(STEP, connection.stop(force, dry_run))
        .await
        .expect("the stop must answer inside the bound")
        .expect("the holder must answer the stop")
}

/// The names of the sessions of one stop answer, in their order.
fn names(answer: &lptr_cap_terminal::client::HolderStopAnswer) -> Vec<&str> {
    answer
        .sessions
        .iter()
        .map(|session| session.name.as_str())
        .collect()
}

/// A holder stop lists the sessions and decides in one step.
///
/// The holder serves the sessions `alpha` and `beta`. A stop with neither
/// flag lists both and stops nothing, and so does a dry run. The holder
/// still runs. A forced stop lists both and stops: the holder exits 0,
/// and the lock is free. A second holder with no session stops without
/// a flag.
///
/// Falsification: let `decide_stop` stop with sessions and no flag. The
/// first answer then reads stopped, and the case goes RED.
#[tokio::test]
async fn holder_stop_lists_the_sessions_and_decides() {
    let (_other_root, other) = data_dir();
    let (_root, data_dir) = data_dir();
    let listener = std::os::unix::net::UnixListener::bind(socket_path(&data_dir))
        .expect("the socket must bind");
    let mut holder = HolderChild::start(&data_dir, listener.as_raw_fd(), ListenPid::Own);
    holder.wait_for_lock();
    new_session(&data_dir, "alpha").await;
    new_session(&data_dir, "beta").await;

    for dry_run in [false, true] {
        let answer = stop_holder(&data_dir, false, dry_run).await;
        assert_eq!(names(&answer), ["alpha", "beta"], "dry run {dry_run}");
        assert!(!answer.stopped, "dry run {dry_run}: nothing stops");
        assert!(
            answer
                .sessions
                .iter()
                .all(|session| session.kind == "terminal"),
            "{:?}",
            answer.sessions
        );
    }
    assert!(
        lock_held(&data_dir).expect("the lock test must run"),
        "the holder still runs"
    );

    let answer = stop_holder(&data_dir, true, false).await;
    assert_eq!(names(&answer), ["alpha", "beta"]);
    assert!(answer.stopped, "the forced stop stops");
    assert!(holder.wait().success(), "the holder ends in order");
    assert!(
        !lock_held(&data_dir).expect("the lock test must run"),
        "the lock is free after the stop"
    );

    let other_listener =
        std::os::unix::net::UnixListener::bind(socket_path(&other)).expect("the socket must bind");
    let mut idle = HolderChild::start(&other, other_listener.as_raw_fd(), ListenPid::Own);
    idle.wait_for_lock();
    let answer = stop_holder(&other, false, false).await;
    assert!(answer.sessions.is_empty(), "{:?}", answer.sessions);
    assert!(
        answer.stopped,
        "a holder with no session stops without a flag"
    );
    assert!(idle.wait().success(), "the idle holder ends in order");
}

/// No exec child of an activated holder keeps the taken socket.
///
/// The holder takes the listening socket on descriptor 3 and sets
/// close-on-exec on it. `/proc/<pid>/fdinfo/3` of the holder shows the
/// flag, and descriptor 3 has the socket inode of the listener. An exec
/// child of a session lists its descriptors in `/proc/self/fd`. No entry
/// names that inode. The list holds descriptor 0, so the read worked.
///
/// The spawn of each child also marks every descriptor from 3 up
/// close-on-exec. The list of the child thus holds no socket without the
/// flag too. The flag check of the holder is the part that a lost flag
/// fails.
///
/// Falsification: drop the `set_cloexec` call of `activation::take`. The
/// flag check of descriptor 3 then goes RED.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_taken_socket_stays_out_of_exec_children() {
    let (_root, data_dir) = data_dir();
    let listener = std::os::unix::net::UnixListener::bind(socket_path(&data_dir))
        .expect("the socket must bind");
    let inode = std::fs::metadata(format!("/proc/self/fd/{}", listener.as_raw_fd()))
        .expect("the socket has an inode")
        .ino();
    let mut holder = HolderChild::start(&data_dir, listener.as_raw_fd(), ListenPid::Own);
    holder.wait_for_lock();

    let pid = holder.child.id();
    let taken = std::fs::metadata(format!("/proc/{pid}/fd/3"))
        .expect("the holder has descriptor 3")
        .ino();
    assert_eq!(taken, inode, "descriptor 3 of the holder is the socket");
    let info = std::fs::read_to_string(format!("/proc/{pid}/fdinfo/3"))
        .expect("the holder has the information of descriptor 3");
    let flags = info
        .lines()
        .find_map(|line| line.strip_prefix("flags:"))
        .and_then(|value| u32::from_str_radix(value.trim(), 8).ok())
        .expect("the information names the flags");
    assert_ne!(
        flags & libc::O_CLOEXEC as u32,
        0,
        "descriptor 3 of the holder is close-on-exec: {info}"
    );

    new_session(&data_dir, "probe").await;
    let fds = exec_output(&data_dir, "probe", &["/bin/ls", "-l", "/proc/self/fd/"]).await;
    assert!(fds.contains(" 0 -> "), "the list of the child: {fds}");
    assert!(
        !fds.contains(&format!("socket:[{inode}]")),
        "no exec child holds the taken socket: {fds}"
    );

    holder.terminate();
    assert!(holder.wait().success(), "the holder ends in order");
}

/// The holder refuses a passed socket of the wrong form. It binds the path
/// itself when `LISTEN_PID` names another process.
///
/// A datagram socket on the socket path ends the holder with exit 1 and
/// one error line. So does a listening stream socket on another path. So
/// does a stream socket on the socket path that does not listen. With
/// another `LISTEN_PID`, the holder ignores descriptor 3. It binds the
/// socket path itself: the socket file gets a new inode, and a connect
/// lists zero sessions.
///
/// Falsification: drop the `SO_TYPE` check of `check_descriptor`. The
/// datagram socket then fails later with another line, or it passes. The
/// line assertion goes RED.
#[tokio::test]
async fn activation_refuses_a_wrong_socket() {
    let (_root, data_dir) = data_dir();
    let datagram = std::os::unix::net::UnixDatagram::bind(socket_path(&data_dir))
        .expect("the datagram socket must bind");
    let mut holder = HolderChild::start(&data_dir, datagram.as_raw_fd(), ListenPid::Own);
    let status = holder.wait();
    let stderr = holder.stderr();
    assert_eq!(status.code(), Some(1), "a datagram socket: {stderr}");
    assert_eq!(stderr.lines().count(), 1, "one line: {stderr}");
    assert!(
        stderr.starts_with(
            "error: the socket of systemd fails its check: descriptor 3 is no stream socket"
        ),
        "{stderr}"
    );
    drop(datagram);
    std::fs::remove_file(socket_path(&data_dir)).expect("the datagram file must go");

    let other = std::os::unix::net::UnixListener::bind(data_dir.join("other.sock"))
        .expect("the other socket must bind");
    let mut holder = HolderChild::start(&data_dir, other.as_raw_fd(), ListenPid::Own);
    let status = holder.wait();
    let stderr = holder.stderr();
    assert_eq!(status.code(), Some(1), "another path: {stderr}");
    assert_eq!(stderr.lines().count(), 1, "one line: {stderr}");
    assert!(
        stderr.contains("listens on") && stderr.contains("other.sock"),
        "{stderr}"
    );
    assert!(
        !socket_path(&data_dir).exists(),
        "a refused holder binds nothing"
    );

    let silent = bound_stream_socket(&socket_path(&data_dir));
    let mut holder = HolderChild::start(&data_dir, silent.as_raw_fd(), ListenPid::Own);
    let status = holder.wait();
    let stderr = holder.stderr();
    assert_eq!(
        status.code(),
        Some(1),
        "a socket that does not listen: {stderr}"
    );
    assert_eq!(stderr.lines().count(), 1, "one line: {stderr}");
    assert!(
        stderr.starts_with(
            "error: the socket of systemd fails its check: descriptor 3 is no listening socket"
        ),
        "{stderr}"
    );
    drop(silent);
    std::fs::remove_file(socket_path(&data_dir)).expect("the silent socket file must go");

    let passed = std::os::unix::net::UnixListener::bind(socket_path(&data_dir))
        .expect("the socket must bind");
    let inode = std::fs::metadata(socket_path(&data_dir))
        .expect("the socket file exists")
        .ino();
    let mut holder = HolderChild::start(&data_dir, passed.as_raw_fd(), ListenPid::Other);
    holder.wait_for_lock();
    let deadline = Instant::now() + STEP;
    while std::fs::metadata(socket_path(&data_dir))
        .map(|meta| meta.ino())
        .ok()
        == Some(inode)
    {
        assert!(Instant::now() < deadline, "the holder must bind the path");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut connection = connect(&data_dir).await.expect("the holder must answer");
    connection
        .send(&SessionMsg::SessionList { controller: None })
        .await
        .expect("the request must go out");
    match tokio::time::timeout(STEP, connection.recv()).await {
        Ok(Ok(SessionMsg::Sessions { list, .. })) => assert!(list.is_empty(), "{list:?}"),
        other => panic!("the holder must answer the list: {other:?}"),
    }
    drop(connection);
    holder.terminate();
    assert!(holder.wait().success(), "the holder ends in order");
    assert!(
        !socket_path(&data_dir).exists(),
        "a holder that bound its socket removes the file at its end"
    );
}

/// The holder binds the path itself when its own `LISTEN_PID` comes with
/// zero sockets, and it refuses two sockets.
///
/// The first child has no `LISTEN_FDS`, and the second has `LISTEN_FDS=0`.
/// Each holder binds the socket path itself. The socket file appears, and
/// a connect lists zero sessions. sd_listen_fds(3) reads both forms as zero sockets. The
/// holder removes the file at its end. With `LISTEN_FDS=2`, the holder
/// exits 1 with one error line and binds nothing.
///
/// Falsification: let `passes_one_socket` refuse an absent `LISTEN_FDS`.
/// The first holder then exits 1 before its lock, and the case goes RED.
#[tokio::test]
async fn activation_without_listen_fds_binds_itself() {
    for fds in [None, Some("0")] {
        let (_root, data_dir) = data_dir();
        let mut holder = HolderChild::start_with(&data_dir, None, ListenPid::Own, fds);
        holder.wait_for_lock();
        let deadline = Instant::now() + STEP;
        while !socket_path(&data_dir).exists() {
            assert!(
                Instant::now() < deadline,
                "{fds:?}: the holder binds the path"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_no_sessions(&data_dir).await;
        holder.terminate();
        assert!(holder.wait().success(), "{fds:?}: the holder ends in order");
        assert!(
            !socket_path(&data_dir).exists(),
            "{fds:?}: a holder that bound its socket removes the file at its end"
        );
    }

    let (_root, data_dir) = data_dir();
    let mut holder = HolderChild::start_with(&data_dir, None, ListenPid::Own, Some("2"));
    let status = holder.wait();
    let stderr = holder.stderr();
    assert_eq!(status.code(), Some(1), "two sockets: {stderr}");
    assert_eq!(stderr.lines().count(), 1, "one line: {stderr}");
    assert!(
        stderr.contains("LISTEN_FDS must be 0 or 1, not 2"),
        "{stderr}"
    );
    assert!(
        !socket_path(&data_dir).exists(),
        "a refused holder binds nothing"
    );
}

/// An activated holder keeps the socket file at its end, and it does not
/// shut the socket down.
///
/// After SIGTERM the holder exits 0. The socket file still exists
/// (systemd.socket(5), `Accept=`: the daemon "must not unlink" the
/// socket). The listening socket of the parent, the copy of systemd,
/// still takes a connect. The holder thus called no `shutdown(2)` on it.
///
/// Falsification: let `serve_user_until` remove the socket file of an
/// activated holder. The file assertion goes RED.
#[tokio::test]
async fn an_activated_holder_keeps_the_socket_file() {
    let (_root, data_dir) = data_dir();
    let listener = std::os::unix::net::UnixListener::bind(socket_path(&data_dir))
        .expect("the socket must bind");
    let mut holder = HolderChild::start(&data_dir, listener.as_raw_fd(), ListenPid::Own);
    holder.wait_for_lock();
    let connection = connect(&data_dir).await.expect("the holder must answer");
    drop(connection);

    holder.terminate();
    assert!(holder.wait().success(), "the holder ends in order");
    assert!(
        socket_path(&data_dir).exists(),
        "the socket file stays for the socket unit"
    );
    assert!(
        !lock_held(&data_dir).expect("the lock test must run"),
        "the lock is free after the holder"
    );

    let probe = std::os::unix::net::UnixStream::connect(socket_path(&data_dir))
        .expect("the socket of the unit still takes a connect");
    listener
        .set_nonblocking(true)
        .expect("the listener turns non-blocking");
    let deadline = Instant::now() + STEP;
    loop {
        match listener.accept() {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < deadline, "the connect must arrive");
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("the socket of the unit must accept: {error}"),
        }
    }
    drop(probe);
}

/// Report whether the child `pid` ended and waits unreaped.
///
/// `waitid` with `WNOWAIT` reports such a child and leaves it unreaped. A
/// child that runs gives no process ID in the answer.
fn ended_unreaped(id: libc::id_t) -> bool {
    // SAFETY: `libc::siginfo_t` holds plain numbers, so a zeroed value is
    // valid. `waitid` writes it and touches no other memory.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: `info` is a live local of the shape that `waitid` writes.
    let answer = unsafe {
        libc::waitid(
            libc::P_PID,
            id,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    };
    answer == 0 && reported_pid(&info) != 0
}

/// The process ID of one `waitid` answer.
#[cfg(target_os = "linux")]
fn reported_pid(info: &libc::siginfo_t) -> libc::pid_t {
    // SAFETY: the value holds the child fields after a `waitid` call with
    // `WEXITED`. The read takes one plain number of it.
    unsafe { info.si_pid() }
}

/// The process ID of one `waitid` answer.
#[cfg(not(target_os = "linux"))]
fn reported_pid(info: &libc::siginfo_t) -> libc::pid_t {
    info.si_pid
}

/// The reaper leaves an adopted process unreaped while a restart seals the
/// gate.
///
/// An adopted shell exits 4 at once, and the gate is sealed. The shell
/// then waits as a zombie. `waitid` with `WNOWAIT` reports it within a
/// bound, and its end has no status. The gate then opens, as the undo of a
/// failed restart opens it. The reaper then reaps the shell and reports code 4.
///
/// Falsification: let `Reaper::run` pass without the gate. The shell is
/// then reaped at once, and the assertion on the zombie goes RED.
#[tokio::test]
async fn a_sealed_gate_holds_the_reap_of_an_adopted_process() {
    use lptr_cap_terminal::holder::adopt::Reaper;
    use lptr_cap_terminal::holder::restart::Gate;
    let shell = Command::new("/bin/sh")
        .args(["-c", "exit 4"])
        .spawn()
        .expect("the adopted child must start");
    let pid = shell.id();
    let gate = Gate::new();
    gate.close();
    gate.seal();
    let reaper = std::sync::Arc::new(Reaper::new());
    let mut end = reaper.adopt(pid);
    let running = tokio::spawn({
        let reaper = std::sync::Arc::clone(&reaper);
        let gate = std::sync::Arc::clone(&gate);
        async move { reaper.run(gate).await }
    });
    // The wait for the end has a bound, so a slow host gives no false
    // failure.
    let deadline = Instant::now() + STEP;
    while !ended_unreaped(pid) {
        assert!(
            Instant::now() < deadline,
            "the shell ends and waits unreaped while the gate is sealed"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // A reap would come right after the end.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        ended_unreaped(pid),
        "the shell still waits unreaped while the gate is sealed"
    );
    assert!(end.borrow().is_none(), "no status while the gate is sealed");
    gate.open();
    let status = tokio::time::timeout(STEP, end.wait_for(Option::is_some))
        .await
        .expect("the reaper must report the end after the gate opens")
        .map(|status| *status)
        .ok()
        .flatten()
        .expect("a status");
    assert_eq!(status.code(), Some(4));
    running.abort();
    drop(shell);
}

/// The reaper reaps only the process IDs that it adopted.
///
/// Three shells exit at once. The first is a child of the runtime, and the
/// second is adopted. Nobody adopted the third, as for the leader of an
/// exec child. The reaper reports code 7 for the adopted shell. The
/// runtime still gives code 5 for its own child. The third shell still
/// waits for its own reap with code 9.
///
/// Falsification: let `Reaper::pass` reap with `waitpid(-1)`. The other
/// two statuses are then gone, and those assertions go RED.
#[tokio::test]
async fn the_reaper_takes_only_adopted_pids() {
    use lptr_cap_terminal::holder::adopt::Reaper;
    let mut own = tokio::process::Command::new("/bin/sh")
        .args(["-c", "sleep 0.2; exit 5"])
        .spawn()
        .expect("the child of the runtime must start");
    let adopted = Command::new("/bin/sh")
        .args(["-c", "sleep 0.2; exit 7"])
        .spawn()
        .expect("the adopted child must start");
    let mut leader = Command::new("/bin/sh")
        .args(["-c", "sleep 0.2; exit 9"])
        .spawn()
        .expect("the third child must start");
    let reaper = std::sync::Arc::new(Reaper::new());
    let mut end = reaper.adopt(adopted.id());
    assert_eq!(reaper.waiting(), 1);
    let running = tokio::spawn({
        let reaper = std::sync::Arc::clone(&reaper);
        async move {
            reaper
                .run(lptr_cap_terminal::holder::restart::Gate::new())
                .await
        }
    });
    let status = tokio::time::timeout(STEP, end.wait_for(Option::is_some))
        .await
        .expect("the reaper must report the end")
        .map(|status| *status)
        .ok()
        .flatten()
        .expect("a status");
    assert_eq!(status.code(), Some(7));
    assert_eq!(reaper.waiting(), 0, "the reaped ID leaves the set");
    let own_status = tokio::time::timeout(STEP, own.wait())
        .await
        .expect("the runtime must reap its child")
        .expect("the wait must pass");
    assert_eq!(
        own_status.code(),
        Some(5),
        "a child of the runtime keeps its status"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    // The own wait of the third shell still finds it: the reaper left it.
    let status = leader
        .wait()
        .expect("the third shell waits for its own reap");
    assert_eq!(status.code(), Some(9));
    running.abort();
    drop(adopted);
}

/// The reaper drops an ID that names no child of this process.
///
/// Process 1 is never a child of the test, so `waitpid` gives `ECHILD`.
/// After one pass that ID leaves the set, and its watch closes with no
/// status. The ID of a child that still runs stays.
///
/// Falsification: let `Reaper::pass` keep an ID of no child. The set then
/// keeps two IDs, and the count assertion goes RED.
#[tokio::test]
async fn the_reaper_drops_an_id_of_no_child() {
    use lptr_cap_terminal::holder::adopt::Reaper;
    let reaper = Reaper::new();
    let mut gone = reaper.adopt(1);
    // The child is the sleep itself. A shell can fork the sleep, and the
    // kill of the shell then leaves the sleep with the output pipes.
    let mut running = Command::new("sleep")
        .arg("5")
        .spawn()
        .expect("the running child must start");
    let live = reaper.adopt(running.id());
    reaper.pass();
    // The test reads the values of the pass and ends its child before
    // the assertions. A failed assertion thus leaves no child.
    let waiting = reaper.waiting();
    let live_status = *live.borrow();
    let killed = running.kill();
    let reaped = running.wait();
    let closed = tokio::time::timeout(STEP, gone.changed()).await;
    let gone_status = *gone.borrow();
    assert_eq!(waiting, 1, "only the running child stays");
    let closed = closed.expect("the watch must close at once");
    assert!(closed.is_err(), "the watch of the ID closes");
    assert!(gone_status.is_none(), "the closed watch holds no status");
    assert!(live_status.is_none(), "the running child has no status yet");
    killed.expect("the running child must take the kill");
    reaped.expect("the test reaps its own child");
}

/// The restart flag of the holder refuses a second restart.
///
/// The first `holder_restart` names a new binary whose state check takes
/// one second and then fails. A second `holder_restart` on another
/// connection, 100 ms later, gets `restart_running` at once. The first
/// gets `state_version`, and the holder serves on. A third restart after
/// that runs its own check again.
///
/// Falsification: let `serve_restart` skip the flag. The second restart
/// then runs its own check and answers `state_version` too, and that
/// assertion goes RED.
#[tokio::test]
async fn the_holder_flag_refuses_a_second_restart() {
    use std::os::unix::fs::PermissionsExt;
    let (root, data_dir) = data_dir();
    let exe = root.path().join("slow-new-binary");
    std::fs::write(&exe, "#!/bin/sh\nsleep 1\necho 'state 2-2 holder 1-4'\n")
        .expect("the script must write");
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o700))
        .expect("the script must run");
    let listener = std::os::unix::net::UnixListener::bind(socket_path(&data_dir))
        .expect("the socket must bind");
    let mut holder = HolderChild::start(&data_dir, listener.as_raw_fd(), ListenPid::Own);
    holder.wait_for_lock();
    let request = SessionMsg::HolderRestart {
        exe: exe.display().to_string(),
        force: false,
        dry_run: false,
    };
    let mut first = connect(&data_dir).await.expect("the first connect");
    first.send(&request).await.expect("the first request");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut second = connect(&data_dir).await.expect("the second connect");
    let started = Instant::now();
    second.send(&request).await.expect("the second request");
    let answer = tokio::time::timeout(STEP, second.recv())
        .await
        .expect("the second answer must come")
        .expect("the second answer");
    assert!(
        started.elapsed() < Duration::from_millis(800),
        "the refusal comes at once"
    );
    assert!(
        matches!(&answer, SessionMsg::Error { code, .. } if code == "restart_running"),
        "{answer:?}"
    );
    let answer = tokio::time::timeout(STEP, first.recv())
        .await
        .expect("the first answer must come")
        .expect("the first answer");
    assert!(
        matches!(&answer, SessionMsg::Error { code, .. } if code == "state_version"),
        "{answer:?}"
    );
    let mut third = connect(&data_dir).await.expect("the third connect");
    third.send(&request).await.expect("the third request");
    let answer = tokio::time::timeout(STEP, third.recv())
        .await
        .expect("the third answer must come")
        .expect("the third answer");
    assert!(
        matches!(&answer, SessionMsg::Error { code, .. } if code == "state_version"),
        "the flag is clear again: {answer:?}"
    );
    assert!(
        lock_held(&data_dir).expect("the lock test must run"),
        "the holder serves on"
    );
    holder.terminate();
    holder.wait();
}
