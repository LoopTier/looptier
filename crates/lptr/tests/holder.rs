//! Tests of the session holder process.
//!
//! The tests run the real `lptr holder` of this build. Each test gives the
//! holder its own data directory. A guard ends every holder of that
//! directory at the end of the test, also after a failed assertion.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod common;

use common::holders::{
    HolderGuard, alive, holder_pids, lock_is_free, parent_of, send_signal, wait_until,
};
use lptr_cap_terminal::client::{connect, connect_or_start};
use lptr_cap_terminal::holder::socket::{HOLDER_PROTOCOL, lock_path, socket_path};
use lptr_cap_terminal::session_msg::{HolderState, SessionMsg};
use tempfile::TempDir;

/// The `lptr` binary of this build.
const LPTR: &str = env!("CARGO_BIN_EXE_lptr");

/// The variable that turns [`starter_process`] into a starter.
const STARTER_DIR: &str = "LPTR_TEST_HOLDER_STARTER_DIR";

/// The bound of every wait of these tests.
const WAIT_BOUND: Duration = Duration::from_secs(10);

/// The number of callers of the race.
const CALLERS: usize = 8;

/// Kills one child process at the drop and waits for it.
struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Return the parent that an orphan process gets on this host.
///
/// A shell starts a sleep in the background and exits. The sleep then
/// has the parent of every orphan: process 1, or a subreaper above this
/// test. The probe ends the sleep before it returns.
fn orphan_parent() -> i32 {
    let output = Command::new("sh")
        .args(["-c", "sleep 30 >/dev/null 2>&1 & echo $!"])
        .output()
        .expect("the probe shell must run");
    let probe: i32 = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .expect("the shell must print the probe pid");
    let parent = parent_of(probe).expect("the probe must run");
    send_signal(probe, libc::SIGKILL);
    parent
}

/// Report whether the kernel lists the lock of `pid` on the lock file.
///
/// The answer is nothing on a system without `/proc/locks`.
fn kernel_lists_lock(data_dir: &Path, pid: i32) -> Option<bool> {
    let table = std::fs::read_to_string("/proc/locks").ok()?;
    let inode = std::fs::metadata(lock_path(data_dir))
        .expect("the lock file must exist")
        .ino();
    let wanted_inode = format!(":{inode} ");
    Some(table.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        line.contains("FLOCK")
            && line.contains("WRITE")
            && fields.contains(&pid.to_string().as_str())
            && line.contains(&wanted_inode)
    }))
}

/// Build a runtime for the async part of a test.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("the runtime must build")
}

/// Ask a holder for its terminal sessions and return the answer.
async fn list_sessions(data_dir: &Path) -> (i32, SessionMsg) {
    let mut connection = connect(data_dir).await.expect("the holder must answer");
    let pid = connection
        .holder_pid()
        .expect("the kernel must name the holder");
    connection
        .send(&SessionMsg::SessionList { controller: None })
        .await
        .expect("the request must go out");
    let answer = connection.recv().await.expect("the answer must come");
    (pid, answer)
}

/// Eight callers that start at once give one holder, and all connect.
///
/// Each caller connects first, finds no holder, and starts one. The
/// holder lock lets one start run; the others exit at once. Every caller
/// then connects to the one holder and gets an answer from it. A manual
/// second start exits with code 0 and prints nothing. The lock file is
/// held by the one holder, and it is free after that holder ends.
///
/// Falsification: let `socket::take_lock` answer a lock for
/// `WouldBlock` too. Every start then binds its own socket, the callers
/// reach more than one holder, and the one-holder assertion goes RED.
#[test]
fn racing_starts_give_one_holder() {
    let tmp = TempDir::new().expect("the data directory must open");
    let data_dir = tmp.path().to_path_buf();
    let _guard = HolderGuard {
        data_dir: data_dir.clone(),
    };
    assert!(holder_pids(&data_dir).is_empty(), "no holder runs at first");

    let rt = runtime();
    let connections = rt.block_on(async {
        let barrier = Arc::new(tokio::sync::Barrier::new(CALLERS));
        let mut callers = tokio::task::JoinSet::new();
        for _ in 0..CALLERS {
            let barrier = Arc::clone(&barrier);
            let data_dir = data_dir.clone();
            callers.spawn(async move {
                barrier.wait().await;
                connect_or_start(&data_dir, Path::new(LPTR)).await
            });
        }
        let mut connections = Vec::new();
        while let Some(joined) = callers.join_next().await {
            let result = joined.expect("the caller task must finish");
            connections.push(result.expect("every caller must connect"));
        }
        connections
    });
    assert_eq!(connections.len(), CALLERS);

    // Every caller reached the same holder, under the first range.
    let pids: BTreeSet<i32> = connections
        .iter()
        .map(|connection| {
            connection
                .holder_pid()
                .expect("the kernel must name the peer")
        })
        .collect();
    assert_eq!(
        pids.len(),
        1,
        "every caller must reach one holder: {pids:?}"
    );
    let holder = *pids.first().expect("one holder");
    for connection in &connections {
        assert_eq!(connection.version(), HOLDER_PROTOCOL.max);
    }

    // Every connection works: the holder answers each one.
    rt.block_on(async {
        for mut connection in connections {
            connection
                .send(&SessionMsg::SessionList { controller: None })
                .await
                .expect("the request must go out");
            let answer = connection.recv().await.expect("the answer must come");
            assert_eq!(
                answer,
                SessionMsg::Sessions {
                    holder: HolderState::Running,
                    list: Vec::new(),
                    children: Vec::new(),
                    more: false,
                }
            );
        }
    });

    // The starts that lost the lock exited. One holder process runs.
    assert!(
        wait_until(WAIT_BOUND, || holder_pids(&data_dir) == vec![holder]),
        "one holder must run, found {:?}",
        holder_pids(&data_dir)
    );

    // A manual second start loses the lock, exits with code 0, and
    // prints nothing.
    let second = Command::new(LPTR)
        .env_remove("RUST_LOG")
        .arg("--data-dir")
        .arg(&data_dir)
        .arg("holder")
        .output()
        .expect("the second holder must run");
    assert_eq!(second.status.code(), Some(0), "the loser exits with code 0");
    assert!(second.stdout.is_empty() && second.stderr.is_empty());
    assert_eq!(holder_pids(&data_dir), vec![holder]);

    // The one holder holds the lock file.
    assert!(!lock_is_free(&data_dir), "the lock must be held");
    if let Some(listed) = kernel_lists_lock(&data_dir, holder) {
        assert!(listed, "the kernel must list the lock of the holder");
    }

    // The holder ends on SIGTERM. The lock is then free, and the socket
    // file is gone.
    send_signal(holder, libc::SIGTERM);
    assert!(
        wait_until(WAIT_BOUND, || !alive(holder)),
        "the holder must end on SIGTERM"
    );
    assert!(holder_pids(&data_dir).is_empty());
    assert!(
        lock_is_free(&data_dir),
        "the lock of the ended holder is free"
    );
    assert!(
        !socket_path(&data_dir).exists(),
        "the holder removes its socket at the end"
    );
    drop(rt);
}

/// The holder outlives its starter and ends on SIGTERM.
///
/// A starter process connects with `connect_or_start` and so starts the
/// holder. The test then kills the starter with SIGKILL. The holder runs
/// on. Its parent is the orphan parent of the host: process 1 without a
/// subreaper. It leads its own session. It stays resident with zero
/// terminal sessions and answers a new connection. It runs in `/` with
/// the standard streams on the null device. On SIGTERM it exits, frees
/// the lock, and removes its socket.
///
/// Falsification: drop the `setsid` call of the start hook
/// (`client::start`). The holder then shares the session of the starter,
/// and the session assertion goes RED.
#[test]
fn outlives_its_starter() {
    let tmp = TempDir::new().expect("the data directory must open");
    let data_dir = tmp.path().to_path_buf();
    let _guard = HolderGuard {
        data_dir: data_dir.clone(),
    };
    let reaper = orphan_parent();

    let exe = std::env::current_exe().expect("the test binary must have a path");
    let mut starter = common::with_test_history(&mut Command::new(exe))
        .args([
            "--exact",
            "starter_process",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(STARTER_DIR, &data_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("the starter must start");
    let stdout = starter.stdout.take().expect("the output must be piped");
    let starter_pid = i32::try_from(starter.id()).expect("the pid must fit");
    let mut starter = ChildGuard(starter);

    let (lines, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if lines.send(line).is_err() {
                return;
            }
        }
    });
    let deadline = Instant::now() + WAIT_BOUND;
    let holder: i32 = loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let line = receive
            .recv_timeout(left)
            .expect("the starter must report the holder within the bound");
        // The test harness prints the name of the test on the same line.
        if let Some((_, pid)) = line.split_once("holder pid ") {
            break pid.trim().parse().expect("the pid must be a number");
        }
    };
    assert_ne!(holder, starter_pid);
    assert_eq!(
        parent_of(holder),
        Some(starter_pid),
        "the starter started the holder"
    );

    // The starter dies by SIGKILL.
    send_signal(starter_pid, libc::SIGKILL);
    let status = starter.0.wait().expect("the starter must end");
    assert_eq!(status.signal(), Some(libc::SIGKILL));

    // The holder runs on, with the orphan parent of the host.
    assert!(
        wait_until(WAIT_BOUND, || parent_of(holder) == Some(reaper)),
        "the holder must move to the orphan parent {reaper}, found {:?}",
        parent_of(holder)
    );
    assert!(alive(holder), "the holder must outlive its starter");

    // The holder leads its own session.
    // SAFETY: `getsid` takes one number and touches no memory.
    let holder_session = unsafe { libc::getsid(holder) };
    // SAFETY: as above; zero names this process.
    let test_session = unsafe { libc::getsid(0) };
    assert_eq!(holder_session, holder, "the holder must lead a session");
    assert_ne!(holder_session, test_session);

    // The start put the holder in `/` with the null device on the three
    // standard streams. Linux shows both in its process table.
    let proc_dir = PathBuf::from(format!("/proc/{holder}"));
    if proc_dir.exists() {
        assert_eq!(
            std::fs::read_link(proc_dir.join("cwd")).expect("the directory must read"),
            PathBuf::from("/")
        );
        for fd in 0..3 {
            assert_eq!(
                std::fs::read_link(proc_dir.join(format!("fd/{fd}")))
                    .expect("the stream must read"),
                PathBuf::from("/dev/null"),
                "stream {fd}"
            );
        }
    }

    // The holder stays resident with zero terminal sessions.
    std::thread::sleep(Duration::from_secs(1));
    let (answered_by, answer) = runtime().block_on(list_sessions(&data_dir));
    assert_eq!(answered_by, holder, "the same holder must answer");
    assert_eq!(
        answer,
        SessionMsg::Sessions {
            holder: HolderState::Running,
            list: Vec::new(),
            children: Vec::new(),
            more: false,
        }
    );
    assert!(!lock_is_free(&data_dir), "the holder must keep the lock");

    // SIGTERM ends the holder.
    send_signal(holder, libc::SIGTERM);
    assert!(
        wait_until(WAIT_BOUND, || !alive(holder)),
        "the holder must end on SIGTERM"
    );
    assert!(
        lock_is_free(&data_dir),
        "the lock of the ended holder is free"
    );
    assert!(!socket_path(&data_dir).exists(), "the socket file is gone");
}

/// Write a shell script that reports its SIGHUP and then waits.
///
/// The script sets its trap first and then writes `<marks>/ready-<pid>`.
/// It writes `hup` into `<marks>/hup-<pid>` when SIGHUP comes, then exits.
/// The holder runs it as the shell of a pane.
fn hangup_shell(dir: &Path, marks: &Path) -> PathBuf {
    let path = dir.join("hup-shell");
    let script = format!(
        "#!/bin/sh\ntrap 'echo hup > \"{marks}/hup-$$\"; exit 0' HUP\n\
         echo ready > \"{marks}/ready-$$\"\nwhile :; do sleep 0.1; done\n",
        marks = marks.display()
    );
    std::fs::write(&path, script).expect("the script must be written");
    let mut mode = std::fs::metadata(&path)
        .expect("the script must exist")
        .permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut mode, 0o700);
    std::fs::set_permissions(&path, mode).expect("the script must run");
    path
}

/// SIGHUP of this process with SIG_IGN, until the drop.
///
/// The drop puts the old action back.
struct IgnoredHangup {
    /// The action before the change.
    old: libc::sigaction,
}

impl IgnoredHangup {
    /// Set SIGHUP of this process to SIG_IGN, as `nohup` does.
    fn set() -> Self {
        // SAFETY: `sigaction` holds a handler, a signal set, and plain
        // numbers. A zeroed value of that shape is valid.
        let mut ignore: libc::sigaction = unsafe { std::mem::zeroed() };
        ignore.sa_sigaction = libc::SIG_IGN;
        // SAFETY: as above.
        let mut old: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: both values are live locals of the shape that `sigaction`
        // reads and writes.
        let answer = unsafe { libc::sigaction(libc::SIGHUP, &ignore, &mut old) };
        assert_eq!(answer, 0, "SIGHUP must take SIG_IGN");
        Self { old }
    }
}

impl Drop for IgnoredHangup {
    fn drop(&mut self) {
        // SAFETY: `old` holds the action that `sigaction` wrote.
        unsafe { libc::sigaction(libc::SIGHUP, &self.old, std::ptr::null_mut()) };
    }
}

/// Ends the shells of one case at the drop.
///
/// A shell that runs on after a failed assertion gets SIGKILL. The guard
/// ends a process only while its arguments still name the script of the
/// case. A process ID that the system gave again thus stays alone.
struct ShellGuard {
    /// The path of the script of the shells.
    script: PathBuf,
    /// The process IDs of the shells.
    pids: Vec<i32>,
}

impl Drop for ShellGuard {
    fn drop(&mut self) {
        let script = self.script.display().to_string();
        for pid in &self.pids {
            let output = Command::new("ps")
                .args(["-ww", "-o", "args=", "-p", &pid.to_string()])
                .output();
            if output.is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains(&script))
            {
                send_signal(*pid, libc::SIGKILL);
            }
        }
    }
}

/// Read the ignored signals of a process from the process table of Linux.
///
/// The answer is nothing on a system without `/proc`.
fn ignored_signals(pid: i32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find(|line| line.starts_with("SigIgn:"))?;
    u64::from_str_radix(line.trim_start_matches("SigIgn:").trim(), 16).ok()
}

/// SIGTERM closes every pty, and the holder exits.
///
/// Two terminal sessions run with no client. Each shell writes a mark on
/// SIGHUP. The case waits until both shells set their trap. On SIGTERM the
/// holder closes both ptys. The kernel then sends
/// SIGHUP to both shells, both write their mark, and the holder exits.
/// The holder sends no signal of its own: a pty close is the only cause
/// of the SIGHUP.
///
/// Falsification: let the SIGTERM branch of the loop in `holder::serve`
/// continue instead of break. The holder then keeps its ptys, and the
/// wait for the holder exit goes RED.
#[test]
fn sigterm_closes_every_pty() {
    sigterm_case();
}

/// A holder that starts under an ignored SIGHUP still hangs up every
/// shell.
///
/// The case ignores SIGHUP in this process, as `nohup` does, and starts the
/// holder through `connect_or_start`. A guard puts the old action back. On
/// Linux the process table of the holder shows that it does not ignore
/// SIGHUP. The rest is the case of [`sigterm_closes_every_pty`]. On
/// SIGTERM both shells get SIGHUP, write their mark, and end.
///
/// Falsification: drop the call of `reset_signals` in the start hook of
/// `client::start`. The holder then ignores SIGHUP, and the check of its
/// process table goes RED. Drop the call in `pty::spawn_shell` as well. The
/// shells then ignore SIGHUP too, and the wait for their mark goes RED
/// first.
#[test]
fn sigterm_closes_every_pty_under_ignored_hangup() {
    let _ignored = IgnoredHangup::set();
    if let Some(ignored) = sigterm_case() {
        assert_eq!(
            ignored & (1 << (libc::SIGHUP - 1)),
            0,
            "the holder must not ignore SIGHUP: {ignored:#x}"
        );
    }
}

/// Run the case of [`sigterm_closes_every_pty`].
///
/// The answer is the set of the ignored signals of the holder before the
/// SIGTERM. A system without that process table gives nothing.
fn sigterm_case() -> Option<u64> {
    let tmp = TempDir::new().expect("the data directory must open");
    let data_dir = tmp.path().join("data");
    let marks = tmp.path().join("marks");
    std::fs::create_dir_all(&marks).expect("the mark directory must exist");
    let shell = hangup_shell(tmp.path(), &marks);
    let _guard = HolderGuard {
        data_dir: data_dir.clone(),
    };
    let mut shells = ShellGuard {
        script: shell.clone(),
        pids: Vec::new(),
    };

    let rt = runtime();
    let (holder, pids) = rt.block_on(async {
        let mut started = Vec::new();
        for name in ["first", "second"] {
            let mut connection = connect_or_start(&data_dir, Path::new(LPTR))
                .await
                .expect("the holder must answer");
            connection
                .send(&SessionMsg::SessionNew {
                    name: Some(name.to_string()),
                    cwd: Some(tmp.path().display().to_string()),
                    shell: Some(shell.display().to_string()),
                    cols: 80,
                    rows: 24,
                    attach: false,
                    controller: None,
                    kind: None,
                    agent: None,
                    program: None,
                })
                .await
                .expect("the request must go out");
            match connection.recv().await.expect("the answer must come") {
                SessionMsg::SessionStarted { name: got, .. } => assert_eq!(got, name),
                other => panic!("the session must start, got {other:?}"),
            }
            started.push(
                connection
                    .holder_pid()
                    .expect("the kernel must name the holder"),
            );
        }
        let (holder, answer) = list_sessions(&data_dir).await;
        let SessionMsg::Sessions {
            list, more: false, ..
        } = answer
        else {
            panic!("the list must come in one message: {answer:?}");
        };
        assert_eq!(
            list.iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            vec!["first", "second"]
        );
        assert!(started.iter().all(|pid| *pid == holder));
        let pids: Vec<u32> = list.iter().map(|entry| entry.shell_pid).collect();
        (holder, pids)
    });
    shells.pids = pids
        .iter()
        .filter_map(|pid| i32::try_from(*pid).ok())
        .collect();
    for pid in &pids {
        assert!(
            alive(i32::try_from(*pid).expect("the pid must fit")),
            "shell {pid} runs"
        );
        // A shell that starts slowly, as on macOS, would meet the hangup
        // before its trap. The case waits for the trap of each shell.
        let ready = marks.join(format!("ready-{pid}"));
        assert!(
            wait_until(WAIT_BOUND, || ready.exists()),
            "shell {pid} must set its trap"
        );
    }
    let ignored = ignored_signals(holder);

    send_signal(holder, libc::SIGTERM);
    assert!(
        wait_until(WAIT_BOUND, || !alive(holder)),
        "the holder must exit on SIGTERM"
    );
    for pid in &pids {
        let mark = marks.join(format!("hup-{pid}"));
        assert!(
            wait_until(WAIT_BOUND, || mark.exists()),
            "shell {pid} must get SIGHUP"
        );
        assert_eq!(
            std::fs::read_to_string(&mark)
                .expect("the mark must read")
                .trim(),
            "hup"
        );
        assert!(
            wait_until(WAIT_BOUND, || !alive(i32::try_from(*pid).unwrap_or(0))),
            "shell {pid} must end"
        );
    }
    assert!(!socket_path(&data_dir).exists(), "the socket file is gone");
    drop(rt);
    ignored
}

/// The starter role of [`outlives_its_starter`].
///
/// Without [`STARTER_DIR`] the test does nothing. With it, the process
/// starts a holder through `connect_or_start`, prints the holder pid, and
/// waits. The case above kills this process with SIGKILL. The wait
/// carries a bound, so a lost parent never leaves this process behind.
#[test]
fn starter_process() {
    let Some(data_dir) = std::env::var_os(STARTER_DIR) else {
        return;
    };
    runtime().block_on(async move {
        let connection = connect_or_start(Path::new(&data_dir), Path::new(LPTR))
            .await
            .expect("the starter must reach a holder");
        let pid = connection
            .holder_pid()
            .expect("the kernel must name the holder");
        let mut out = std::io::stdout();
        writeln!(out, "holder pid {pid}").expect("the line must print");
        out.flush().expect("the line must leave");
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
}

/// The holder group shows in the help output with its catalog summary.
///
/// The group carries `restart` and `stop`. The bare form, which runs the
/// holder, has no line of its own.
///
/// Falsification: add `hide = true` to the `Holder` command. The help
/// output then lists no holder line, and the assertion goes RED.
#[test]
fn holder_group_is_in_help() {
    let output = Command::new(LPTR)
        .env_remove("RUST_LOG")
        .arg("--help")
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .output()
        .expect("the help must print");
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    let summary = lptr::i18n::Catalog::english().get("msg-holder-help");
    assert!(
        help.lines().any(|line| {
            let line = line.trim_start();
            line.starts_with("holder") && line.contains(&summary)
        }),
        "the help lists the holder group: {help}"
    );
}

/// `holder formats` prints the line of the state check and exits 0. It
/// starts no holder.
///
/// Falsification: let the `formats` action print the state range `2-2`.
/// The line then differs, and that assertion goes RED.
#[test]
fn formats_prints_the_state_and_holder_ranges() {
    let dir = TempDir::new().expect("a data directory");
    let output = Command::new(LPTR)
        .env_remove("RUST_LOG")
        .arg("--data-dir")
        .arg(dir.path())
        .args(["holder", "formats"])
        .env("LANG", "C")
        .env("LC_ALL", "C")
        .env_remove(lptr_cap_terminal::holder::PROTOCOL_RANGE_VAR)
        .stdin(Stdio::null())
        .output()
        .expect("the command must run");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "state 1-1 holder 1-4\n"
    );
    assert!(output.stderr.is_empty(), "{output:?}");
    assert!(!socket_path(dir.path()).exists(), "no holder started");
    assert!(!lock_path(dir.path()).exists(), "no holder took the lock");
}

/// The variable that turns [`activation_child_entry`] into one case of a
/// Service under the socket unit. Its value names the case.
const ACTIVATION_CASE: &str = "LPTR_TEST_ACTIVATION_CASE";

/// The bound of one child case.
const CHILD_BOUND: Duration = Duration::from_secs(180);

/// Run one case of [`activation_child_entry`] in a child process of this
/// test binary.
///
/// The child gets `LPTR_HOLDER_ACTIVATION=socket`, as `lptr.service`
/// sets it. The Services of the child thus read the socket unit form at
/// their start. A fake `systemctl` comes first on its `PATH`. The fake
/// writes a marker file at each call. The answer is the marker path,
/// after a child that passed its case.
fn run_activation_case(case: &str) -> (TempDir, PathBuf) {
    let tools = TempDir::new().expect("a folder for the fake tool");
    let marker = tools.path().join("systemctl-called");
    let fake = tools.path().join("systemctl");
    std::fs::write(
        &fake,
        format!("#!/bin/sh\necho \"$*\" >> '{}'\nexit 1\n", marker.display()),
    )
    .expect("the fake tool must be written");
    std::fs::set_permissions(&fake, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .expect("the fake tool must run");
    let path = format!(
        "{}:{}",
        tools.path().display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let exe = std::env::current_exe().expect("the test binary has a path");
    let mut child = Command::new(exe)
        .args(["--exact", "activation_child_entry", "--nocapture"])
        .env(ACTIVATION_CASE, case)
        .env(
            lptr_cap_terminal::holder::activation::SERVICE_ACTIVATION_VAR,
            lptr_cap_terminal::holder::activation::SERVICE_ACTIVATION_SOCKET,
        )
        .env("PATH", path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the child case must start");
    let guard_pid = child.id();
    let deadline = Instant::now() + CHILD_BOUND;
    let status = loop {
        if let Some(status) = child.try_wait().expect("the child must be waitable") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the child case {case} (pid {guard_pid}) passed {CHILD_BOUND:?}");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut stdout = String::new();
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stdout.take() {
        let _ = std::io::Read::read_to_string(&mut pipe, &mut stdout);
    }
    if let Some(mut pipe) = child.stderr.take() {
        let _ = std::io::Read::read_to_string(&mut pipe, &mut stderr);
    }
    assert!(
        status.success(),
        "the child case {case} must pass: {status}\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains(&format!("activation case {case} done")),
        "the child must run the case {case}: {stdout}"
    );
    (tools, marker)
}

/// A Service under the socket unit makes no systemd call, and it starts
/// no holder. The holder of the socket unit takes the session.
///
/// In the child, the test starts a holder on the socket path of the
/// Target in place of systemd. `terminal new -d` then starts the session
/// in that holder, and `terminal list` lists it. The Target started no
/// process `lptr holder`. The fake `systemctl` wrote no marker.
///
/// Falsification: let `connect_holder` call `connect_or_start` under the
/// variable. The case `unavailable` below then starts a holder, and it
/// goes RED. This case pins the systemctl part.
#[test]
fn activation_service_calls_no_systemctl() {
    let (_tools, marker) = run_activation_case("calls");
    assert!(
        !marker.exists(),
        "the Service must make no systemctl call: {:?}",
        std::fs::read_to_string(&marker)
    );
}

/// A Service under the socket unit that finds no socket file answers
/// `holder_unavailable`. Its warn line names `lptr-holder.socket`, and it
/// starts no holder.
///
/// In the child, the holder of the test serves one session and then
/// stops. The socket file is gone. `terminal new -d` exits 1 with the
/// line of `holder_unavailable`. No process `lptr holder` runs after it.
///
/// Falsification: let `connect_holder` call `connect_or_start` under the
/// variable. The Service then starts a holder, the command exits 0, and
/// the case goes RED.
#[test]
fn activation_service_without_socket_gives_holder_unavailable() {
    let (_tools, marker) = run_activation_case("unavailable");
    assert!(!marker.exists(), "the Service must make no systemctl call");
}

/// The mirror starts no holder under the socket unit.
///
/// In the child, a listening socket at `holder.sock` of the Target counts
/// its accepts. A socket unit with no holder has such a socket. No process holds
/// the holder lock. `terminal list` prints the line of the empty list
/// and exits 0. `process list` on the Target lists no terminal row. The
/// socket counts zero accepts.
///
/// Falsification: drop the lock test of `client::connect`. The mirror
/// and the list then connect, and the accept count goes RED.
#[test]
fn the_mirror_starts_no_holder_under_the_socket_unit() {
    let (_tools, marker) = run_activation_case("mirror");
    assert!(!marker.exists(), "the Service must make no systemctl call");
}

/// The child body of the cases of a Service under the socket unit.
///
/// Without [`ACTIVATION_CASE`] the test does nothing. With it, the process
/// runs that case with the variables of [`run_activation_case`].
#[test]
fn activation_child_entry() {
    let Some(case) = std::env::var(ACTIVATION_CASE).ok() else {
        return;
    };
    runtime().block_on(async {
        match case.as_str() {
            "calls" => activation_case_calls().await,
            "unavailable" => activation_case_unavailable().await,
            "mirror" => activation_case_mirror().await,
            other => panic!("no case {other}"),
        }
    });
    println!("activation case {case} done");
}

/// Start `lptr holder` on the socket path of `data_dir`, in place of
/// systemd, and wait for its socket and its lock.
fn start_unit_holder(data_dir: &Path) -> ChildGuard {
    let child = Command::new(LPTR)
        .env_remove("RUST_LOG")
        .arg("--data-dir")
        .arg(data_dir)
        .arg("holder")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the holder must start");
    assert!(
        wait_until(WAIT_BOUND, || socket_path(data_dir).exists()
            && !lock_is_free(data_dir)),
        "the holder must bind its socket and hold its lock"
    );
    ChildGuard(child)
}

/// The case `calls` of [`activation_service_calls_no_systemctl`].
async fn activation_case_calls() {
    let fixture = common::services::Fixture::start(1).await;
    let data_dir = fixture.target.dir().to_path_buf();
    let holder = start_unit_holder(&data_dir);
    let holder_pid = i32::try_from(holder.0.id()).expect("a process ID fits");
    let prefix = fixture.target_prefix();
    let started = fixture
        .controller_run(
            0,
            &[
                "terminal", "new", &prefix, "-d", "--name", "unit", "--shell", "/bin/sh",
            ],
        )
        .await;
    assert_eq!(started.code, 0, "the start must pass: {}", started.stderr);
    let listed = fixture
        .controller_run(0, &["terminal", "list", &prefix])
        .await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    assert!(
        listed.stdout_text().contains("unit"),
        "the session runs in the holder of the test: {}",
        listed.stdout_text()
    );
    assert_eq!(
        holder_pids(&data_dir),
        [holder_pid],
        "the Service started no process lptr holder"
    );
}

/// The case `unavailable` of
/// [`activation_service_without_socket_gives_holder_unavailable`].
async fn activation_case_unavailable() {
    let log = common::log_sink::LogSink::install();
    let fixture = common::services::Fixture::start(1).await;
    let data_dir = fixture.target.dir().to_path_buf();
    let prefix = fixture.target_prefix();
    let holder = start_unit_holder(&data_dir);
    let holder_pid = i32::try_from(holder.0.id()).expect("a process ID fits");
    let started = fixture
        .controller_run(0, &["terminal", "new", &prefix, "-d", "--shell", "/bin/sh"])
        .await;
    assert_eq!(
        started.code, 0,
        "the first start must pass: {}",
        started.stderr
    );

    send_signal(holder_pid, libc::SIGTERM);
    assert!(
        wait_until(WAIT_BOUND, || !alive(holder_pid) && lock_is_free(&data_dir)),
        "the holder of the test must end"
    );
    drop(holder);
    let _ = std::fs::remove_file(socket_path(&data_dir));
    assert!(!socket_path(&data_dir).exists(), "no socket file stays");

    let refused = fixture
        .controller_run(0, &["terminal", "new", &prefix, "-d", "--shell", "/bin/sh"])
        .await;
    assert_eq!(refused.code, 1, "no socket: {}", refused.stderr);
    let line = lptr::i18n::Catalog::english().get("error-holder-unavailable");
    assert!(
        refused.stderr.contains(&line),
        "the line of holder_unavailable: {}",
        refused.stderr
    );
    let warn = log.lines_with("session holder unavailable");
    assert!(
        warn.iter()
            .any(|line| line.contains("WARN") && line.contains("lptr-holder.socket")),
        "the warn line names the socket unit: {warn:?}"
    );
    assert!(
        holder_pids(&data_dir).is_empty(),
        "the Service started no holder"
    );
}

/// The case `mirror` of [`the_mirror_starts_no_holder_under_the_socket_unit`].
async fn activation_case_mirror() {
    let fixture = common::services::Fixture::start(1).await;
    let data_dir = fixture.target.dir().to_path_buf();
    let prefix = fixture.target_prefix();
    let listener = std::os::unix::net::UnixListener::bind(socket_path(&data_dir))
        .expect("the socket of the unit must bind");
    listener
        .set_nonblocking(true)
        .expect("the listener turns non-blocking");
    assert!(
        !lptr_cap_terminal::holder::socket::lock_held(&data_dir).expect("the lock test must run"),
        "no process holds the holder lock"
    );
    let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let listed = fixture
        .controller_run(0, &["terminal", "list", &prefix])
        .await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let cat = lptr::i18n::Catalog::english();
    assert_eq!(
        listed.stdout_text().trim_end(),
        cat.get("msg-terminal-list-empty"),
        "the line of the empty list"
    );
    let processes = fixture
        .target_run(&["process", "list", "--type", "terminal"])
        .await;
    assert_eq!(processes.code, 0, "{}", processes.stderr);
    assert_eq!(
        processes.stdout_text().trim_end(),
        cat.msg_no_processes(),
        "no terminal row"
    );
    while listener.accept().is_ok() {
        accepts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    assert_eq!(
        accepts.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no connect reached the socket of the unit"
    );
    assert!(
        holder_pids(&data_dir).is_empty(),
        "the Service started no holder"
    );
}
