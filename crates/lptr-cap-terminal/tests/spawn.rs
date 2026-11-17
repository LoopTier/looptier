//! Tests of the rules of the processes that the session holder starts.
//!
//! A holder of a test user runs in this process and serves a temporary
//! data directory. Each case runs its command as an exec child without a
//! session, over the holder socket, as the Service does. The child runs
//! under the user of the test, and every case ends its process before it
//! returns.

use lptr_cap_terminal::client::{HolderConnection, InputError, connect};
use lptr_cap_terminal::holder::serve_as_until;
use lptr_cap_terminal::holder::socket::{VersionRange, exchange_hello, read_msg, socket_path};
use lptr_cap_terminal::session_msg::{
    ERR_CWD_MISSING, ERR_CWD_UNREADABLE, ERR_HOLDER_VERSION, ERR_INPUT_STALLED, ERR_SPAWN_FAILED,
    FD_STDERR, KIND_AGENT, MAX_DATA_BYTES, PaneProgram, SessionMsg, SessionMsgError, encode,
};
use lptr_cap_terminal::spawn::{
    CreditWindow, CwdError, END_GRACE, END_LAST_STEP, ExecEnd, FALLBACK_SHELL, LoginShell,
    check_cwd, descriptor_sweep_bound, group_lives, hold_the_table_reads, join_words, login_shell,
    service_uid,
};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The bound of one step of a case.
const STEP: Duration = Duration::from_secs(10);

/// Build a login shell entry that runs the standard shell.
fn sh_user(home: &Path) -> LoginShell {
    LoginShell {
        shell: PathBuf::from(FALLBACK_SHELL),
        home: home.to_path_buf(),
        name: "tester".to_string(),
    }
}

/// One holder of a test user in this process.
///
/// The drop stops the holder. The holder then ends every child.
struct TestHolder {
    /// The data directory of the holder.
    dir: tempfile::TempDir,
    /// The stop of the holder.
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl TestHolder {
    /// Start a holder whose children run as `user`.
    async fn start(user: LoginShell) -> Self {
        let dir = tempfile::TempDir::new().expect("the data directory must exist");
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let data_dir = dir.path().to_path_buf();
        tokio::spawn(async move {
            let _ = serve_as_until(&data_dir, user, async {
                let _ = stopped.await;
            })
            .await;
        });
        let socket = socket_path(dir.path());
        let deadline = Instant::now() + STEP;
        while !socket.exists() {
            assert!(Instant::now() < deadline, "the holder must bind its socket");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Self {
            dir,
            stop: Some(stop),
        }
    }

    /// Send the start of one command without a session.
    ///
    /// The answer is the connection of the exec. Its first message is
    /// the start answer of the holder.
    async fn start_exec(&self, words: &[String], cwd: Option<&str>) -> HolderConnection {
        let mut connection = connect(self.dir.path())
            .await
            .expect("the holder must answer");
        connection
            .send(&SessionMsg::ExecStart {
                session: None,
                run_async: false,
                words: words.to_vec(),
                cwd: cwd.map(str::to_string),
                controller: None,
            })
            .await
            .expect("the start must go out");
        connection
    }

    /// Run one command and collect its output and its end.
    ///
    /// The call reads the exec to its end, so no output is lost. A
    /// refusal of the holder gives its error code.
    async fn run(&self, words: &[String], cwd: Option<&str>) -> Result<Outcome, String> {
        let mut connection = self.start_exec(words, cwd).await;
        let mut outcome = Outcome::default();
        loop {
            let message = tokio::time::timeout(STEP, connection.recv())
                .await
                .expect("the exec must answer inside the bound")
                .expect("the holder must keep the connection");
            match message {
                SessionMsg::ExecStarted { .. } => {}
                SessionMsg::ExecOutput { fd, data } if fd == FD_STDERR => {
                    outcome.stderr.push_str(&String::from_utf8_lossy(&data));
                }
                SessionMsg::ExecOutput { data, .. } => {
                    outcome.stdout.push_str(&String::from_utf8_lossy(&data));
                }
                SessionMsg::ExecExit { code, signal } => {
                    outcome.end = Some(end_of(code, signal));
                    return Ok(outcome);
                }
                SessionMsg::Error { code, .. } => return Err(code),
                other => panic!("the holder must send no {}", other.kind()),
            }
        }
    }
}

impl Drop for TestHolder {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// What one command carried back.
#[derive(Debug, Default)]
struct Outcome {
    /// The standard output.
    stdout: String,
    /// The error output.
    stderr: String,
    /// The end of the command.
    end: Option<ExecEnd>,
}

impl Outcome {
    /// The end of the command, which every outcome holds.
    fn end(&self) -> ExecEnd {
        self.end.expect("the outcome holds the end")
    }
}

/// Read the end of an `exec_exit` message.
fn end_of(code: Option<i32>, signal: Option<i32>) -> ExecEnd {
    match (code, signal) {
        (_, Some(signal)) => ExecEnd::Signal(signal),
        (Some(code), None) => ExecEnd::Code(code),
        (None, None) => panic!("the end message must carry a status"),
    }
}

/// Wrap one command text as the words of a request.
fn words(text: &str) -> Vec<String> {
    vec![text.to_string()]
}

/// Read the number that one command wrote into a file.
async fn read_pid(path: &Path) -> i32 {
    let deadline = Instant::now() + STEP;
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(path)
            && let Ok(pid) = text.trim().parse::<i32>()
        {
            return pid;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the command must write its process number to {path:?}");
}

/// The login shell comes from the passwd entry of the user.
///
/// The entry of the user of this process names a shell and a home. The
/// two values are absolute paths. The shell of the entry runs a
/// command of the holder in the home of the entry.
///
/// Falsification: let `login_shell` (`src/spawn.rs`) answer the
/// fallback for every user. The home assertion then reads the root
/// directory and the case goes RED.
#[tokio::test]
async fn login_shell_from_passwd() {
    let user = login_shell(service_uid());
    assert!(
        user.shell.is_absolute(),
        "the shell must be an absolute path: {}",
        user.shell.display()
    );
    assert!(
        user.home.is_absolute(),
        "the home must be an absolute path: {}",
        user.home.display()
    );
    assert_ne!(
        user.home,
        PathBuf::from("/"),
        "the entry of this user names its own home"
    );
    assert!(!user.name.is_empty(), "the entry names the user");
    let holder = TestHolder::start(user.clone()).await;
    let outcome = holder
        .run(&words("pwd"), None)
        .await
        .expect("the command must start");
    assert_eq!(
        outcome.end(),
        ExecEnd::Code(0),
        "the command ends with zero"
    );
    assert_eq!(
        outcome.stdout.trim_end(),
        user.home.to_string_lossy(),
        "the command runs in the home of the entry"
    );
}

/// The user number that no passwd entry can carry.
///
/// The system uses this number as the mark of an absent user. A
/// nearby number is a real user on some systems. macOS holds the
/// unprivileged user at the number below this one.
const NO_SUCH_USER: u32 = u32::MAX;

/// A user without a passwd entry runs the standard shell.
///
/// No system holds an entry for [`NO_SUCH_USER`]. The lookup then
/// answers the fallback shell and the root directory.
///
/// Falsification: let `passwd_entry` (`src/spawn.rs`) return the
/// fallback only when the call fails, and keep an empty shell. The
/// shell assertion then reads an empty path and the case goes RED.
#[test]
fn login_shell_falls_back_to_sh() {
    let user = login_shell(NO_SUCH_USER);
    assert_eq!(
        user.shell,
        PathBuf::from(FALLBACK_SHELL),
        "a user without an entry runs the standard shell"
    );
    assert_eq!(
        user.home,
        PathBuf::from("/"),
        "a user without an entry starts at the root"
    );
    assert_eq!(
        LoginShell::fallback().shell,
        PathBuf::from(FALLBACK_SHELL),
        "the fallback names the standard shell"
    );
}

/// The holder joins the words with one space.
///
/// The child runs the login shell with the joined text. The shell
/// splits the text again, so two spaces of the Controller reach the
/// shell as one.
///
/// Falsification: join the words with two spaces in `join_words`
/// (`src/spawn.rs`). The argument assertion then goes RED.
#[tokio::test]
async fn words_joined_with_one_space() {
    let request = vec![
        "echo".to_string(),
        "a".to_string(),
        "b".to_string(),
        "c d".to_string(),
    ];
    assert_eq!(
        join_words(&request),
        "echo a b c d",
        "one space joins two words"
    );
    let home = tempfile::TempDir::new().expect("the home must exist");
    let holder = TestHolder::start(sh_user(home.path())).await;
    let outcome = holder
        .run(&request, None)
        .await
        .expect("the command must start");
    assert_eq!(
        outcome.end(),
        ExecEnd::Code(0),
        "the command ends with zero"
    );
    assert_eq!(
        outcome.stdout, "a b c d\n",
        "the shell splits the joined text"
    );
    assert!(outcome.stderr.is_empty(), "no error: {}", outcome.stderr);
}

/// The login shell reads the profile of the user.
///
/// The home of this case holds a profile with one variable. The child of
/// an ephemeral session runs the shell in its login form, so the
/// variable reaches the command.
///
/// Falsification: drop the `-l` argument of `JobEnv::Login` in
/// `Job::start` (`src/holder/job.rs`). The variable then stays empty and
/// the case goes RED.
#[tokio::test]
async fn login_shell_reads_the_profile() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    std::fs::write(
        home.path().join(".profile"),
        "LPTR_PROFILE_MARK=from-the-profile\nexport LPTR_PROFILE_MARK\n",
    )
    .expect("the profile must be written");
    let holder = TestHolder::start(sh_user(home.path())).await;
    let outcome = holder
        .run(
            &["echo".to_string(), "[$LPTR_PROFILE_MARK]".to_string()],
            None,
        )
        .await
        .expect("the command must start");
    assert_eq!(
        outcome.end(),
        ExecEnd::Code(0),
        "the command ends with zero"
    );
    assert_eq!(
        outcome.stdout, "[from-the-profile]\n",
        "the login shell must read the profile of the home"
    );
}

/// A command without a named directory runs in the home.
///
/// The passwd entry of the user names the home. A command without a
/// named working directory therefore starts there.
///
/// Falsification: let `Holder::start_ephemeral` (`src/holder/mod.rs`)
/// take the root directory for a command without a named one. The case
/// then reads another path and goes RED.
#[tokio::test]
async fn the_default_directory_is_the_home_of_the_user() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let holder = TestHolder::start(sh_user(home.path())).await;
    let outcome = holder
        .run(&words("pwd"), None)
        .await
        .expect("the command must start");
    assert_eq!(
        outcome.end(),
        ExecEnd::Code(0),
        "the command ends with zero"
    );
    let reported =
        std::fs::canonicalize(outcome.stdout.trim_end()).expect("the answer must be a path");
    let named = std::fs::canonicalize(home.path()).expect("the home must exist");
    assert_eq!(reported, named, "the command runs in the home of the user");
}

/// The child reads no standard input.
///
/// A command that reads its input meets the end of the file at once.
/// The holder opens no input for the child, so no Controller can write
/// to it.
///
/// Falsification: give the child the inherited input in `Job::start`
/// (`src/holder/job.rs`). The command then waits for the input of the
/// test process and the case goes RED at the bound.
#[tokio::test]
async fn stdin_is_closed() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let holder = TestHolder::start(sh_user(home.path())).await;
    let outcome = holder
        .run(&words("cat"), None)
        .await
        .expect("the command must start");
    assert_eq!(
        outcome.end(),
        ExecEnd::Code(0),
        "the command ends with zero"
    );
    assert!(outcome.stdout.is_empty(), "the command reads nothing");
    assert!(outcome.stderr.is_empty(), "no error: {}", outcome.stderr);
}

/// Every command leads a new process group.
///
/// The children of the shell join that group. The group is not the
/// group of the holder. The end of one command therefore reaches no
/// other process. `exec_stop` ends the group with its first signal.
///
/// Falsification: drop the `process_group(0)` call in `Job::start`
/// (`src/holder/job.rs`). The child then joins the group of the test
/// process and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn new_process_group_per_exec() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let shell_file = home.path().join("shell.pid");
    let first_file = home.path().join("first.pid");
    let second_file = home.path().join("second.pid");
    // Two children of one command share the group of that command.
    let command = format!(
        "echo $$ > {}; sleep 30 & echo $! > {}; sleep 30 & echo $! > {}; wait",
        shell_file.display(),
        first_file.display(),
        second_file.display()
    );
    let holder = TestHolder::start(sh_user(home.path())).await;
    let mut connection = holder.start_exec(&words(&command), None).await;
    let pgid = read_pid(&shell_file).await;
    // SAFETY: `getpgid` reads the group of one process. It takes one
    // number and touches no memory of this process.
    let own = unsafe { libc::getpgid(0) };
    assert_ne!(pgid, own, "the command leaves the group of the holder");
    // SAFETY: the same call for the shell of the command.
    let child_group = unsafe { libc::getpgid(pgid) };
    assert_eq!(child_group, pgid, "the shell leads its own group");
    assert!(group_lives(pgid), "the group of the command runs");

    let first = read_pid(&first_file).await;
    let second = read_pid(&second_file).await;
    assert_ne!(first, second, "the command starts two children");
    // SAFETY: `getpgid` reads the group of one process. It takes one
    // number and touches no memory of this process.
    assert_eq!(
        unsafe { libc::getpgid(first) },
        pgid,
        "the first child sits in the group of the command"
    );
    // SAFETY: the same call for the second child.
    assert_eq!(
        unsafe { libc::getpgid(second) },
        pgid,
        "the second child sits in the group of the command"
    );

    connection
        .send(&SessionMsg::ExecStop {})
        .await
        .expect("the stop must go out");
    let end = loop {
        match tokio::time::timeout(STEP, connection.recv())
            .await
            .expect("the end must come inside the bound")
            .expect("the holder must keep the connection")
        {
            SessionMsg::ExecExit { code, signal } => break end_of(code, signal),
            _ => continue,
        }
    };
    assert_eq!(
        end,
        ExecEnd::Signal(libc::SIGTERM),
        "the first signal ends a command that takes it"
    );
}

/// The exit code of the command passes through.
///
/// Falsification: answer the code 0 for every status in
/// `ExecEnd::from_status` (`src/spawn.rs`). The case then reads zero
/// and goes RED.
#[tokio::test]
async fn exit_code_passes_through() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let holder = TestHolder::start(sh_user(home.path())).await;
    for code in [0, 3, 7, 127] {
        let outcome = holder
            .run(&["exit".to_string(), code.to_string()], None)
            .await
            .expect("the command must start");
        assert_eq!(outcome.end(), ExecEnd::Code(code), "the code passes");
        assert_eq!(outcome.end().code(), Some(code), "the end carries the code");
        assert_eq!(outcome.end().signal(), None, "the end carries no signal");
    }

    // The shell answers 127 for a command that no path holds.
    let outcome = holder
        .run(&words("no-such-command-xyz"), None)
        .await
        .expect("the command must start");
    assert_eq!(outcome.end(), ExecEnd::Code(127), "the shell answers 127");
    assert!(
        !outcome.stderr.is_empty(),
        "the shell writes its own message on the error output"
    );
}

/// A signal of the command becomes the signal number of the end.
///
/// The Controller reads 128 plus that number as its exit code.
///
/// Falsification: answer the code 0 for a status without a code in
/// `ExecEnd::from_status` (`src/spawn.rs`). The signal assertions then
/// go RED.
#[tokio::test]
async fn signal_maps_to_128_plus_number() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let holder = TestHolder::start(sh_user(home.path())).await;
    for signal in [libc::SIGTERM, libc::SIGKILL] {
        let outcome = holder
            .run(
                &["kill".to_string(), format!("-{signal}"), "$$".to_string()],
                None,
            )
            .await
            .expect("the command must start");
        assert_eq!(
            outcome.end(),
            ExecEnd::Signal(signal),
            "the end names the signal of the command"
        );
        assert_eq!(outcome.end().code(), None, "a signal end carries no code");
        assert_eq!(
            128 + outcome.end().signal().expect("the end names the signal"),
            128 + signal,
            "the Controller reads 128 plus the number"
        );
    }
}

/// A working directory that does not exist stops the command.
///
/// The check runs before the start, so no process starts. The holder
/// answers `cwd_missing`.
///
/// Falsification: let `check_cwd` (`src/spawn.rs`) answer `Ok` for
/// every path. The holder then starts the command and the case goes
/// RED.
#[tokio::test]
async fn cwd_missing_before_spawn() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let missing = home.path().join("no-such-directory");
    assert_eq!(
        check_cwd(&missing.to_string_lossy()),
        Err(CwdError::Missing),
        "a path without a directory is missing"
    );
    assert_eq!(
        CwdError::Missing.code(),
        "cwd_missing",
        "the refusal keeps its code"
    );
    // A path that names a file is no working directory either.
    let file = home.path().join("a-file");
    std::fs::write(&file, b"x").expect("the file must be written");
    assert_eq!(
        check_cwd(&file.to_string_lossy()),
        Err(CwdError::Missing),
        "a file is no working directory"
    );
    let holder = TestHolder::start(sh_user(home.path())).await;
    let answer = holder
        .run(&words("pwd"), Some(&missing.to_string_lossy()))
        .await;
    assert_eq!(
        answer.err().as_deref(),
        Some(ERR_CWD_MISSING),
        "the holder refuses the path"
    );
}

/// A working directory that this user cannot read stops the command.
///
/// The check reads the directory as the user of the holder. A directory
/// without the read right answers with its own code.
///
/// The user of a test can be the first user of the system. That user
/// reads every directory, so the mode of a directory refuses it
/// nothing. A path under a regular file refuses every user, and the
/// first part of the case reads that path.
///
/// Falsification: answer `CwdError::Missing` for every failure in
/// `classify_cwd` (`src/spawn.rs`). The code assertions then go RED,
/// for every user of the host.
#[tokio::test]
async fn cwd_unreadable_before_spawn() {
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::TempDir::new().expect("the home must exist");
    let holder = TestHolder::start(sh_user(home.path())).await;
    // A path under a regular file is the working directory of no
    // user. Every user of the host therefore reads this refusal.
    let file = home.path().join("file");
    std::fs::write(&file, b"x").expect("the file must exist");
    let under = file.join("inside").to_string_lossy().into_owned();
    assert_eq!(
        check_cwd(&under),
        Err(CwdError::Unreadable),
        "a path under a file is no directory that a user reads"
    );
    assert_eq!(
        CwdError::Unreadable.code(),
        "cwd_unreadable",
        "the refusal keeps its code"
    );
    let answer = holder.run(&words("pwd"), Some(&under)).await;
    assert_eq!(
        answer.err().as_deref(),
        Some(ERR_CWD_UNREADABLE),
        "the holder refuses the path"
    );

    let closed = home.path().join("closed");
    std::fs::create_dir(&closed).expect("the directory must exist");
    let mut mode = std::fs::metadata(&closed)
        .expect("the directory must exist")
        .permissions();
    mode.set_mode(0o000);
    std::fs::set_permissions(&closed, mode).expect("the mode must apply");

    let answer = check_cwd(&closed.to_string_lossy());
    if service_uid() == 0 {
        // The first user of the system reads every directory. The
        // mode of this one therefore refuses nothing.
        assert!(
            answer.is_ok(),
            "the first user of the system reads every directory: {answer:?}"
        );
    } else {
        assert_eq!(
            answer,
            Err(CwdError::Unreadable),
            "a directory without the read right is unreadable"
        );
        let refused = holder
            .run(&words("pwd"), Some(&closed.to_string_lossy()))
            .await;
        assert_eq!(
            refused.err().as_deref(),
            Some(ERR_CWD_UNREADABLE),
            "the holder refuses the closed directory"
        );
    }

    // The mode returns, so the directory of the case leaves with the
    // temporary tree.
    let mut mode = std::fs::metadata(&closed)
        .expect("the directory must exist")
        .permissions();
    mode.set_mode(0o700);
    let _ = std::fs::set_permissions(&closed, mode);
}

/// A named working directory carries the command.
///
/// Falsification: drop the `current_dir` call in `Job::start`
/// (`src/holder/job.rs`). The command then runs in the directory of the
/// test process and the case goes RED.
#[tokio::test]
async fn cwd_runs_the_command_there() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let work = home.path().join("work");
    std::fs::create_dir(&work).expect("the directory must exist");
    let holder = TestHolder::start(sh_user(home.path())).await;
    let outcome = holder
        .run(&words("pwd"), Some(&work.to_string_lossy()))
        .await
        .expect("the command must start");
    assert_eq!(
        outcome.end(),
        ExecEnd::Code(0),
        "the command ends with zero"
    );
    let reported =
        std::fs::canonicalize(outcome.stdout.trim_end()).expect("the answer must be a path");
    let named = std::fs::canonicalize(&work).expect("the directory must exist");
    assert_eq!(reported, named, "the command runs in the named directory");
}

/// A command that keeps the first signal gets the second one.
///
/// `exec_stop` ends the group by the group rule: SIGTERM, the grace,
/// then SIGKILL. A command that ignores the first signal therefore ends
/// after the grace, with SIGKILL.
///
/// Falsification: drop the SIGKILL step of the end of `Job`
/// (`src/holder/job.rs`). The command then stays and the case goes RED
/// at the bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_child_that_keeps_sigterm_gets_sigkill_after_five_seconds() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let holder = TestHolder::start(sh_user(home.path())).await;
    let mut connection = holder
        .start_exec(&words("trap '' TERM; sleep 60"), None)
        .await;
    assert!(matches!(
        tokio::time::timeout(STEP, connection.recv()).await,
        Ok(Ok(SessionMsg::ExecStarted { .. }))
    ));
    // The shell installs its trap before the case asks for the end.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let start = Instant::now();
    connection
        .send(&SessionMsg::ExecStop {})
        .await
        .expect("the stop must go out");
    let end = loop {
        match tokio::time::timeout(END_GRACE + STEP, connection.recv())
            .await
            .expect("the end must come after the second signal")
            .expect("the holder must keep the connection")
        {
            SessionMsg::ExecExit { code, signal } => break end_of(code, signal),
            _ => continue,
        }
    };
    let waited = start.elapsed();

    assert_eq!(
        end,
        ExecEnd::Signal(libc::SIGKILL),
        "the second signal ends a command that keeps the first"
    );
    assert!(
        waited >= END_GRACE,
        "the second signal comes after the grace: {waited:?}"
    );
    assert!(
        waited < END_GRACE + Duration::from_secs(5),
        "the second signal comes at the grace: {waited:?}"
    );
}

/// The room that a case gives the scheduler of the host.
const MARGIN: Duration = Duration::from_millis(300);

/// Whether the operating system still holds one process.
fn process_lives(pid: i32) -> bool {
    // SAFETY: `kill` takes two numbers and touches no memory of this
    // process. Signal zero reaches no process.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// End one process of the operating system, after the assertions.
fn end_process(pid: i32) {
    // SAFETY: the same rule as `process_lives` covers this call.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
}

/// Wait until one process of the operating system is gone.
async fn process_gone_within(pid: i32, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if !process_lives(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    !process_lives(pid)
}

/// The command of a member that holds no pipe and keeps SIGTERM.
///
/// The shell writes the number of the member and exits with the code 0.
fn deaf_member(pid_file: &Path) -> String {
    format!(
        "(trap '' TERM; while true; do sleep 1; done) </dev/null >/dev/null 2>&1 & \
         echo $! > {}; exit 0",
        pid_file.display()
    )
}

/// A member that closed the pipes of the command meets the end.
///
/// The shell can start a member that writes nowhere. The pipes of the
/// command then end with the shell. The end of the pipes is therefore no
/// report about the process group. The job reads that group in the
/// operating system.
///
/// Falsification: let `group_member_lives` (`src/spawn.rs`) answer
/// false for every group, and drop the last SIGKILL of `job::run`
/// (`src/holder/job.rs`). The member then survives the command and the
/// case goes RED. Either mutation alone leaves the case GREEN. The last
/// SIGKILL also reaches a member that the read of the group missed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_with_closed_pipes_meets_the_end() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let pid_file = home.path().join("member.pid");
    let holder = TestHolder::start(sh_user(home.path())).await;
    let started = Instant::now();
    let outcome = holder
        .run(
            &words(&format!(
                "sh -c 'sleep 30' >/dev/null 2>&1 & echo $! > {}; exit 0",
                pid_file.display()
            )),
            None,
        )
        .await
        .expect("the command must start");
    let took = started.elapsed();
    let member = read_pid(&pid_file).await;
    let gone = process_gone_within(member, MARGIN).await;
    end_process(member);

    assert!(gone, "the member of the group must meet the end sequence");
    assert!(
        took < END_GRACE,
        "the member takes the first signal, so the command ends inside the grace: {took:?}"
    );
    assert_eq!(
        outcome.end(),
        ExecEnd::Code(0),
        "the command carries the status of its shell"
    );
}

/// A member that keeps the first signal meets the second one.
///
/// The member holds no pipe of the command and it ignores SIGTERM. The
/// job therefore reads the process group until the last step of the
/// deadline. The second signal ends the member there.
///
/// Falsification: let `group_member_lives` (`src/spawn.rs`) answer
/// false for every group. The job then ends with the pipes, the member
/// keeps its own life, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deaf_member_with_closed_pipes_meets_the_second_signal() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let pid_file = home.path().join("member.pid");
    let holder = TestHolder::start(sh_user(home.path())).await;
    let started = Instant::now();
    let outcome = holder
        .run(&words(&deaf_member(&pid_file)), None)
        .await
        .expect("the command must start");
    let took = started.elapsed();
    let member = read_pid(&pid_file).await;
    let gone = process_gone_within(member, END_LAST_STEP).await;
    end_process(member);

    assert!(gone, "the second signal must end the member");
    assert!(
        took >= END_GRACE,
        "the second signal comes at the last step of the deadline: {took:?}"
    );
    assert_eq!(
        outcome.end(),
        ExecEnd::Code(0),
        "the command carries the status of its shell"
    );
}

/// The second signal comes on time when no read of the group answers.
///
/// The job reads the process group between the steps of the end. This
/// case holds every place of that read, so each one waits for a place
/// and answers at its bound. The job keeps its schedule. The deaf member
/// of the group meets the second signal one last step before the
/// deadline.
///
/// Falsification: drop the bound of `scan_group` (`src/spawn.rs`). The
/// read of the group then waits for a place with no end. The job starts
/// no end sequence, the member lives on, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_second_signal_comes_on_time_without_a_read_of_the_group() {
    let places = hold_the_table_reads()
        .await
        .expect("the places of the read must stand");
    let home = tempfile::TempDir::new().expect("the home must exist");
    let pid_file = home.path().join("member.pid");
    let holder = TestHolder::start(sh_user(home.path())).await;
    let _connection = holder
        .start_exec(&words(&deaf_member(&pid_file)), None)
        .await;
    let member = read_pid(&pid_file).await;

    // The end starts at the exit of the shell, which follows the number
    // of the member at once.
    let started = Instant::now();
    let mut gone_at = None;
    while started.elapsed() < END_GRACE + END_LAST_STEP + MARGIN {
        if !process_lives(member) {
            gone_at = Some(started.elapsed());
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    end_process(member);
    places.release();

    let gone_at = gone_at.expect("the second signal must end the member");
    assert!(
        gone_at >= END_GRACE - MARGIN,
        "the second signal waits for its step of the deadline: {gone_at:?}"
    );
    assert!(
        gone_at < END_GRACE + MARGIN,
        "the second signal comes one last step before the deadline: {gone_at:?}"
    );
}

/// A command without a member ends with no wait.
///
/// The shell of this command starts no other process. The read of the
/// process group answers at the exit of the shell, and the command ends
/// there. The end sequence of a group never runs.
///
/// Falsification: let `group_member_lives` (`src/spawn.rs`) answer true
/// for every group. The job then runs its end sequence and the case goes
/// RED.
#[tokio::test]
async fn a_command_without_a_member_ends_at_once() {
    /// The bound of the end of a command that leaves no member.
    const AT_ONCE: Duration = Duration::from_millis(500);

    let home = tempfile::TempDir::new().expect("the home must exist");
    let holder = TestHolder::start(sh_user(home.path())).await;
    // The first command warms the shell, so the timed one reads the end
    // path alone.
    let _ = holder.run(&words("true"), None).await;
    let started = Instant::now();
    let outcome = holder
        .run(&words("echo done"), None)
        .await
        .expect("the command must start");
    let took = started.elapsed();

    assert!(
        took < AT_ONCE,
        "a command without a member ends with no wait: {took:?}"
    );
    assert_eq!(outcome.end(), ExecEnd::Code(0), "the status of its shell");
    assert_eq!(outcome.stdout, "done\n", "the output must arrive");
}

/// A command whose shell does not start gets `spawn_failed`.
///
/// No shell stands at the path of the user entry. The holder answers
/// one error with the code, and no process starts.
///
/// Falsification: map every start error to `resource_exhausted` in
/// `JobError::code` (`src/holder/job.rs`). The code assertion then goes
/// RED.
#[tokio::test]
async fn a_command_that_does_not_start_names_its_code() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let user = LoginShell {
        shell: home.path().join("no-shell"),
        home: home.path().to_path_buf(),
        name: "tester".to_string(),
    };
    let holder = TestHolder::start(user).await;
    let answer = holder.run(&words("echo hi"), None).await;
    assert_eq!(
        answer.err().as_deref(),
        Some(ERR_SPAWN_FAILED),
        "the Controller reads the code of the refusal"
    );
}

/// The command that lists the descriptors of the child.
#[cfg(target_os = "linux")]
const LIST_DESCRIPTORS: &str = "ls /proc/self/fd";

/// The command that lists the descriptors of the child.
#[cfg(not(target_os = "linux"))]
const LIST_DESCRIPTORS: &str = "ls /dev/fd";

/// The highest descriptor that a child may hold.
///
/// The child keeps the standard input, the two outputs, and the
/// directory that its own listing opens.
#[cfg(target_os = "linux")]
const HIGHEST_CHILD_DESCRIPTOR: i32 = 3;

/// The highest descriptor that a child may hold.
///
/// The listing tool of this system opens one descriptor more than the
/// tool of Linux. It keeps the directory of the working directory.
#[cfg(not(target_os = "linux"))]
const HIGHEST_CHILD_DESCRIPTOR: i32 = 4;

/// Run the listing of the descriptors of a child, and read its numbers.
async fn listed_descriptors(holder: &TestHolder) -> Vec<i32> {
    let outcome = holder
        .run(&words(LIST_DESCRIPTORS), None)
        .await
        .expect("the command must start");
    assert_eq!(
        outcome.end(),
        ExecEnd::Code(0),
        "the listing must pass: {}",
        outcome.stderr
    );
    let held: Vec<i32> = outcome
        .stdout
        .split_whitespace()
        .filter_map(|word| word.parse::<i32>().ok())
        .collect();
    assert!(
        !held.is_empty(),
        "the child must list its descriptors: {}",
        outcome.stdout
    );
    held
}

/// The child inherits no descriptor of the holder.
///
/// The holder holds descriptors of its own: the lock file, the socket,
/// every client connection. A test descriptor without the close-on-exec
/// mark stands for them. The child lists its own descriptors, and that
/// number is absent.
///
/// Falsification: drop the `pre_exec` block of `Job::start`
/// (`src/holder/job.rs`). The listing then holds the test descriptor and
/// the case goes RED.
#[tokio::test]
async fn child_inherits_no_descriptor_of_the_service() {
    use std::os::fd::AsRawFd;

    let file = tempfile::NamedTempFile::new().expect("the file must exist");
    // The duplicate carries no close-on-exec mark, so a child of this
    // process would inherit it.
    // SAFETY: `dup` takes one live descriptor and touches no memory of
    // this process. The call returns a new descriptor, or -1.
    let leaked = unsafe { libc::dup(file.as_raw_fd()) };
    assert!(
        leaked > 2,
        "the duplicate must stand above the standard three"
    );

    let home = tempfile::TempDir::new().expect("the home must exist");
    let holder = TestHolder::start(sh_user(home.path())).await;
    let held = listed_descriptors(&holder).await;
    // SAFETY: the descriptor comes from the `dup` above. No other part
    // of this case holds it.
    unsafe { libc::close(leaked) };

    assert!(
        !held.contains(&leaked),
        "the child must inherit no descriptor of the holder: {held:?}"
    );
    assert!(
        held.iter().all(|fd| *fd <= HIGHEST_CHILD_DESCRIPTOR),
        "the child must hold the standard descriptors alone: {held:?}"
    );
}

/// The soft bound of the open descriptors of this process.
fn descriptor_soft_bound() -> i32 {
    // SAFETY: `libc::rlimit` holds two plain numbers, and a zeroed
    // value of that shape is valid.
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: `limit` is a live local value of the shape that
    // `getrlimit` writes.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    if read != 0 {
        return 256;
    }
    i32::try_from(limit.rlim_cur).unwrap_or(i32::MAX)
}

/// A descriptor with a high number does not reach the child.
///
/// The holder can hold a descriptor far above the standard three. The
/// rule of the child covers the whole range, not a short list. That
/// descriptor therefore goes with every other one.
///
/// Falsification: let `range_cloexec` (`src/spawn.rs`) answer nothing
/// and let `sweep_cloexec` return at once. The child then lists the
/// high number and the case goes RED.
#[tokio::test]
async fn a_high_descriptor_does_not_reach_the_child() {
    use std::os::fd::AsRawFd;

    let file = tempfile::NamedTempFile::new().expect("the file must exist");
    // The number sits near the bound of this process, well above the
    // descriptors that the test itself holds.
    let high = (descriptor_soft_bound() - 8).clamp(64, 4096);
    // SAFETY: `dup2` takes two numbers and touches no memory of this
    // process. The target number is free: no part of this case holds
    // it.
    let copied = unsafe { libc::dup2(file.as_raw_fd(), high) };
    assert_eq!(copied, high, "the duplicate must take the high number");

    let home = tempfile::TempDir::new().expect("the home must exist");
    let holder = TestHolder::start(sh_user(home.path())).await;
    let held = listed_descriptors(&holder).await;
    // SAFETY: the descriptor comes from the `dup2` above. No other part
    // of this case holds it.
    unsafe { libc::close(high) };

    assert!(
        !held.contains(&high),
        "the child must inherit no high descriptor of the holder: {held:?}"
    );
    assert!(
        held.iter().all(|fd| *fd <= HIGHEST_CHILD_DESCRIPTOR),
        "the child must hold the standard descriptors alone: {held:?}"
    );
}

/// The window never grows over its first size.
///
/// The Target sends a start message and a last message beside the
/// output of the command. The peer grants the charge of those two
/// frames too, and no read of this end took it. The ceiling holds the
/// window at its first size.
///
/// Falsification: drop the `min(self.ceiling)` of `give`
/// (`src/spawn.rs`). The window then holds more than its first size
/// and the case goes RED.
#[tokio::test]
async fn the_credit_window_never_passes_its_first_size() {
    let window = CreditWindow::new(1000);
    assert_eq!(window.ceiling(), 1000, "the first size is the ceiling");

    // Many small takes, and one grant of the wire for each of them.
    // Every grant carries more charge than its take.
    for _ in 0..50 {
        let took = window.take(10, 10).await;
        assert_eq!(took, 10, "the reader takes what it asked for");
        window.give(512);
    }
    assert_eq!(
        window.left_bytes(),
        1000,
        "the window stands at its first size"
    );

    // The reader empties the window, and one grant refills it.
    let took = window.take(1000, 1000).await;
    assert_eq!(took, 1000, "the reader takes the whole window");
    assert_eq!(window.left_bytes(), 0, "the window is empty");
    window.give(u32::MAX);
    assert_eq!(
        window.left_bytes(),
        1000,
        "one grant of every byte still stops at the ceiling"
    );
}

/// Raise the soft bound of the descriptors of this process.
///
/// The call returns the new bound. It returns the old one when the
/// hard bound of the process forbids the change.
fn raise_soft_bound(want: u64) -> u64 {
    // SAFETY: `libc::rlimit` holds two plain numbers, and a zeroed
    // value of that shape is valid.
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: `limit` is a live local value of the shape that
    // `getrlimit` writes.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return 0;
    }
    if limit.rlim_cur >= want as libc::rlim_t {
        return limit.rlim_cur as u64;
    }
    if limit.rlim_max != libc::RLIM_INFINITY && limit.rlim_max < want as libc::rlim_t {
        return limit.rlim_cur as u64;
    }
    let raised = libc::rlimit {
        rlim_cur: want as libc::rlim_t,
        rlim_max: limit.rlim_max,
    };
    // SAFETY: `raised` is a live local value of the shape that
    // `setrlimit` reads. The new soft bound stays under the hard one.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raised) } != 0 {
        return limit.rlim_cur as u64;
    }
    want
}

/// A descriptor above four thousand does not reach the child.
///
/// The sweep covers the whole hard bound of the descriptors of the
/// holder, not a short range. A descriptor with a high number therefore
/// meets it like every other one.
///
/// Falsification: bound the answer of `descriptor_sweep_bound`
/// (`src/spawn.rs`) at 4096 and let `range_cloexec` answer nothing.
/// The child then lists the high number and the case goes RED.
#[tokio::test]
async fn a_descriptor_above_four_thousand_does_not_reach_the_child() {
    use std::os::fd::AsRawFd;

    let high: i32 = 5000;
    let soft = raise_soft_bound(high as u64 + 64);
    let bound = descriptor_sweep_bound();
    if soft <= high as u64 {
        // The hard bound of this host forbids such a descriptor. The
        // computed bound still covers every descriptor that the host
        // allows.
        assert!(
            i64::from(bound) >= soft as i64,
            "the sweep must cover the whole bound of the process: {bound} for {soft}"
        );
        return;
    }
    let file = tempfile::NamedTempFile::new().expect("the file must exist");
    // SAFETY: `dup2` takes two numbers and touches no memory of this
    // process. The target number is free: no part of this case holds
    // it.
    let copied = unsafe { libc::dup2(file.as_raw_fd(), high) };
    assert_eq!(copied, high, "the duplicate must take the high number");

    let home = tempfile::TempDir::new().expect("the home must exist");
    let holder = TestHolder::start(sh_user(home.path())).await;
    let held = listed_descriptors(&holder).await;
    // SAFETY: the descriptor comes from the `dup2` above. No other part
    // of this case holds it.
    unsafe { libc::close(high) };

    assert!(
        !held.contains(&high),
        "the child must inherit no descriptor above four thousand: {held:?}"
    );
    assert!(
        bound > high,
        "the sweep must cover the high descriptor: {bound}"
    );
}

/// Write one executable script into a folder and answer its path.
fn script(dir: &Path, name: &str, body: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("the script must be written");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
        .expect("the script must run");
    path.display().to_string()
}

/// Wait until a file exists and holds `wanted`, and answer its text.
async fn wait_for_text(path: &Path, wanted: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + STEP;
    loop {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        if wanted(&text) {
            return text;
        }
        assert!(
            Instant::now() < deadline,
            "{path:?} must reach its text, it holds {text:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

impl TestHolder {
    /// Start one Agent session whose pane runs `program`, and answer the
    /// session ID.
    async fn start_program(&self, name: &str, program: PaneProgram, cwd: &Path) -> String {
        let mut connection = connect(self.dir.path())
            .await
            .expect("the holder must answer");
        assert!(connection.serves_programs(), "this holder serves version 3");
        connection
            .send(&SessionMsg::SessionNew {
                name: Some(name.to_string()),
                cwd: Some(cwd.display().to_string()),
                shell: None,
                cols: 80,
                rows: 24,
                attach: false,
                controller: None,
                kind: Some(KIND_AGENT.to_string()),
                agent: Some("codex-work".to_string()),
                program: Some(program),
            })
            .await
            .expect("the start must go out");
        match tokio::time::timeout(STEP, connection.recv()).await {
            Ok(Ok(SessionMsg::SessionStarted { session, .. })) => session,
            other => panic!("the session must start: {other:?}"),
        }
    }
}

/// A program with a spaced argument runs through the login shell and
/// reads its variables.
///
/// The script writes the count of its arguments, each argument on one
/// line, the variable `MARK`, and `TERM`. The arguments hold a space, a
/// `'`, and non-ASCII characters. Each one arrives whole. `MARK` comes
/// twice in the list of the program, and the later value wins. `TERM` is
/// the one of every pane.
///
/// Falsification: join the program with `spawn::join_words` in
/// `pty::spawn_program`. The spaced argument then arrives as two, and
/// the count assertion goes RED.
#[tokio::test]
async fn a_program_runs_with_a_spaced_argument_and_its_variables() {
    let work = tempfile::TempDir::new().expect("the work folder must exist");
    let holder = TestHolder::start(sh_user(work.path())).await;
    let out = work.path().join("out");
    let path = script(
        work.path(),
        "fake-agent",
        &format!(
            "{{ echo \"$#\"; for word in \"$@\"; do echo \"$word\"; done; echo \"$MARK\"; echo \"$TERM\"; }} > '{}'\nexec sleep 600",
            out.display()
        ),
    );
    let program = PaneProgram {
        path,
        args: vec![
            "two words".to_string(),
            "it's".to_string(),
            "é ü".to_string(),
        ],
        env: vec![
            ("MARK".to_string(), "first".to_string()),
            ("MARK".to_string(), "second".to_string()),
        ],
    };
    holder.start_program("task-1", program, work.path()).await;
    let text = wait_for_text(&out, |text| text.lines().count() >= 6).await;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        ["3", "two words", "it's", "é ü", "second", "xterm-256color"],
        "each word arrives whole, and the later variable wins"
    );
}

/// The key-sequence inputs of one connection reach the pane in order.
///
/// The script sets its pty raw and copies every byte to a file. A watch
/// feed reads the list first. Three `session_input` messages on one
/// connection each get `session_input_done` with the session ID. The file
/// then holds the three blocks in order, with the CR unchanged. The feed
/// gets no event in the next half second: an input attaches no client.
///
/// Falsification: let `serve_input` answer the first message only. The
/// second input then gets no answer, and the case goes RED.
#[tokio::test]
async fn session_input_writes_the_bytes_in_order() {
    let work = tempfile::TempDir::new().expect("the work folder must exist");
    let holder = TestHolder::start(sh_user(work.path())).await;
    let out = work.path().join("keys");
    let ready = work.path().join("ready");
    let path = script(
        work.path(),
        "reader",
        &format!(
            "stty raw -echo\n: > '{}'\nexec cat > '{}'",
            ready.display(),
            out.display()
        ),
    );
    let program = PaneProgram {
        path,
        args: Vec::new(),
        env: Vec::new(),
    };
    let session = holder.start_program("keys", program, work.path()).await;
    wait_for_text(&ready, |_| ready.exists()).await;

    let mut feed = connect(holder.dir.path())
        .await
        .expect("the holder must answer");
    feed.send(&SessionMsg::Watch {})
        .await
        .expect("the watch must go out");
    match tokio::time::timeout(STEP, feed.recv()).await {
        Ok(Ok(SessionMsg::Sessions {
            list, more: false, ..
        })) => {
            assert_eq!(list.len(), 1, "the feed lists the session");
            assert_eq!(list[0].kind, KIND_AGENT);
            assert_eq!(list[0].agent.as_deref(), Some("codex-work"));
        }
        other => panic!("the feed must start with the list: {other:?}"),
    }

    let mut connection = connect(holder.dir.path())
        .await
        .expect("the holder must answer");
    for block in [&b"one "[..], b"two\r", b"three"] {
        let answered = tokio::time::timeout(STEP, connection.input("keys", block.to_vec()))
            .await
            .expect("the input must answer inside the bound")
            .expect("the input must pass");
        assert_eq!(answered, session, "the answer names the session ID");
    }
    let text = wait_for_text(&out, |text| text.len() >= 13).await;
    assert_eq!(
        text, "one two\rthree",
        "the bytes arrive in order, unchanged"
    );
    let quiet = tokio::time::timeout(Duration::from_millis(500), feed.recv()).await;
    assert!(quiet.is_err(), "no event comes from an input: {quiet:?}");
}

/// A `session_input` over the block bound never reaches the pane.
///
/// The encode refuses a block of 32 769 bytes. A body built by hand
/// fails the decode of the holder: the holder closes the connection with
/// no answer. The pane reads no byte.
///
/// Falsification: drop the `data` bound of `session_input` in
/// `SessionMsg::check`. The holder then writes the block, and the file
/// assertion goes RED.
#[tokio::test]
async fn session_input_over_the_cap_is_refused() {
    let work = tempfile::TempDir::new().expect("the work folder must exist");
    let holder = TestHolder::start(sh_user(work.path())).await;
    let out = work.path().join("keys");
    let ready = work.path().join("ready");
    let path = script(
        work.path(),
        "reader",
        &format!(
            "stty raw -echo\n: > '{}'\nexec cat > '{}'",
            ready.display(),
            out.display()
        ),
    );
    let program = PaneProgram {
        path,
        args: Vec::new(),
        env: Vec::new(),
    };
    holder.start_program("keys", program, work.path()).await;
    wait_for_text(&ready, |_| ready.exists()).await;

    let oversized = SessionMsg::SessionInput {
        session: "keys".to_string(),
        data: vec![b'x'; MAX_DATA_BYTES + 1],
    };
    assert!(
        matches!(
            encode(&oversized),
            Err(SessionMsgError::FieldTooLong { field: "data", .. })
        ),
        "the encode refuses the block"
    );
    let mut raw_body = Vec::new();
    ciborium::into_writer(&oversized, &mut raw_body).expect("the raw body writes");
    let connection = connect(holder.dir.path())
        .await
        .expect("the holder must answer");
    let mut stream = connection.into_stream();
    lptr_ipc::write_frame(&mut stream, &raw_body)
        .await
        .expect("the raw frame must go out");
    let answer = tokio::time::timeout(STEP, read_msg(&mut stream))
        .await
        .expect("the holder must close inside the bound");
    assert!(answer.is_err(), "the holder answers nothing: {answer:?}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        std::fs::read(&out).unwrap_or_default(),
        Vec::<u8>::new(),
        "the pane reads no byte"
    );
}

/// A pane that reads no keys answers `input_stalled` after the bound.
///
/// The script sets its pty raw and sleeps. Blocks of 32 768 bytes then
/// fill the pty, the store of the pane, and the key channel. Each block
/// before that gets its answer at once. The first block that finds no
/// room answers `input_stalled` after 5 s, and before 8 s.
///
/// Falsification: drop the timeout of `Holder::input`. The full block
/// then waits for good, and the step bound of the case goes RED.
#[tokio::test]
async fn a_stalled_pty_gives_input_stalled() {
    let work = tempfile::TempDir::new().expect("the work folder must exist");
    let holder = TestHolder::start(sh_user(work.path())).await;
    let ready = work.path().join("ready");
    let path = script(
        work.path(),
        "deaf",
        &format!("stty raw -echo\n: > '{}'\nexec sleep 600", ready.display()),
    );
    let program = PaneProgram {
        path,
        args: Vec::new(),
        env: Vec::new(),
    };
    holder.start_program("deaf", program, work.path()).await;
    wait_for_text(&ready, |_| ready.exists()).await;

    let mut connection = connect(holder.dir.path())
        .await
        .expect("the holder must answer");
    let mut taken = 0;
    let stalled = loop {
        assert!(taken < 64, "the pane must stall within 64 blocks");
        let started = Instant::now();
        let answer =
            tokio::time::timeout(STEP, connection.input("deaf", vec![b'k'; MAX_DATA_BYTES]))
                .await
                .expect("each input answers inside the step bound");
        match answer {
            Ok(_) => taken += 1,
            Err(InputError::Holder(code)) => break (code, started.elapsed()),
            Err(error) => panic!("the input must answer: {error}"),
        }
    };
    assert!(taken > 0, "the first blocks find room");
    assert_eq!(stalled.0, ERR_INPUT_STALLED);
    assert!(
        stalled.1 >= Duration::from_millis(4_900) && stalled.1 < Duration::from_secs(8),
        "the stall answers after the bound: {:?}",
        stalled.1
    );
}

/// A holder of the range 1 to 2 gets no start form and no input.
///
/// A fake holder in the test answers the `hello` with the range 1 to 2.
/// The connection then agrees version 2. The start form and the
/// key-sequence input fail at the client with `holder_version`, and the
/// fake holder reads no message. A plain `session_list` still goes out.
///
/// Falsification: drop the version check of `HolderConnection::send`.
/// The start form then reaches the fake holder, and the case goes RED.
#[tokio::test]
async fn an_old_range_refuses_a_program() {
    let dir = tempfile::TempDir::new().expect("the data directory must exist");
    // The client connects only to a holder that holds the lock.
    let _lock = lptr_cap_terminal::holder::socket::take_lock(dir.path())
        .expect("the lock must open")
        .expect("no other holder runs");
    let listener =
        tokio::net::UnixListener::bind(socket_path(dir.path())).expect("the socket must bind");
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("one connection must come");
        exchange_hello(&mut stream, VersionRange { min: 1, max: 2 })
            .await
            .expect("the hello must pass");
        let first = tokio::time::timeout(Duration::from_secs(2), read_msg(&mut stream)).await;
        let _ = seen_tx.send(
            first
                .ok()
                .and_then(Result::ok)
                .map(|message| message.kind()),
        );
    });
    let mut connection = connect(dir.path()).await.expect("the fake must answer");
    assert_eq!(connection.version(), 2, "the ranges meet at 2");
    assert!(!connection.serves_programs());
    let start = SessionMsg::SessionNew {
        name: None,
        cwd: None,
        shell: None,
        cols: 80,
        rows: 24,
        attach: false,
        controller: None,
        kind: Some(KIND_AGENT.to_string()),
        agent: Some("codex-work".to_string()),
        program: Some(PaneProgram {
            path: "/usr/bin/true".to_string(),
            args: Vec::new(),
            env: Vec::new(),
        }),
    };
    let refused = connection.send(&start).await.expect_err("the start fails");
    assert_eq!(refused.code(), Some(ERR_HOLDER_VERSION), "{refused}");
    match connection.input("task-1", b"x".to_vec()).await {
        Err(InputError::Connection(error)) => {
            assert_eq!(error.code(), Some(ERR_HOLDER_VERSION), "{error}");
        }
        other => panic!("the input fails with holder_version: {other:?}"),
    }
    connection
        .send(&SessionMsg::SessionList { controller: None })
        .await
        .expect("a plain request still goes out");
    let seen = seen_rx.await.expect("the fake must report");
    assert_eq!(seen, Some("session_list"), "the fake reads the list alone");
}
