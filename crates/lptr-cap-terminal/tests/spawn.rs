//! Unit tests of the spawn of one command.
//!
//! Every case starts a real child process. The child runs under the
//! user of the test, and every case ends its process before it
//! returns.

use lptr_cap_terminal::spawn::{
    CreditWindow, CwdError, END_GRACE, ExecEnd, FALLBACK_SHELL, LoginShell, OutputBlock,
    SpawnError, SpawnRequest, check_cwd, descriptor_sweep_bound, end_group, group_lives,
    join_words, login_shell, read_pipe, service_uid, spawn,
};
use lptr_cap_terminal::wire::{ExecMsg, decode};
use lptr_proto::MIN_DATA_CHARGE;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The bound of one step of a case.
const STEP: Duration = Duration::from_secs(10);

/// Read the descriptor and the bytes of one block.
///
/// The reader of a pipe builds the message of the wire. The case reads
/// what the Controller would read.
fn output_of(block: &OutputBlock) -> (u8, Vec<u8>) {
    match decode(&block.body).expect("the block must carry one output message") {
        ExecMsg::Output { fd, data } => (fd, data),
        other => panic!(
            "the block must carry an output message, got {}",
            other.kind()
        ),
    }
}

/// Build a login shell entry that runs the standard shell.
fn sh_user(home: &Path) -> LoginShell {
    LoginShell {
        shell: PathBuf::from(FALLBACK_SHELL),
        home: home.to_path_buf(),
        name: "tester".to_string(),
    }
}

/// Run one command and collect its output and its end.
///
/// The call reads both pipes to their end, so no output is lost.
async fn run(request: &SpawnRequest) -> (String, String, ExecEnd) {
    let mut spawned = spawn(request).expect("the command must start");
    let credit = Arc::new(CreditWindow::new(1 << 20));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<OutputBlock>(4);
    let out = tokio::spawn(read_pipe(
        1,
        spawned.stdout,
        Arc::clone(&credit),
        tx.clone(),
    ));
    let err = tokio::spawn(read_pipe(2, spawned.stderr, Arc::clone(&credit), tx));
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    while let Some(block) = tokio::time::timeout(STEP, rx.recv())
        .await
        .expect("the output must arrive inside the bound")
    {
        match output_of(&block) {
            (1, data) => stdout.extend_from_slice(&data),
            (2, data) => stderr.extend_from_slice(&data),
            (other, _) => panic!("the block names the descriptor {other}"),
        }
    }
    out.await.expect("the output reader must finish");
    err.await.expect("the error reader must finish");
    let end = tokio::time::timeout(STEP, spawned.guard.reap())
        .await
        .expect("the command must end inside the bound");
    (
        String::from_utf8_lossy(&stdout).into_owned(),
        String::from_utf8_lossy(&stderr).into_owned(),
        end,
    )
}

/// The login shell comes from the passwd entry of the user.
///
/// The entry of the user of this process names a shell and a home. The
/// two values are absolute paths, and the shell starts a command.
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

    // The shell of the entry runs a command in the home of the entry.
    let request = SpawnRequest::prepare(user.clone(), &["pwd".to_string()], None)
        .expect("the request must build");
    assert_eq!(
        request.cwd(),
        user.home,
        "a command without a named directory runs in the home"
    );
    let (stdout, _, end) = run(&request).await;
    assert_eq!(end, ExecEnd::Code(0), "the command must end with zero");
    assert_eq!(
        stdout.trim_end(),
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

/// The Target joins the words with one space.
///
/// The child runs the login shell with the joined text. The shell
/// splits the text again, so two spaces of the Controller reach the
/// shell as one.
///
/// Falsification: join the words with two spaces in `join_words`
/// (`src/spawn.rs`). The argument assertion then goes RED.
#[tokio::test]
async fn words_joined_with_one_space() {
    let words = vec![
        "echo".to_string(),
        "a".to_string(),
        "b".to_string(),
        "c d".to_string(),
    ];
    assert_eq!(
        join_words(&words),
        "echo a b c d",
        "one space joins two words"
    );

    let home = tempfile::TempDir::new().expect("the home must exist");
    let user = sh_user(home.path());
    let request = SpawnRequest::prepare(user, &words, None).expect("the request must build");
    assert_eq!(
        request.command(),
        "echo a b c d",
        "the request holds the joined text"
    );
    assert_eq!(
        request.shell_arguments(),
        ["-l", "-c", "echo a b c d"],
        "the child runs the login form of the shell"
    );
    assert_eq!(
        request.shell(),
        Path::new(FALLBACK_SHELL),
        "the child runs the shell of the entry"
    );

    let (stdout, stderr, end) = run(&request).await;
    assert_eq!(end, ExecEnd::Code(0), "the command must end with zero");
    assert_eq!(stdout, "a b c d\n", "the shell splits the joined text");
    assert!(stderr.is_empty(), "the command writes no error: {stderr}");
}

/// The login shell reads the profile of the user.
///
/// The home of this case holds a profile with one variable. The child
/// runs the shell in its login form, so the variable reaches the
/// command.
///
/// Falsification: drop the `-l` argument in `spawn` (`src/spawn.rs`).
/// The variable then stays empty and the case goes RED.
#[tokio::test]
async fn login_shell_reads_the_profile() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    std::fs::write(
        home.path().join(".profile"),
        "LPTR_PROFILE_MARK=from-the-profile\nexport LPTR_PROFILE_MARK\n",
    )
    .expect("the profile must be written");
    let user = sh_user(home.path());
    let request = SpawnRequest::prepare(
        user,
        &["echo".to_string(), "[$LPTR_PROFILE_MARK]".to_string()],
        None,
    )
    .expect("the request must build");
    let (stdout, _, end) = run(&request).await;
    assert_eq!(end, ExecEnd::Code(0), "the command must end with zero");
    assert_eq!(
        stdout, "[from-the-profile]\n",
        "the login shell must read the profile of the home"
    );
}

/// A command without a named directory runs in the home.
///
/// The passwd entry of the Service user names the home. A command
/// without a named working directory therefore starts there.
///
/// Falsification: let `SpawnRequest::prepare` (`src/spawn.rs`) take
/// the root directory for a command without a named one. The case then
/// reads another path and goes RED.
#[tokio::test]
async fn the_default_directory_is_the_home_of_the_user() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let request = SpawnRequest::prepare(sh_user(home.path()), &["pwd".to_string()], None)
        .expect("the request must build");
    assert_eq!(
        request.cwd(),
        home.path(),
        "the request holds the home of the user"
    );
    let (stdout, _, end) = run(&request).await;
    assert_eq!(end, ExecEnd::Code(0), "the command must end with zero");
    let reported = std::fs::canonicalize(stdout.trim_end()).expect("the answer must be a path");
    let named = std::fs::canonicalize(home.path()).expect("the home must exist");
    assert_eq!(reported, named, "the command runs in the home of the user");
}

/// The child reads no standard input.
///
/// A command that reads its input meets the end of the file at once.
/// The Target opens no input for the child, so no Controller can write
/// to it.
///
/// Falsification: give the child the inherited input in `spawn`
/// (`src/spawn.rs`). The command then waits for the input of the test
/// process and the case goes RED at the bound.
#[tokio::test]
async fn stdin_is_closed() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let request = SpawnRequest::prepare(sh_user(home.path()), &["cat".to_string()], None)
        .expect("the request must build");
    let (stdout, stderr, end) = run(&request).await;
    assert_eq!(end, ExecEnd::Code(0), "the command must end with zero");
    assert!(stdout.is_empty(), "the command reads nothing: {stdout}");
    assert!(stderr.is_empty(), "the command writes no error: {stderr}");
}

/// Every command leads a new process group.
///
/// The children of the shell join that group. The group is not the
/// group of the Service. The end of one command therefore reaches no
/// other process.
///
/// Falsification: drop the `process_group(0)` call in `spawn`
/// (`src/spawn.rs`). The child then joins the group of the test
/// process and the case goes RED.
#[tokio::test]
async fn new_process_group_per_exec() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let first_file = home.path().join("first.pid");
    let second_file = home.path().join("second.pid");
    // Two children of one command share the group of that command.
    let command = format!(
        "sleep 30 & echo $! > {}; sleep 30 & echo $! > {}; wait",
        first_file.display(),
        second_file.display()
    );
    let request = SpawnRequest::prepare(sh_user(home.path()), &[command], None)
        .expect("the request must build");
    let mut spawned = spawn(&request).expect("the command must start");
    let pgid = spawned.pgid;
    assert_eq!(
        i32::try_from(spawned.pid).expect("the process number must fit"),
        pgid,
        "the shell leads the group of its command"
    );
    // SAFETY: `getpgid` reads the group of one process. It takes one
    // number and touches no memory of this process.
    let own = unsafe { libc::getpgid(0) };
    assert_ne!(pgid, own, "the command leaves the group of the service");
    // SAFETY: the same call for the process of the command.
    let child_group = unsafe { libc::getpgid(pgid) };
    assert_eq!(child_group, pgid, "the child sits in its own group");
    assert!(group_lives(pgid), "the group of the command runs");

    // Both children of the command sit in the group of the command.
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

    end_group(pgid, Duration::from_millis(50)).await;
    let end = tokio::time::timeout(STEP, spawned.guard.reap())
        .await
        .expect("the command must end inside the bound");
    assert_eq!(
        end,
        ExecEnd::Signal(libc::SIGTERM),
        "the first signal ends a command that takes it"
    );
}

/// The exit code of the command passes through.
///
/// Falsification: answer `ExecEnd::Code(0)` for every status in
/// `ExecEnd::from_status` (`src/spawn.rs`). The case then reads zero
/// and goes RED.
#[tokio::test]
async fn exit_code_passes_through() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    for code in [0, 3, 7, 127] {
        let request = SpawnRequest::prepare(
            sh_user(home.path()),
            &["exit".to_string(), code.to_string()],
            None,
        )
        .expect("the request must build");
        let (_, _, end) = run(&request).await;
        assert_eq!(end, ExecEnd::Code(code), "the code of the command passes");
        assert_eq!(end.code(), Some(code), "the end carries the code");
        assert_eq!(end.signal(), None, "the end carries no signal");
    }

    // The shell answers 127 for a command that no path holds.
    let request = SpawnRequest::prepare(
        sh_user(home.path()),
        &["no-such-command-xyz".to_string()],
        None,
    )
    .expect("the request must build");
    let (_, stderr, end) = run(&request).await;
    assert_eq!(end, ExecEnd::Code(127), "the shell answers 127");
    assert!(
        !stderr.is_empty(),
        "the shell writes its own message on the error output"
    );
}

/// A signal of the command becomes the signal number of the end.
///
/// The Controller reads 128 plus that number as its exit code.
///
/// Falsification: answer `ExecEnd::Code(0)` for a status without a code
/// in `ExecEnd::from_status` (`src/spawn.rs`). The signal assertions
/// then go RED.
#[tokio::test]
async fn signal_maps_to_128_plus_number() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    for signal in [libc::SIGTERM, libc::SIGKILL] {
        let request = SpawnRequest::prepare(
            sh_user(home.path()),
            &["kill".to_string(), format!("-{signal}"), "$$".to_string()],
            None,
        )
        .expect("the request must build");
        let (_, _, end) = run(&request).await;
        assert_eq!(
            end,
            ExecEnd::Signal(signal),
            "the end names the signal of the command"
        );
        assert_eq!(end.code(), None, "a signal end carries no code");
        assert_eq!(
            128 + end.signal().expect("the end names the signal"),
            128 + signal,
            "the Controller reads 128 plus the number"
        );
    }
}

/// A working directory that does not exist stops the command.
///
/// The check runs before the spawn, so no process starts.
///
/// Falsification: let `check_cwd` (`src/spawn.rs`) answer `Ok` for
/// every path. The request then builds and the case goes RED.
#[test]
fn cwd_missing_before_spawn() {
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

    let error = SpawnRequest::prepare(
        sh_user(home.path()),
        &["pwd".to_string()],
        Some(&missing.to_string_lossy()),
    )
    .expect_err("the request must refuse the path");
    assert!(
        matches!(error, SpawnError::Cwd(CwdError::Missing)),
        "the request carries the refusal: {error}"
    );
}

/// A working directory that this user cannot read stops the command.
///
/// The check reads the directory as the Service user. A directory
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
#[test]
fn cwd_unreadable_before_spawn() {
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::TempDir::new().expect("the home must exist");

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
    let error = SpawnRequest::prepare(sh_user(home.path()), &["pwd".to_string()], Some(&under))
        .expect_err("the request must refuse the path");
    assert!(
        matches!(error, SpawnError::Cwd(CwdError::Unreadable)),
        "the request carries the refusal: {error}"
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
        let error = SpawnRequest::prepare(
            sh_user(home.path()),
            &["pwd".to_string()],
            Some(&closed.to_string_lossy()),
        )
        .expect_err("the request must refuse the path");
        assert!(
            matches!(error, SpawnError::Cwd(CwdError::Unreadable)),
            "the request carries the refusal: {error}"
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
/// Falsification: drop the `current_dir` call in `spawn`
/// (`src/spawn.rs`). The command then runs in the directory of the
/// test process and the case goes RED.
#[tokio::test]
async fn cwd_runs_the_command_there() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let work = home.path().join("work");
    std::fs::create_dir(&work).expect("the directory must exist");
    let request = SpawnRequest::prepare(
        sh_user(home.path()),
        &["pwd".to_string()],
        Some(&work.to_string_lossy()),
    )
    .expect("the request must build");
    assert_eq!(request.cwd(), work, "the request holds the named directory");
    let (stdout, _, end) = run(&request).await;
    assert_eq!(end, ExecEnd::Code(0), "the command must end with zero");
    let reported = std::fs::canonicalize(stdout.trim_end()).expect("the answer must be a path");
    let named = std::fs::canonicalize(&work).expect("the directory must exist");
    assert_eq!(reported, named, "the command runs in the named directory");
}

/// A command that keeps the first signal gets the second one.
///
/// The end of a group sends SIGTERM, waits the grace, and then sends
/// SIGKILL. A command that ignores the first signal therefore ends
/// after the grace.
///
/// Falsification: drop the SIGKILL step of `end_group`
/// (`src/spawn.rs`). The command then stays and the case goes RED at
/// the bound.
#[tokio::test]
async fn end_group_sigkill_after_five_seconds() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let request = SpawnRequest::prepare(
        sh_user(home.path()),
        &["trap '' TERM; sleep 60".to_string()],
        None,
    )
    .expect("the request must build");
    let mut spawned = spawn(&request).expect("the command must start");
    let pgid = spawned.pgid;
    // The shell installs its trap before the case asks for the end.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let start = Instant::now();
    end_group(pgid, END_GRACE).await;
    let end = tokio::time::timeout(Duration::from_secs(3), spawned.guard.reap())
        .await
        .expect("the command must end after the second signal");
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

/// The pipe reader waits for the credit of the stream.
///
/// The window starts at zero, so the reader takes nothing. The output
/// of the command stays in its pipe. The reader takes the bytes after
/// the window grows.
///
/// Falsification: let `read_pipe` (`src/spawn.rs`) read before it takes
/// the credit. The first assertion then reads a block and goes RED.
#[tokio::test]
async fn pipe_reader_waits_for_credit() {
    let home = tempfile::TempDir::new().expect("the home must exist");
    let request = SpawnRequest::prepare(
        sh_user(home.path()),
        &["echo".to_string(), "ready".to_string()],
        None,
    )
    .expect("the request must build");
    let mut spawned = spawn(&request).expect("the command must start");
    let credit = Arc::new(CreditWindow::empty(4 * MIN_DATA_CHARGE));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<OutputBlock>(4);
    let reader = tokio::spawn(read_pipe(1, spawned.stdout, Arc::clone(&credit), tx));

    let quiet = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await;
    assert!(quiet.is_err(), "a window at zero holds every byte");
    assert_eq!(credit.left_bytes(), 0, "the window stays empty");

    credit.give(4 * MIN_DATA_CHARGE);
    let block = tokio::time::timeout(STEP, rx.recv())
        .await
        .expect("the block must arrive after the credit")
        .expect("the reader must send the block");
    assert_eq!(output_of(&block).0, 1, "the block names the output");
    assert_eq!(
        output_of(&block).1,
        b"ready\n",
        "the block carries every byte"
    );
    assert_eq!(
        block.charge, MIN_DATA_CHARGE,
        "a short block takes the charge of the smallest frame"
    );
    assert_eq!(
        credit.left_bytes(),
        4 * MIN_DATA_CHARGE - MIN_DATA_CHARGE,
        "the reader gives back the charge that its frame does not cost"
    );

    drop(rx);
    let _ = tokio::time::timeout(STEP, reader).await;
    let _ = spawned.guard.reap().await;
    let _ = spawned.stderr;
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

/// The child inherits no descriptor of the Service.
///
/// The Service holds descriptors of its own: the lock file, the local
/// socket, every live connection. A test descriptor without the
/// close-on-exec mark stands for them. The child lists its own
/// descriptors, and that number is absent.
///
/// Falsification: drop the `pre_exec` block of `spawn`
/// (`src/spawn.rs`). The listing then holds the test descriptor and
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
    let request =
        SpawnRequest::prepare(sh_user(home.path()), &[LIST_DESCRIPTORS.to_string()], None)
            .expect("the request must build");
    let (stdout, stderr, end) = run(&request).await;
    // SAFETY: the descriptor comes from the `dup` above. No other part
    // of this case holds it.
    unsafe { libc::close(leaked) };

    assert_eq!(end, ExecEnd::Code(0), "the listing must pass: {stderr}");
    let held: Vec<i32> = stdout
        .split_whitespace()
        .filter_map(|word| word.parse::<i32>().ok())
        .collect();
    assert!(
        !held.is_empty(),
        "the child must list its descriptors: {stdout}"
    );
    assert!(
        !held.contains(&leaked),
        "the child must inherit no descriptor of the service: {held:?}"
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
/// The Service can hold a descriptor far above the standard three. The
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
    let request =
        SpawnRequest::prepare(sh_user(home.path()), &[LIST_DESCRIPTORS.to_string()], None)
            .expect("the request must build");
    let (stdout, stderr, end) = run(&request).await;
    // SAFETY: the descriptor comes from the `dup2` above. No other part
    // of this case holds it.
    unsafe { libc::close(high) };

    assert_eq!(end, ExecEnd::Code(0), "the listing must pass: {stderr}");
    let held: Vec<i32> = stdout
        .split_whitespace()
        .filter_map(|word| word.parse::<i32>().ok())
        .collect();
    assert!(
        !held.is_empty(),
        "the child must list its descriptors: {stdout}"
    );
    assert!(
        !held.contains(&high),
        "the child must inherit no high descriptor of the service: {held:?}"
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
/// frames too, and no reader of this end took it. The ceiling holds
/// the window at its first size.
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

/// Read the number that one command wrote into a file.
async fn read_pid(path: &Path) -> i32 {
    let deadline = std::time::Instant::now() + STEP;
    while std::time::Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(path)
            && let Ok(pid) = text.trim().parse::<i32>()
        {
            return pid;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the command must write its process number to {path:?}");
}

/// The reader charges the frame of a block, not the pipe bytes.
///
/// The peer returns the charge of each frame that it read, and the
/// smallest frame costs `MIN_DATA_CHARGE`. The reader of this end takes
/// that same unit. The window of the Target and the window of the peer
/// then hold one number. A window of two charges therefore carries two
/// blocks of any size, and the Target holds no more than that.
///
/// Falsification: let `read_pipe` (`src/spawn.rs`) give back every byte
/// that the read did not take. The window then carries the third block
/// and the case goes RED.
#[tokio::test]
async fn the_reader_charges_the_frame_of_each_block() {
    use tokio::io::AsyncWriteExt;

    let (mut writer, pipe) = tokio::io::duplex(4096);
    let credit = Arc::new(CreditWindow::new(2 * MIN_DATA_CHARGE));
    let (tx, mut rx) = tokio::sync::mpsc::channel::<OutputBlock>(4);
    let reader = tokio::spawn(read_pipe(1, pipe, Arc::clone(&credit), tx));

    let mut held = 0usize;
    for line in [&b"a\n"[..], &b"b\n"[..]] {
        writer
            .write_all(line)
            .await
            .expect("the line must be written");
        let block = tokio::time::timeout(STEP, rx.recv())
            .await
            .expect("the block must arrive inside the bound")
            .expect("the reader must send the block");
        assert_eq!(
            block.charge, MIN_DATA_CHARGE,
            "a short block takes the charge of the smallest frame"
        );
        held += output_of(&block).1.len();
    }
    assert_eq!(held, 4, "the Target holds the bytes of both blocks");
    assert_eq!(
        credit.left_bytes(),
        0,
        "two blocks spend a window of two charges"
    );

    // The third line waits in the pipe: the window carries no frame.
    writer
        .write_all(b"c\n")
        .await
        .expect("the line must be written");
    let quiet = tokio::time::timeout(Duration::from_millis(300), rx.recv()).await;
    assert!(quiet.is_err(), "a window under one charge holds every byte");

    // The peer returns the charge of one frame.
    credit.give(MIN_DATA_CHARGE);
    let block = tokio::time::timeout(STEP, rx.recv())
        .await
        .expect("the block must arrive after the credit")
        .expect("the reader must send the block");
    assert_eq!(
        output_of(&block).1,
        b"c\n",
        "the third block follows the grant of the peer"
    );

    drop(rx);
    let _ = tokio::time::timeout(STEP, reader).await;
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
/// Service, not a short range. A descriptor with a high number
/// therefore meets it like every other one.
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
    let request =
        SpawnRequest::prepare(sh_user(home.path()), &[LIST_DESCRIPTORS.to_string()], None)
            .expect("the request must build");
    let (stdout, stderr, end) = run(&request).await;
    // SAFETY: the descriptor comes from the `dup2` above. No other part
    // of this case holds it.
    unsafe { libc::close(high) };

    assert_eq!(end, ExecEnd::Code(0), "the listing must pass: {stderr}");
    let held: Vec<i32> = stdout
        .split_whitespace()
        .filter_map(|word| word.parse::<i32>().ok())
        .collect();
    assert!(
        !held.is_empty(),
        "the child must list its descriptors: {stdout}"
    );
    assert!(
        !held.contains(&high),
        "the child must inherit no descriptor above four thousand: {held:?}"
    );
    assert!(
        bound > high,
        "the sweep must cover the high descriptor: {bound}"
    );
}
