//! Command-line tests of `lptr file cat`, `lptr file get`, and `lptr
//! file put`.
//!
//! One Target and one Controller run inside the test process, over the
//! loopback address. The Target serves the files of a fixture home in a
//! temporary folder on the local disk. A command of the Controller runs
//! in a local folder of its own, so a test sees every name it writes.
//! The test hooks of the Target corrupt one chunk, hold a read or a
//! write at an offset, and fail a write with a full disk. No case
//! advertises or browses on the local network.

mod common;

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::services::{
    Fixture, Guard, Output, check_full_row, check_last_progress, is_progress_line, progress_draws,
    wait_for_output,
};
use sha2::{Digest, Sha256};

/// The bound of a cleanup after a cancel, as the case states it.
const CLEANUP_BOUND: Duration = Duration::from_secs(5);

/// The bound of a wait for a state of a running transfer.
const STATE_BOUND: Duration = Duration::from_secs(60);

/// One MiB.
const MIB: u64 = 1024 * 1024;

/// One Target with a fixture home, one Controller, and a local folder.
struct Transfer {
    /// The Target and the Controller.
    fixture: Fixture,
    /// The folder that holds the home of the Target.
    root: tempfile::TempDir,
    /// The current folder of the commands of the Controller.
    local: tempfile::TempDir,
}

impl Transfer {
    /// Start the two Services and set the home of the Target.
    async fn start() -> Self {
        let fixture = Fixture::start(1).await;
        let root = tempfile::TempDir::new().expect("the fixture root must exist");
        let local = tempfile::TempDir::new().expect("the local folder must exist");
        std::fs::create_dir(root.path().join("home")).expect("the home must exist");
        fixture
            .target
            .daemon()
            .files()
            .set_home(root.path().join("home"));
        Self {
            fixture,
            root,
            local,
        }
    }

    /// The home of the Target.
    fn home(&self) -> PathBuf {
        self.root.path().join("home")
    }

    /// The current folder of the Controller commands.
    fn local(&self) -> &Path {
        self.local.path()
    }

    /// The files service of the Target.
    fn files(&self) -> &Arc<lptr_daemon::FilesService> {
        self.fixture.target.daemon().files()
    }

    /// One remote argument: the Target prefix, a colon, and the path.
    fn remote(&self, path: &str) -> String {
        format!("{}:{path}", self.fixture.target_prefix())
    }

    /// One `file` command of the Controller in the local folder.
    fn command(&self, arguments: &[&str]) -> std::process::Command {
        let mut command = Fixture::command(self.fixture.controllers[0].dir(), "C");
        command
            .current_dir(self.local())
            .env_remove("LPTR_POINT")
            .arg("file")
            .args(arguments);
        command
    }

    /// Run one `file` command of the Controller and take its output.
    async fn file(&self, arguments: &[&str]) -> Output {
        let child = self
            .command(arguments)
            .spawn()
            .expect("the lptr binary must start");
        wait_for_output(Guard::new(child)).await
    }

    /// The names in the local folder.
    fn local_names(&self) -> BTreeSet<String> {
        names_in(self.local())
    }
}

/// The names in one folder.
fn names_in(folder: &Path) -> BTreeSet<String> {
    std::fs::read_dir(folder)
        .expect("the folder must list")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect()
}

/// Bytes that look random, from a fixed seed.
fn random_bytes(len: u64, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    let mut bytes = Vec::with_capacity(usize::try_from(len).expect("the length fits"));
    while (bytes.len() as u64) < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    bytes.truncate(usize::try_from(len).expect("the length fits"));
    bytes
}

/// The SHA-256 of one file as hex text.
fn sha_of(path: &Path) -> String {
    let mut hasher = Sha256::new();
    let mut file = std::fs::File::open(path).expect("the file must open");
    let mut buffer = vec![0; 1 << 20];
    loop {
        let read = file.read(&mut buffer).expect("the file must read");
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    hex(&hasher.finalize())
}

/// The lower-case hex text of bytes.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Whether a name is the temporary name of `name`: `.<name>.<8 hex>.lptr-part`.
fn is_temporary_of(candidate: &str, name: &str) -> bool {
    let Some(rest) = candidate.strip_prefix(&format!(".{name}.")) else {
        return false;
    };
    let Some(random) = rest.strip_suffix(".lptr-part") else {
        return false;
    };
    random.len() == 8
        && random
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// One sample of a watcher: the names, and the size of the watched name
/// when it exists.
type Sample = (BTreeSet<String>, Option<u64>);

/// A thread that samples the names of a folder until it stops.
struct Watcher {
    /// Set to stop the thread.
    stop: Arc<AtomicBool>,
    /// The thread, which returns every sample in order.
    thread: Option<std::thread::JoinHandle<Vec<Sample>>>,
}

impl Watcher {
    /// Start sampling a folder every millisecond.
    fn start(folder: &Path) -> Self {
        Self::start_sized(folder, "")
    }

    /// Start sampling a folder every millisecond, with the size of the
    /// file `name` in each sample.
    fn start_sized(folder: &Path, name: &str) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let folder = folder.to_path_buf();
        let name = name.to_string();
        let flag = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut samples = Vec::new();
            while !flag.load(Ordering::Acquire) {
                let names = names_in(&folder);
                let size = if !name.is_empty() && names.contains(&name) {
                    std::fs::metadata(folder.join(&name))
                        .ok()
                        .map(|meta| meta.len())
                } else {
                    None
                };
                samples.push((names, size));
                std::thread::sleep(Duration::from_millis(1));
            }
            samples
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }

    /// Stop sampling and return the names of each sample.
    fn finish(self) -> Vec<BTreeSet<String>> {
        self.finish_sized()
            .into_iter()
            .map(|(names, _)| names)
            .collect()
    }

    /// Stop sampling and return each sample with its size.
    fn finish_sized(mut self) -> Vec<Sample> {
        self.stop.store(true, Ordering::Release);
        self.thread
            .take()
            .expect("the thread runs")
            .join()
            .expect("the watcher must not panic")
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Wait until a condition holds, inside a bound.
async fn wait_until(bound: Duration, what: &str, mut condition: impl FnMut() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < bound, "{what} within {bound:?}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// `file cat` reads a 3 MiB random file and a UTF-8 text file. Each
/// time it writes the bytes unchanged, exits 0, and prints nothing on
/// stderr.
///
/// Falsification: drop every chunk after the first in `relay_read`. The
/// random file then arrives short, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cat_unchanged() {
    let transfer = Transfer::start().await;
    let random = random_bytes(3 * MIB, 7);
    let text = "Grüße, 世界: one line\nand a second line\n".repeat(100);
    std::fs::write(transfer.home().join("random.bin"), &random).expect("write");
    std::fs::write(transfer.home().join("text.txt"), &text).expect("write");

    let output = transfer
        .file(&["cat", &transfer.remote("random.bin")])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(output.stderr.is_empty(), "stderr: {}", output.stderr);
    assert!(output.stdout == random, "the random bytes arrive unchanged");

    let output = transfer.file(&["cat", &transfer.remote("text.txt")]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(output.stderr.is_empty(), "stderr: {}", output.stderr);
    assert_eq!(output.stdout, text.as_bytes());
}

/// `file get` of a 100 MiB file writes only the temporary name during
/// the transfer. After it the base name exists, the temporary name is
/// gone, and the SHA-256 matches the Target. The JSON names the path,
/// the size, and the hash. The mode bits pass without the special bits,
/// and the time of the source applies.
///
/// Falsification: write the received bytes to the final name in
/// `TempFile::create`. The watcher then sees `big.bin` during the
/// transfer, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_temp_and_hash() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let transfer = Transfer::start().await;
    let source = transfer.home().join("big.bin");
    std::fs::write(&source, random_bytes(100 * MIB, 11)).expect("write");
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o4751)).expect("chmod");
    let file = std::fs::File::open(&source).expect("open");
    file.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_767_323_045))
        .expect("the time must apply");
    drop(file);
    let expected = sha_of(&source);

    let watcher = Watcher::start(transfer.local());
    let output = transfer.file(&["get", &transfer.remote("big.bin")]).await;
    let samples = watcher.finish();
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(output.stdout.is_empty(), "no JSON without --json");

    // Before the final name appears, only the temporary name exists.
    let first_final = samples
        .iter()
        .position(|sample| sample.contains("big.bin"))
        .unwrap_or(samples.len());
    let during = &samples[..first_final];
    assert!(
        during
            .iter()
            .flatten()
            .all(|name| is_temporary_of(name, "big.bin")),
        "only the temporary name exists during the transfer: {:?}",
        during.iter().flatten().collect::<BTreeSet<_>>()
    );
    assert!(
        during.iter().flatten().next().is_some(),
        "the watcher saw the temporary name"
    );
    assert!(
        samples[first_final..]
            .iter()
            .all(|sample| sample.contains("big.bin")),
        "the final name stays once it exists"
    );
    assert_eq!(
        transfer.local_names(),
        BTreeSet::from(["big.bin".to_string()]),
        "the temporary name is gone"
    );
    let copy = transfer.local().join("big.bin");
    assert_eq!(sha_of(&copy), expected, "the SHA-256 matches the Target");
    let meta = std::fs::metadata(&copy).expect("stat");
    assert_eq!(meta.mode() & 0o7777, 0o751, "the special bits never pass");
    assert_eq!(
        meta.mtime(),
        1_767_323_045,
        "the time of the source applies"
    );

    let output = transfer
        .file(&["get", &transfer.remote("big.bin"), "copy.bin", "--json"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let document = output.transfer_end();
    let copy = transfer.local().join("copy.bin");
    assert_eq!(document["type"], "end");
    assert_eq!(
        document["path"],
        copy.to_str().expect("the path is UTF-8"),
        "the JSON names the absolute path"
    );
    assert_eq!(document["size"], 100 * MIB);
    assert_eq!(document["sha256"], expected);
    assert_eq!(sha_of(&copy), expected);
}

/// An existing local name makes `file get` fail with `exists` and the
/// name. The local file stays and no temporary file remains. With
/// `--overwrite` the file is replaced, and the hash matches.
///
/// Falsification: skip the conflict check of `run_get`, and let
/// `TempFile::commit` rename in every case. The first get then replaces
/// the local file, and the test goes RED. Each guard alone keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_conflict() {
    let transfer = Transfer::start().await;
    std::fs::write(transfer.home().join("a.txt"), b"remote content").expect("write");
    let local = transfer.local().join("a.txt");
    std::fs::write(&local, b"local content").expect("write");

    let output = transfer.file(&["get", &transfer.remote("a.txt")]).await;
    assert_eq!(output.code, 1, "a conflict exits 1");
    assert!(
        output.stderr.contains("a.txt already exists"),
        "the error is exists and names the file: {}",
        output.stderr
    );
    assert_eq!(std::fs::read(&local).expect("read"), b"local content");
    assert_eq!(
        transfer.local_names(),
        BTreeSet::from(["a.txt".to_string()]),
        "no temporary file"
    );

    let output = transfer
        .file(&["get", &transfer.remote("a.txt"), "--overwrite"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(std::fs::read(&local).expect("read"), b"remote content");
    assert_eq!(sha_of(&local), sha_of(&transfer.home().join("a.txt")));
    assert_eq!(
        transfer.local_names(),
        BTreeSet::from(["a.txt".to_string()])
    );
}

/// `file get <remote> -` writes the bytes to stdout and nothing to the
/// disk. `file get <remote> out` with a folder `out` writes `out/a.txt`.
///
/// Falsification: drop the folder arm of `destination`. The second get
/// then writes the file `out` over the folder, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_stdout_and_folder() {
    let transfer = Transfer::start().await;
    std::fs::write(transfer.home().join("a.txt"), b"some bytes\n").expect("write");
    std::fs::create_dir(transfer.local().join("out")).expect("mkdir");

    let output = transfer
        .file(&["get", &transfer.remote("a.txt"), "-"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(output.stdout, b"some bytes\n");
    assert_eq!(
        transfer.local_names(),
        BTreeSet::from(["out".to_string()]),
        "nothing on the disk"
    );
    assert!(names_in(&transfer.local().join("out")).is_empty());

    let output = transfer
        .file(&["get", &transfer.remote("a.txt"), "out"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(
        std::fs::read(transfer.local().join("out").join("a.txt")).expect("read"),
        b"some bytes\n"
    );
    assert_eq!(
        names_in(&transfer.local().join("out")),
        BTreeSet::from(["a.txt".to_string()])
    );
}

/// Ctrl-C at 30 % of a 500 MiB get exits 130. The temporary file is
/// gone within 5 s, the final name never existed, and the Target saw
/// the stream close.
///
/// Falsification: let the `Drop` of `TempFile` keep the file. The
/// temporary name then stays after the exit, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_cancel_cleans_up() {
    let transfer = Transfer::start().await;
    let source = std::fs::File::create(transfer.home().join("big.bin")).expect("create");
    source.set_len(500 * MIB).expect("the size must apply");
    drop(source);
    // The reader holds before it sends the chunk that passes the
    // offset. Two more chunks put 30 % on the local disk.
    transfer
        .files()
        .hold_read_at(150 * MIB + 2 * lptr_cap_files::files_msg::MAX_CHUNK_BYTES as u64);

    let watcher = Watcher::start(transfer.local());
    let mut guard = Guard::new(
        transfer
            .command(&["get", &transfer.remote("big.bin")])
            .spawn()
            .expect("the lptr binary must start"),
    );
    let local = transfer.local().to_path_buf();
    let reached = || {
        names_in(&local).iter().any(|name| {
            is_temporary_of(name, "big.bin")
                && std::fs::metadata(local.join(name)).is_ok_and(|meta| meta.len() >= 150 * MIB)
        })
    };
    wait_until(STATE_BOUND, "the transfer reaches 30 %", reached).await;
    // The hold is two chunks past the offset of the check. The reader
    // thus sets it a moment after the local file reaches 30 %.
    wait_until(STATE_BOUND, "the Target holds", || {
        transfer.files().read_held()
    })
    .await;

    let pid = guard.pid().expect("the command runs").to_string();
    let status = std::process::Command::new("kill")
        .args(["-INT", &pid])
        .status()
        .expect("kill must run");
    assert!(status.success());
    let interrupted = Instant::now();
    let mut code = None;
    wait_until(CLEANUP_BOUND, "the command ends", || {
        code = guard.try_code();
        code.is_some()
    })
    .await;
    assert_eq!(code, Some(130), "Ctrl-C exits 130");
    wait_until(CLEANUP_BOUND, "the temporary file goes", || {
        names_in(&local).is_empty()
    })
    .await;
    assert!(interrupted.elapsed() < CLEANUP_BOUND);
    let samples = watcher.finish();
    assert!(
        samples.iter().flatten().all(|name| name != "big.bin"),
        "the final name never existed"
    );
    let files = Arc::clone(transfer.files());
    wait_until(CLEANUP_BOUND, "the Target closes the stream", || {
        files.reads_cancelled() >= 1
    })
    .await;
    assert_eq!(
        transfer.files().reads_cancelled(),
        1,
        "the cancelled-reads counter rises by one"
    );
    transfer.files().release_read();
}

/// A stand-in for the Service: a folder with a socket that takes a
/// connection and answers nothing.
fn silent_service() -> (tempfile::TempDir, std::os::unix::net::UnixListener) {
    let dir = tempfile::TempDir::new().expect("the data folder must exist");
    let listener = std::os::unix::net::UnixListener::bind(dir.path().join("lptr.sock"))
        .expect("the socket must bind");
    (dir, listener)
}

/// Wait for the exit code of a command, inside the bound of a cleanup
/// and a removal without a count.
///
/// A command that a signal ended has the code -1.
fn code_of(guard: &mut Guard) -> Option<i32> {
    let start = Instant::now();
    while start.elapsed() < 2 * CLEANUP_BOUND {
        if let Some(code) = guard.try_code() {
            return Some(code);
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    None
}

/// Ctrl-C at the first sign of the temporary file exits 130, and no
/// file remains.
///
/// The test sends the signal when the hidden name exists. The file is
/// still empty at that time, and the command sent no request.
///
/// Falsification: call `on_interrupt` after the temporary file in
/// `run_get`, and register the handler inside its task. On a busy host
/// the signal then ends the process. The code is -1, and the temporary
/// file stays.
#[test]
fn get_interrupt_at_the_temporary_file_leaves_nothing() {
    let (data, _listener) = silent_service();
    let local = tempfile::TempDir::new().expect("the local folder must exist");
    let mut guard = Guard::new(
        Fixture::command(data.path(), "C")
            .current_dir(local.path())
            .args(["file", "get", "point:big.bin"])
            .spawn()
            .expect("the lptr binary must start"),
    );
    let pid = guard.pid().expect("the command runs");
    let start = Instant::now();
    while names_in(local.path()).is_empty() {
        assert!(start.elapsed() < STATE_BOUND, "the temporary file comes");
    }
    common::holders::send_signal(pid, libc::SIGINT);
    let code = code_of(&mut guard);
    assert_eq!(
        (code, names_in(local.path())),
        (Some(130), BTreeSet::new()),
        "Ctrl-C exits 130 and leaves no file"
    );
}

/// Ctrl-C at the first byte of the request reaches each file command
/// that has a stop.
///
/// The stand-in Service reads one byte of the request, and the test
/// then sends the signal. Each get and each put exits 130. A removal
/// waits for its count, and it then exits 1.
///
/// Falsification: register the handler of Ctrl-C after the request in
/// `run_put`. On a busy host the signal then ends the process, and the
/// code is -1.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_interrupt_at_the_request_reaches_each_file_command() {
    let (data, listener) = silent_service();
    listener
        .set_nonblocking(true)
        .expect("the listener must not block");
    let listener = tokio::net::UnixListener::from_std(listener).expect("the listener must move");
    let local = tempfile::TempDir::new().expect("the local folder must exist");
    std::fs::write(local.path().join("one.txt"), b"one").expect("write");
    std::fs::create_dir(local.path().join("tree")).expect("the tree must exist");
    let forms: [(&[&str], i32); 6] = [
        (&["get", "point:big.bin"], 130),
        (&["get", "--recursive", "point:folder"], 130),
        (&["put", "one.txt", "point:one.txt"], 130),
        (&["put", "-", "point:stdin.txt"], 130),
        (&["put", "--recursive", "tree", "point:tree"], 130),
        (&["rm", "point:one.txt"], 1),
    ];
    let mut ends = Vec::new();
    for (arguments, _) in &forms {
        let mut guard = Guard::new(
            Fixture::command(data.path(), "C")
                .current_dir(local.path())
                .stdin(std::process::Stdio::piped())
                .arg("file")
                .args(*arguments)
                .spawn()
                .expect("the lptr binary must start"),
        );
        let pid = guard.pid().expect("the command runs");
        // The accept wakes at once. A poll with a pause gives the command
        // time to register its handler. The test then misses a late one.
        let (request, _) = tokio::time::timeout(STATE_BOUND, listener.accept())
            .await
            .expect("the command must connect inside the bound")
            .expect("the accept must work");
        let mut request = request.into_std().expect("the request must move");
        request
            .set_nonblocking(false)
            .expect("the request must block");
        request
            .set_read_timeout(Some(STATE_BOUND))
            .expect("the bound must apply");
        request
            .read_exact(&mut [0])
            .expect("the request must arrive");
        common::holders::send_signal(pid, libc::SIGINT);
        ends.push(code_of(&mut guard));
    }
    let codes: Vec<Option<i32>> = forms.iter().map(|(_, code)| Some(*code)).collect();
    assert_eq!(ends, codes, "the forms: {:?}", forms.map(|(form, _)| form));
}

/// A chunk that changes on the way makes `file get` fail with
/// `hash_mismatch` and the name. No temporary file and no final file
/// remain.
///
/// Falsification: skip the hash compare in `run_get`. The changed file
/// then takes its name, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_hash_mismatch() {
    let transfer = Transfer::start().await;
    std::fs::write(transfer.home().join("a.bin"), random_bytes(MIB, 3)).expect("write");
    transfer.files().corrupt_chunk(3);

    let output = transfer.file(&["get", &transfer.remote("a.bin")]).await;
    assert_eq!(output.code, 1, "a mismatch exits 1");
    assert!(
        output
            .stderr
            .contains("the SHA-256 of a.bin differs between the two ends"),
        "the error is hash_mismatch and names the file: {}",
        output.stderr
    );
    assert!(transfer.local_names().is_empty(), "no file remains");
}

/// A file that grows during the read: the transfer ends at the end of
/// the stream. The reported size is the final size, and the hash
/// matches the bytes sent.
///
/// Falsification: report the size of `read_begin` in the JSON of
/// `run_get`. The size then differs from the final size, and the test
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn source_grows_during_read() {
    let transfer = Transfer::start().await;
    let source = transfer.home().join("log.bin");
    std::fs::write(&source, random_bytes(4 * MIB, 5)).expect("write");
    transfer.files().hold_read_at(MIB);

    let child = transfer
        .command(&["get", &transfer.remote("log.bin"), "--json"])
        .spawn()
        .expect("the lptr binary must start");
    let files = Arc::clone(transfer.files());
    wait_until(STATE_BOUND, "the read holds", || files.read_held()).await;
    let mut appender = std::fs::OpenOptions::new()
        .append(true)
        .open(&source)
        .expect("open");
    appender
        .write_all(&random_bytes(MIB, 9))
        .expect("the append must work");
    drop(appender);
    transfer.files().release_read();
    let output = wait_for_output(Guard::new(child)).await;

    assert_eq!(output.code, 0, "{}", output.stderr);
    let document = output.transfer_end();
    assert_eq!(document["size"], 5 * MIB, "the final size");
    let copy = transfer.local().join("log.bin");
    assert_eq!(std::fs::metadata(&copy).expect("stat").len(), 5 * MIB);
    assert_eq!(sha_of(&copy), sha_of(&source), "the hash of the bytes sent");
    assert_eq!(document["sha256"], sha_of(&source));
}

/// `file cat` of a 200 MiB file goes into the real `head -c 10`. `head`
/// prints 10 bytes. `lptr` ends with no panic text and exactly exit 0.
/// The cancelled-reads counter of the Target rises by one.
///
/// Falsification: let `run_cat` report a closed pipe as an error. The
/// command then exits 1, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cat_closed_pipe() {
    let transfer = Transfer::start().await;
    let source = std::fs::File::create(transfer.home().join("big.bin")).expect("create");
    source.set_len(200 * MIB).expect("the size must apply");
    drop(source);

    let mut lptr = transfer
        .command(&["cat", &transfer.remote("big.bin")])
        .spawn()
        .expect("the lptr binary must start");
    let stdout = lptr.stdout.take().expect("stdout is piped");
    let mut stderr = lptr.stderr.take().expect("stderr is piped");
    let mut guard = Guard::new(lptr);
    let head = std::process::Command::new("head")
        .args(["-c", "10"])
        .stdin(std::process::Stdio::from(stdout))
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("head must start");
    let printed = tokio::task::spawn_blocking(move || head.wait_with_output())
        .await
        .expect("the reader must not panic")
        .expect("head must end");
    assert_eq!(printed.stdout, [0u8; 10], "head prints 10 bytes");
    let mut code = None;
    wait_until(STATE_BOUND, "the command ends", || {
        code = guard.try_code();
        code.is_some()
    })
    .await;
    let mut text = String::new();
    stderr.read_to_string(&mut text).expect("stderr must read");
    assert!(!text.contains("panicked"), "no panic text: {text}");
    assert_eq!(code, Some(0), "a closed pipe ends with exit 0: {text}");
    let files = Arc::clone(transfer.files());
    wait_until(CLEANUP_BOUND, "the Target closes the stream", || {
        files.reads_cancelled() >= 1
    })
    .await;
    assert_eq!(
        transfer.files().reads_cancelled(),
        1,
        "the cancelled-reads counter rises by one"
    );
}

/// A full disk under stdout is no closed pipe. `file cat` and `file get
/// <remote> -` into `/dev/full` exit 1 with the error of the system.
///
/// The test runs on Linux only, because macOS has no `/dev/full`. On
/// another host the run lists it as skipped, not as passed.
///
/// Falsification: let `run_cat` treat every failed write as a closed
/// pipe. Both commands then exit 0, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[cfg_attr(not(target_os = "linux"), ignore = "the host has no /dev/full")]
async fn cat_to_a_full_disk_fails() {
    let transfer = Transfer::start().await;
    std::fs::write(transfer.home().join("a.bin"), random_bytes(300_000, 1)).expect("write");
    // A short text without a line end stays in the buffer of stdout
    // until the flush.
    std::fs::write(transfer.home().join("small.txt"), b"no line end").expect("write");
    for (verb, name) in [("cat", "a.bin"), ("get", "a.bin"), ("cat", "small.txt")] {
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("/dev/full must open");
        let mut command = transfer.command(&[verb, &transfer.remote(name)]);
        if verb == "get" {
            command.arg("-");
        }
        let child = command
            .stdout(std::process::Stdio::from(full))
            .spawn()
            .expect("the lptr binary must start");
        let output = wait_for_output(Guard::new(child)).await;
        assert_eq!(output.code, 1, "{verb} {name}: {}", output.stderr);
        assert!(
            output.stderr.contains("No space left on device"),
            "{verb} {name}: the error of the system: {}",
            output.stderr
        );
    }
}

/// A chunk that changes on the way makes `file cat` and `file get
/// <remote> -` fail with `hash_mismatch` after the bytes went out.
///
/// Falsification: drop the hash compare of `check_read_end` for `file
/// cat`. The changed bytes then end with exit 0, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cat_hash_mismatch() {
    let transfer = Transfer::start().await;
    std::fs::write(transfer.home().join("a.bin"), random_bytes(MIB, 3)).expect("write");
    transfer.files().corrupt_chunk(17);
    for arguments in [vec!["cat"], vec!["get"]] {
        let mut arguments = arguments;
        let remote = transfer.remote("a.bin");
        arguments.push(&remote);
        if arguments[0] == "get" {
            arguments.push("-");
        }
        let output = transfer.file(&arguments).await;
        assert_eq!(output.code, 1, "{arguments:?}: {}", output.stderr);
        assert!(
            output
                .stderr
                .contains("the SHA-256 of a.bin differs between the two ends"),
            "{arguments:?}: {}",
            output.stderr
        );
        assert_eq!(output.stdout.len() as u64, MIB, "the bytes went out first");
    }
}

/// A FIFO and a socket give `special_file`. A folder gives `not_a_file`.
/// A missing path gives `not_found`. An empty file transfers with the
/// SHA-256 of the empty input. Each holds for `cat` and for `get`.
///
/// Falsification: drop the kind checks of `open_file`. The FIFO then
/// opens and reads as an empty file, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn read_refusals_and_empty() {
    let transfer = Transfer::start().await;
    let home = transfer.home();
    let made = std::process::Command::new("mkfifo")
        .arg(home.join("fifo"))
        .status()
        .expect("mkfifo must run");
    assert!(made.success());
    let _socket = std::os::unix::net::UnixListener::bind(home.join("socket")).expect("bind");
    std::fs::create_dir(home.join("docs")).expect("mkdir");
    std::fs::write(home.join("empty"), b"").expect("write");

    let cases = [
        ("fifo", "is a FIFO, a device, or a socket"),
        ("socket", "is a FIFO, a device, or a socket"),
        ("docs", "is not a file"),
        ("missing", "does not exist on the target point"),
    ];
    for (name, line) in cases {
        let path = home.join(name);
        let expected = format!("{} {line}", path.to_str().expect("UTF-8"));
        for verb in ["cat", "get"] {
            let output = transfer.file(&[verb, &transfer.remote(name)]).await;
            assert_eq!(output.code, 1, "{verb} {name}: {}", output.stderr);
            assert!(
                output.stderr.contains(&expected),
                "{verb} {name}: {}",
                output.stderr
            );
            assert!(output.stdout.is_empty(), "{verb} {name}");
        }
    }
    assert!(
        transfer.local_names().is_empty(),
        "no refused read wrote a file"
    );

    let output = transfer.file(&["cat", &transfer.remote("empty")]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(output.stdout.is_empty());
    let output = transfer
        .file(&["get", &transfer.remote("empty"), "--json"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let document = output.transfer_end();
    let empty_sha = hex(&Sha256::digest(b""));
    assert_eq!(document["size"], 0);
    assert_eq!(document["sha256"], empty_sha);
    let copy = transfer.local().join("empty");
    assert_eq!(std::fs::metadata(&copy).expect("stat").len(), 0);
    assert_eq!(sha_of(&copy), empty_sha);
}

/// A Target that stays silent in the middle of a read ends the command.
///
/// The Service waits at most the open ack bound of 10 s for each message
/// of the Target. The command then exits 1 with the line of a silent
/// Target, and no local file remains. The Session stays.
///
/// Falsification: drop the bound of `FilesTarget::next`. The command
/// then waits for the held Target past the bound, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_target_ends_the_read() {
    let transfer = Transfer::start().await;
    std::fs::write(transfer.home().join("a.bin"), random_bytes(MIB, 13)).expect("write");
    // A first read opens the Session, so the test knows its ID.
    std::fs::write(transfer.home().join("first.txt"), b"first").expect("write");
    let output = transfer.file(&["cat", &transfer.remote("first.txt")]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let before = session_id(&transfer).expect("a Session exists");
    transfer.files().hold_read_at(1);

    let started = Instant::now();
    let child = transfer
        .command(&["get", &transfer.remote("a.bin")])
        .spawn()
        .expect("the lptr binary must start");
    let output = wait_for_output(Guard::new(child)).await;
    let elapsed = started.elapsed();
    transfer.files().release_read();
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(
        output
            .stderr
            .contains("the target point sent nothing for 10 seconds, so the command stopped"),
        "the line of a silent Target: {}",
        output.stderr
    );
    assert!(
        elapsed >= Duration::from_secs(9) && elapsed < Duration::from_secs(30),
        "the bound of one wait ends the command: {elapsed:?}"
    );
    assert!(transfer.local_names().is_empty(), "no file remains");
    assert_eq!(
        session_id(&transfer),
        Some(before),
        "the Session stays as it was"
    );
}

/// The ID of the Session of the Controller to the Target.
fn session_id(transfer: &Transfer) -> Option<u64> {
    let daemon = transfer.fixture.controllers[0].daemon();
    let table = daemon.sessions().lock().expect("the table lock must hold");
    table
        .get(&transfer.fixture.target.device_id())
        .map(|session| session.id().as_u64())
}

/// A name that appears at the final name during the transfer stays. The
/// get then exits 1 with `exists`, and no temporary file remains.
///
/// Falsification: let `TempFile::commit` rename in every case. The new
/// local file is then replaced with exit 0, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_conflict_during_the_transfer() {
    let transfer = Transfer::start().await;
    std::fs::write(transfer.home().join("log.bin"), random_bytes(4 * MIB, 5)).expect("write");
    transfer.files().hold_read_at(MIB);
    let child = transfer
        .command(&["get", &transfer.remote("log.bin")])
        .spawn()
        .expect("the lptr binary must start");
    let files = Arc::clone(transfer.files());
    wait_until(STATE_BOUND, "the read holds", || files.read_held()).await;
    std::fs::write(transfer.local().join("log.bin"), b"mine").expect("write");
    transfer.files().release_read();
    let output = wait_for_output(Guard::new(child)).await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(
        output.stderr.contains("log.bin already exists"),
        "the error is exists and names the file: {}",
        output.stderr
    );
    assert_eq!(
        std::fs::read(transfer.local().join("log.bin")).expect("read"),
        b"mine"
    );
    assert_eq!(
        transfer.local_names(),
        BTreeSet::from(["log.bin".to_string()]),
        "no temporary file"
    );
}

/// An existing local name ends the get before any byte. The Target never
/// starts the read, and the command ends at once.
///
/// Falsification: skip the conflict check before the stream in
/// `run_get`. The command then waits for the held read, and the test
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_conflict_before_any_byte() {
    let transfer = Transfer::start().await;
    std::fs::write(transfer.home().join("a.bin"), random_bytes(MIB, 3)).expect("write");
    std::fs::write(transfer.local().join("a.bin"), b"mine").expect("write");
    transfer.files().hold_read_at(1);
    let started = Instant::now();
    let output = transfer.file(&["get", &transfer.remote("a.bin")]).await;
    let elapsed = started.elapsed();
    let held = transfer.files().read_held();
    transfer.files().release_read();
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(
        output.stderr.contains("a.bin already exists"),
        "{}",
        output.stderr
    );
    assert!(!held, "the Target never started a read");
    assert!(
        elapsed < Duration::from_secs(5),
        "the failure comes at once: {elapsed:?}"
    );
    assert_eq!(
        std::fs::read(transfer.local().join("a.bin")).expect("read"),
        b"mine"
    );
}

/// The temporary file of a get is private: a 0600 source never shows
/// as 0664 or 0644 during the transfer. A legal name of 240 and of 255
/// bytes arrives under its name.
///
/// Falsification: create the temporary file with the default mode in
/// `create_temporary`. The partial copy is then readable by the group,
/// and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_private_temporary_and_long_names() {
    use std::os::unix::fs::PermissionsExt;
    let transfer = Transfer::start().await;
    let source = transfer.home().join("secret.key");
    std::fs::write(&source, random_bytes(4 * MIB, 5)).expect("write");
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    transfer.files().hold_read_at(MIB);
    let child = transfer
        .command(&["get", &transfer.remote("secret.key")])
        .spawn()
        .expect("the lptr binary must start");
    let files = Arc::clone(transfer.files());
    wait_until(STATE_BOUND, "the read holds", || files.read_held()).await;
    let modes: Vec<u32> = transfer
        .local_names()
        .iter()
        .map(|name| {
            let meta = std::fs::metadata(transfer.local().join(name)).expect("stat");
            meta.permissions().mode() & 0o777
        })
        .collect();
    transfer.files().release_read();
    let output = wait_for_output(Guard::new(child)).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(
        modes,
        [0o600],
        "the temporary file is private during the transfer"
    );
    let copy = transfer.local().join("secret.key");
    let mode = std::fs::metadata(&copy).expect("stat").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "the source mode applies at the end");

    for len in [240, 255] {
        let name = format!("{}{}", "é".repeat(10), "n".repeat(len - 20));
        assert_eq!(name.len(), len);
        std::fs::write(transfer.home().join(&name), b"x").expect("write");
        let output = transfer.file(&["get", &transfer.remote(&name)]).await;
        assert_eq!(output.code, 0, "a name of {len} bytes: {}", output.stderr);
        assert_eq!(
            std::fs::read(transfer.local().join(&name)).expect("read"),
            b"x"
        );
    }
}

/// `--json` with `-` as the local file is a usage error with exit 2.
///
/// Falsification: drop the check of `--json` with `-` in the get arm of
/// `main`. The command then prints the bytes with exit 0, and the test
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn get_json_to_stdout_is_a_usage_error() {
    let transfer = Transfer::start().await;
    std::fs::write(transfer.home().join("a.txt"), b"bytes").expect("write");
    let output = transfer
        .file(&["get", &transfer.remote("a.txt"), "-", "--json"])
        .await;
    assert_eq!(output.code, 2, "{}", output.stderr);
    assert!(
        output
            .stderr
            .contains("--json does not work with - as the local file"),
        "{}",
        output.stderr
    );
    assert!(output.stdout.is_empty());
}

/// A modification time before 1970 passes both ways. A get keeps the
/// time of the remote file. A put keeps the time of the local file.
///
/// Falsification: convert the seconds with `u64::try_from` in
/// `system_time`. A time before 1970 then gives nothing, and the test
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn times_before_1970_pass_both_ways() {
    use std::os::unix::fs::MetadataExt;
    let transfer = Transfer::start().await;
    let old =
        std::time::UNIX_EPOCH - Duration::from_secs(86_400 * 365) + Duration::from_millis(250);
    let remote = transfer.home().join("old.txt");
    std::fs::write(&remote, b"old").expect("write");
    std::fs::File::options()
        .write(true)
        .open(&remote)
        .expect("open")
        .set_modified(old)
        .expect("the time must apply");
    let output = transfer.file(&["get", &transfer.remote("old.txt")]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let meta = std::fs::metadata(transfer.local().join("old.txt")).expect("stat");
    assert_eq!(
        (meta.mtime(), meta.mtime_nsec()),
        (-86_400 * 365, 250_000_000)
    );

    let local = transfer.local().join("older.txt");
    std::fs::write(&local, b"older").expect("write");
    std::fs::File::options()
        .write(true)
        .open(&local)
        .expect("open")
        .set_modified(old)
        .expect("the time must apply");
    let output = transfer
        .file(&["put", "older.txt", &transfer.remote("older.txt")])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let meta = std::fs::metadata(transfer.home().join("older.txt")).expect("stat");
    assert_eq!(
        (meta.mtime(), meta.mtime_nsec()),
        (-86_400 * 365, 250_000_000)
    );
}

/// `file put` of a 50 MiB file into a remote folder writes only the
/// temporary name there during the transfer. After it `in/big.bin` has
/// the hash, the mode 0755 without the special bits, and the source
/// time. `file stat` shows the mode and the time.
///
/// Falsification: let the Target write the chunks to the final name in
/// `prepare`. The watcher then sees `big.bin` during the transfer, and
/// the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_temp_and_rename() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let transfer = Transfer::start().await;
    let folder = transfer.home().join("in");
    std::fs::create_dir(&folder).expect("mkdir");
    let source = transfer.local().join("big.bin");
    std::fs::write(&source, random_bytes(50 * MIB, 17)).expect("write");
    std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o4755)).expect("chmod");
    std::fs::File::options()
        .write(true)
        .open(&source)
        .expect("open")
        .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_767_323_045))
        .expect("the time must apply");
    let expected = sha_of(&source);

    let watcher = Watcher::start_sized(&folder, "big.bin");
    let output = transfer
        .file(&["put", "big.bin", &transfer.remote("in")])
        .await;
    let sized = watcher.finish_sized();
    assert_eq!(output.code, 0, "{}", output.stderr);
    // A sample that holds the final name holds the whole file and no
    // temporary name. The check covers every sample up to the exit.
    for (names, size) in sized.iter().filter(|(names, _)| names.contains("big.bin")) {
        assert_eq!(
            names,
            &BTreeSet::from(["big.bin".to_string()]),
            "the final name never stands next to the temporary name"
        );
        assert_eq!(*size, Some(50 * MIB), "the final name holds the full size");
    }
    let samples: Vec<BTreeSet<String>> = sized.into_iter().map(|(names, _)| names).collect();
    let first_final = samples
        .iter()
        .position(|sample| sample.contains("big.bin"))
        .unwrap_or(samples.len());
    let during = &samples[..first_final];
    assert!(
        during
            .iter()
            .flatten()
            .all(|name| is_temporary_of(name, "big.bin")),
        "only the temporary name exists during the transfer: {:?}",
        during.iter().flatten().collect::<BTreeSet<_>>()
    );
    assert!(
        during.iter().flatten().next().is_some(),
        "the watcher saw the temporary name"
    );
    assert_eq!(names_in(&folder), BTreeSet::from(["big.bin".to_string()]));
    let copy = folder.join("big.bin");
    assert_eq!(sha_of(&copy), expected, "the SHA-256 matches");
    let meta = std::fs::metadata(&copy).expect("stat");
    assert_eq!(meta.mode() & 0o7777, 0o755, "the special bits never pass");
    assert_eq!(
        meta.mtime(),
        1_767_323_045,
        "the time of the source applies"
    );

    let output = transfer
        .file(&["stat", &transfer.remote("in/big.bin"), "--json"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("one JSON document");
    assert_eq!(document["mode"], 0o755);
    assert_eq!(document["mtime"], "2026-01-02T03:04:05Z");
    assert_eq!(document["size"], 50 * MIB);
}

/// An existing remote name makes `file put` fail with `exists` before
/// any byte. The Service log shows a write that ended with no chunk.
/// With `--overwrite` the file is replaced.
///
/// Falsification: drop the `exists` check of `destination` on the
/// Target. The first put then replaces the remote file, and the test
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_conflict() {
    let log = common::log_sink::LogSink::install();
    let transfer = Transfer::start().await;
    let remote = transfer.home().join("a.txt");
    std::fs::write(&remote, b"remote content").expect("write");
    std::fs::write(transfer.local().join("a.txt"), b"local content").expect("write");

    let output = transfer
        .file(&["put", "a.txt", &transfer.remote("a.txt")])
        .await;
    assert_eq!(output.code, 1, "a conflict exits 1");
    assert!(
        output.stderr.contains("a.txt already exists"),
        "the error is exists and names the file: {}",
        output.stderr
    );
    assert_eq!(std::fs::read(&remote).expect("read"), b"remote content");
    let ended = log.lines_with("files write ended");
    assert_eq!(ended.len(), 1, "one write ended: {ended:?}");
    assert!(
        ended[0].contains("files write ended: 0 chunks, exists"),
        "the Service log shows no chunk: {ended:?}"
    );
    assert_eq!(
        names_in(&transfer.home()),
        BTreeSet::from(["a.txt".to_string()])
    );

    let output = transfer
        .file(&["put", "a.txt", &transfer.remote("a.txt"), "--overwrite"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(std::fs::read(&remote).expect("read"), b"local content");
    assert_eq!(
        names_in(&transfer.home()),
        BTreeSet::from(["a.txt".to_string()])
    );
}

/// `printf 'hi\n' | file put - <point>:~/notes.txt` writes exactly the
/// piped bytes, and `file cat` prints them. `-` with `--recursive` is a
/// usage error with exit 2.
///
/// Falsification: drop the check of `-` with `--recursive` in the put
/// arm of `main`. The second command then reads stdin as a file, and the
/// test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_stdin() {
    let transfer = Transfer::start().await;
    let mut child = transfer
        .command(&["put", "-", &transfer.remote("~/notes.txt")])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("the lptr binary must start");
    child
        .stdin
        .take()
        .expect("stdin is piped")
        .write_all(b"hi\n")
        .expect("the bytes go in");
    let output = wait_for_output(Guard::new(child)).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(
        std::fs::read(transfer.home().join("notes.txt")).expect("read"),
        b"hi\n"
    );
    let output = transfer.file(&["cat", &transfer.remote("notes.txt")]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(output.stdout, b"hi\n");

    let output = transfer
        .file(&["put", "-", &transfer.remote("x"), "--recursive"])
        .await;
    assert_eq!(output.code, 2, "{}", output.stderr);
    assert!(
        output
            .stderr
            .contains("- (stdin) does not work with --recursive"),
        "{}",
        output.stderr
    );
    assert!(!transfer.home().join("x").exists());
}

/// A missing destination folder gives `not_found`, and no folder is made.
/// A full Target disk gives `no_space` with `ENOSPC` and leaves no
/// temporary file.
///
/// The full disk comes from a test hook of the Target writer. It fails
/// the write with `ENOSPC` after 8 MiB, as a small file system does.
///
/// Falsification: keep the temporary file when the writer fails in
/// `answer_write`. The temporary name then stays, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_missing_folder_and_no_space() {
    let transfer = Transfer::start().await;
    std::fs::write(transfer.local().join("a.txt"), b"a").expect("write");
    let output = transfer
        .file(&["put", "a.txt", &transfer.remote("nosuch/a.txt")])
        .await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    let missing = transfer.home().join("nosuch");
    assert!(
        output.stderr.contains(&format!(
            "{} does not exist on the target point",
            missing.display()
        )),
        "{}",
        output.stderr
    );
    assert!(!missing.exists(), "no implicit folder");

    let small = transfer.home().join("small");
    std::fs::create_dir(&small).expect("mkdir");
    std::fs::write(transfer.local().join("big.bin"), random_bytes(20 * MIB, 19)).expect("write");
    transfer.files().fail_write_at(8 * MIB);
    let output = transfer
        .file(&["put", "big.bin", &transfer.remote("small/big.bin")])
        .await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(
        output.stderr.contains("the disk is full (ENOSPC)"),
        "{}",
        output.stderr
    );
    assert!(names_in(&small).is_empty(), "no temporary file remains");
}

/// A lost Session during a put of 500 MiB ends the command with exit 1
/// and the reason. The Target deletes its temporary file within 5 s.
///
/// Falsification: keep the temporary file when the stream closes in
/// `answer_write`. The temporary name then stays, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_lost_session() {
    let transfer = Transfer::start().await;
    let source = std::fs::File::create(transfer.local().join("big.bin")).expect("create");
    source.set_len(500 * MIB).expect("the size must apply");
    drop(source);
    transfer.files().hold_write_at(150 * MIB);
    let child = transfer
        .command(&["put", "big.bin", &transfer.remote("big.bin")])
        .spawn()
        .expect("the lptr binary must start");
    let files = Arc::clone(transfer.files());
    wait_until(STATE_BOUND, "the write reaches 30 %", || files.write_held()).await;
    let home = transfer.home();
    assert!(
        names_in(&home)
            .iter()
            .all(|name| is_temporary_of(name, "big.bin")),
        "only the temporary name exists"
    );
    {
        let daemon = transfer.fixture.controllers[0].daemon();
        let mut table = daemon.sessions().lock().expect("the table lock must hold");
        *table = lptr_secure::session::SessionTable::new(daemon.identity().device_id().clone());
    }
    let dropped = Instant::now();
    let output = wait_for_output(Guard::new(child)).await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(
        output
            .stderr
            .contains("the connection to the target point ended"),
        "the reason: {}",
        output.stderr
    );
    // The writer stays held: the disk of the Target does not move.
    wait_until(CLEANUP_BOUND, "the temporary file goes", || {
        names_in(&home).is_empty()
    })
    .await;
    assert!(dropped.elapsed() < CLEANUP_BOUND);
    assert!(files.write_held(), "the writer is still held");
    // The Target removes the file before the counter rises, so wait for it.
    wait_until(CLEANUP_BOUND, "the write counts as cancelled", || {
        files.writes_cancelled() >= 1
    })
    .await;
    assert_eq!(transfer.files().writes_cancelled(), 1);
    transfer.files().release_write();
}

/// A client that dies while the Target writer is slow ends the write.
/// The Target deletes its temporary file within 5 s, and the writer
/// stays held during that check.
///
/// Falsification: drop the close watch of the client from the credit
/// wait of `relay_write`. The relay then waits for credit, and the
/// test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_killed_client_with_a_slow_target() {
    let transfer = Transfer::start().await;
    let source = std::fs::File::create(transfer.local().join("big.bin")).expect("create");
    source.set_len(100 * MIB).expect("the size must apply");
    drop(source);
    transfer.files().hold_write_at(8 * MIB);
    let mut guard = Guard::new(
        transfer
            .command(&["put", "big.bin", &transfer.remote("big.bin")])
            .spawn()
            .expect("the lptr binary must start"),
    );
    let files = Arc::clone(transfer.files());
    wait_until(STATE_BOUND, "the write holds", || files.write_held()).await;
    // The pipeline fills while the writer holds.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let home = transfer.home();
    assert_eq!(names_in(&home).len(), 1, "one temporary file exists");
    let pid = guard.pid().expect("the command runs").to_string();
    let status = std::process::Command::new("kill")
        .args(["-KILL", &pid])
        .status()
        .expect("kill must run");
    assert!(status.success());
    let killed = Instant::now();
    wait_until(CLEANUP_BOUND, "the command ends", || {
        guard.try_code().is_some()
    })
    .await;
    wait_until(CLEANUP_BOUND, "the temporary file goes", || {
        names_in(&home).is_empty()
    })
    .await;
    assert!(killed.elapsed() < CLEANUP_BOUND);
    assert!(files.write_held(), "the writer is still held");
    // The Target removes the file before the counter rises, so wait for it.
    wait_until(CLEANUP_BOUND, "the write counts as cancelled", || {
        files.writes_cancelled() >= 1
    })
    .await;
    assert_eq!(files.writes_cancelled(), 1);
    files.release_write();
}

/// A slow Target holds the client of a put. The Controller reads the
/// next input of the client only after the Target took every sent byte.
/// So the relay never holds more than one credit window.
///
/// Falsification: drop the credit wait before the next input of
/// `relay_write`. The relay then reads ahead, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_reads_the_client_inside_the_credit() {
    let transfer = Transfer::start().await;
    let source = transfer.local().join("big.bin");
    std::fs::write(&source, random_bytes(40 * MIB, 29)).expect("write");
    let expected = sha_of(&source);
    transfer.files().hold_write_at(2 * MIB);
    let child = transfer
        .command(&["put", "big.bin", &transfer.remote("big.bin")])
        .spawn()
        .expect("the lptr binary must start");
    let files = Arc::clone(transfer.files());
    wait_until(STATE_BOUND, "the write holds", || files.write_held()).await;
    // The relay and the Target fill every queue while the writer holds.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let daemon = transfer.fixture.controllers[0].daemon();
    let ahead = daemon
        .files_put_ahead()
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        ahead > 0 && ahead <= MIB,
        "the relay holds at most one window ahead of the Target: {ahead}"
    );
    files.release_write();
    let output = wait_for_output(Guard::new(child)).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert_eq!(sha_of(&transfer.home().join("big.bin")), expected);
    let ahead = daemon
        .files_put_ahead()
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(ahead <= MIB, "the bound holds to the end: {ahead}");
}

/// `file put -` from an open stdin that sends nothing ends at once on
/// Ctrl-C with exit 130. An error of the Target ends such a put at once
/// with exit 1 and the error text. Stdin stays open in both cases.
///
/// The command takes Ctrl-C before it sends its request. The Target
/// makes its temporary file after the request. The temporary file
/// therefore tells the test that the handler exists.
///
/// Falsification: drop the background shutdown of `run_async`. The
/// command then waits for the end of stdin, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_stdin_open_ends_at_once() {
    let transfer = Transfer::start().await;
    let mut child = transfer
        .command(&["put", "-", &transfer.remote("idle.bin")])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("the lptr binary must start");
    let mut stdin = child.stdin.take().expect("stdin is piped");
    stdin.write_all(b"hello").expect("the bytes go in");
    let mut guard = Guard::new(child);
    let home = transfer.home();
    wait_until(STATE_BOUND, "the Target holds its temporary file", || {
        names_in(&home)
            .iter()
            .any(|name| is_temporary_of(name, "idle.bin"))
    })
    .await;
    let pid = guard.pid().expect("the command runs");
    let status = std::process::Command::new("kill")
        .args(["-INT", &pid.to_string()])
        .status()
        .expect("kill must run");
    assert!(status.success());
    let mut code = None;
    wait_until(CLEANUP_BOUND, "Ctrl-C ends the command", || {
        code = guard.try_code();
        code.is_some()
    })
    .await;
    assert_eq!(code, Some(130), "Ctrl-C exits 130");
    wait_until(CLEANUP_BOUND, "the temporary file goes", || {
        names_in(&home).is_empty()
    })
    .await;
    drop(stdin);

    transfer.files().fail_write_at(0);
    let mut child = transfer
        .command(&["put", "-", &transfer.remote("full.bin")])
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the lptr binary must start");
    let mut stdin = child.stdin.take().expect("stdin is piped");
    // More than one input, so the first input leaves the CLI.
    stdin
        .write_all(&random_bytes(3 * MIB, 31))
        .expect("the bytes go in");
    let started = Instant::now();
    // Stdin closes only after the bound. A command that waits for it
    // then ends late, and the check below fails.
    let closer = std::thread::spawn(move || {
        std::thread::sleep(CLEANUP_BOUND + Duration::from_secs(1));
        drop(stdin);
    });
    let output = wait_for_output(Guard::new(child)).await;
    assert!(
        started.elapsed() < CLEANUP_BOUND,
        "the error ends the command at once: {:?}",
        started.elapsed()
    );
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(
        output.stderr.contains("the disk is full (ENOSPC)"),
        "the error text: {}",
        output.stderr
    );
    closer.join().expect("the closer must not panic");
    assert!(names_in(&home).is_empty(), "no temporary file remains");
}

/// A local file that the CLI cannot read fails before any stream. The
/// exit code is 1, and the Service log shows no `files` request.
///
/// Falsification: open the source after the request in `run_put`. The
/// Target then logs a request, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_unreadable_local() {
    use std::os::unix::fs::PermissionsExt;
    let log = common::log_sink::LogSink::install();
    let transfer = Transfer::start().await;
    let secret = transfer.local().join("secret");
    std::fs::write(&secret, b"secret").expect("write");
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o000)).expect("chmod");
    let output = transfer
        .file(&["put", "secret", &transfer.remote("x")])
        .await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(
        output.stderr.contains("permission denied: secret"),
        "{}",
        output.stderr
    );
    assert!(
        log.lines_with("files request").is_empty(),
        "no files stream: {:?}",
        log.lines_with("files request")
    );
    assert!(!transfer.home().join("x").exists());
}

/// A slow reader takes a 64 MiB get. Every IPC message stays at most
/// 1 MiB. The Target never has more than 1 MiB in flight, and nothing
/// is dropped. The hash matches, and `--json` names the path, the size,
/// and the hash of a get and of a put.
///
/// The test reads the IPC stream of the Service itself. It sleeps for
/// each chunk, as a slow local writer does.
///
/// Falsification: let the stream adapter of the Target send without a
/// wait for credit. The in-flight bytes then pass 1 MiB, and the test
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ipc_chunks_and_credit() {
    let transfer = Transfer::start().await;
    let source = transfer.home().join("big.bin");
    std::fs::write(&source, random_bytes(64 * MIB, 23)).expect("write");
    let expected = sha_of(&source);

    let params = lptr_ipc::encode_body(&lptr_ipc::FileReadParams {
        point: transfer.fixture.target_prefix(),
        path: "big.bin".to_string(),
        network: None,
        recursive: false,
    })
    .expect("the params encode");
    let (mut reader, mut writer) =
        lptr::client::open_connection(transfer.fixture.controllers[0].dir())
            .await
            .expect("the IPC socket must open");
    lptr::client::send_request(&mut writer, lptr_ipc::CMD_FILE_GET, &params)
        .await
        .expect("the request goes out");
    let mut hasher = Sha256::new();
    let (mut messages, mut largest, mut received) = (0u64, 0usize, 0u64);
    let result = loop {
        let message: lptr_ipc::ServerMsg =
            tokio::time::timeout(STATE_BOUND, lptr_ipc::read_msg(&mut reader))
                .await
                .expect("each message arrives inside the bound")
                .expect("each message reads");
        messages += 1;
        let frame = lptr_ipc::encode_frame(&message).expect("the message encodes");
        largest = largest.max(frame.len());
        match message {
            lptr_ipc::ServerMsg::Update { body } => {
                let update: lptr_ipc::FileReadUpdate =
                    lptr_ipc::decode_body(&body).expect("the update decodes");
                if let lptr_ipc::FileReadUpdate::Chunk { data } = update {
                    hasher.update(&data);
                    received += data.len() as u64;
                    // The slow local writer.
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
            lptr_ipc::ServerMsg::Final {
                ok: true,
                result: Some(body),
                ..
            } => {
                break lptr_ipc::decode_body::<lptr_ipc::FileReadResult>(&body)
                    .expect("the result decodes");
            }
            other => panic!("a message out of order: {other:?}"),
        }
    };
    let chunk = lptr_cap_files::files_msg::MAX_CHUNK_BYTES as u64;
    assert_eq!(received, 64 * MIB, "nothing is dropped");
    assert_eq!(
        messages,
        64 * MIB / chunk + 1 + 2,
        "one begin, the chunks, one final"
    );
    assert!(
        largest as u64 <= MIB,
        "every IPC message is at most 1 MiB: {largest}"
    );
    assert_eq!(result.size, 64 * MIB);
    assert_eq!(hex(&hasher.finalize()), expected, "the hash matches");
    assert_eq!(hex(&result.sha256), expected);
    let in_flight = transfer.files().max_in_flight();
    assert!(
        in_flight > 0 && in_flight <= MIB,
        "the Target never has more than 1 MiB in flight: {in_flight}"
    );

    let output = transfer
        .file(&["get", &transfer.remote("big.bin"), "copy.bin", "--json"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let document = output.transfer_end();
    let copy = transfer.local().join("copy.bin");
    assert_eq!(document["path"], copy.to_str().expect("UTF-8"));
    assert_eq!(document["size"], 64 * MIB);
    assert_eq!(document["sha256"], expected);

    let output = transfer
        .file(&["put", "copy.bin", &transfer.remote("back.bin"), "--json"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    let document = output.transfer_end();
    let back = transfer.home().join("back.bin");
    assert_eq!(document["type"], "end");
    assert_eq!(document["path"], back.to_str().expect("UTF-8"));
    assert_eq!(document["size"], 64 * MIB);
    assert_eq!(document["sha256"], expected);
    assert_eq!(sha_of(&back), expected);
}

/// A chunk that changes on the way to the Target makes `file put` fail
/// with `hash_mismatch` and the name. No temporary file and no final file
/// remain on the Target.
///
/// Falsification: skip the hash compare of `answer_write`. The changed
/// file then takes its name, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_hash_mismatch() {
    let transfer = Transfer::start().await;
    std::fs::write(transfer.local().join("a.bin"), random_bytes(3 * MIB, 29)).expect("write");
    transfer.files().corrupt_received_chunk(20);
    let output = transfer
        .file(&["put", "a.bin", &transfer.remote("a.bin")])
        .await;
    assert_eq!(output.code, 1, "a mismatch exits 1");
    let path = transfer.home().join("a.bin");
    assert!(
        output.stderr.contains(&format!(
            "the SHA-256 of {} differs between the two ends",
            path.display()
        )),
        "the error is hash_mismatch and names the file: {}",
        output.stderr
    );
    assert!(names_in(&transfer.home()).is_empty(), "no file remains");
}

/// A `written` answer whose hash differs from the sent bytes makes `file
/// put` fail with `hash_mismatch` and the remote name. The Controller
/// trusts no answer of the Target without its own compare.
///
/// Falsification: drop the compare of the result in `run_put`. The put
/// then ends with exit 0, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn put_checks_the_answer_of_the_target() {
    let transfer = Transfer::start().await;
    std::fs::write(transfer.local().join("a.bin"), random_bytes(MIB, 31)).expect("write");
    transfer.files().misreport_written();
    let output = transfer
        .file(&["put", "a.bin", &transfer.remote("a.bin"), "--json"])
        .await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    let path = transfer.home().join("a.bin");
    assert!(
        output.stderr.contains(&format!(
            "the SHA-256 of {} differs between the two ends",
            path.display()
        )),
        "{}",
        output.stderr
    );
    assert!(
        output
            .json_lines()
            .iter()
            .all(|event| event["type"] == "progress"),
        "no JSON end line: {}",
        output.stdout_text()
    );
}

/// `file get` and `file put` of a 64 MiB file show their progress by
/// where stderr goes.
///
/// With stderr on a pty, the pty shows one line with the bytes, the
/// total, the rate, and the time. Each draw rewrites that line in place
/// after a carriage return, and the line ends once. The screen then
/// holds one progress row with the full count, a rate, and a time above
/// zero. With stderr on a pipe, stderr stays empty. With `--json`,
/// stdout holds progress events and then the end event, for a get and
/// for a put. The last event has the full count, a rate, and a time
/// above zero. With `--json` and stderr alone on a pty, the pty gets
/// nothing. Each copy has the hash of the source.
///
/// Falsification: let `Progress::new` show the line when stderr is no
/// terminal. The pipe then gets the line, and the test goes RED. Draw
/// each state on a new line. The screen then shows more than one
/// progress row, and the test goes RED. Print no event in
/// `Progress::draw`. The JSON stdout then holds the end event alone,
/// and the test goes RED. Let `Progress::new` show the line on a
/// terminal also with `--json`. The pty of stderr then gets the line,
/// and the test goes RED. Give `run_put` a hidden progress. The put
/// then prints the end event alone, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn progress_tty_and_pipe() {
    use common::pty::PtyClient;
    let transfer = Transfer::start().await;
    let size = 64 * MIB;
    let source = transfer.home().join("big.bin");
    std::fs::write(&source, random_bytes(size, 46)).expect("write");
    let expected = sha_of(&source);
    let remote = transfer.remote("big.bin");

    // Step 1: stderr on a pty.
    let tty_copy = transfer.local().join("tty.bin");
    let arguments = [
        "file".to_string(),
        "get".to_string(),
        remote.clone(),
        tty_copy.to_str().expect("UTF-8").to_string(),
    ];
    let dir = transfer.fixture.controllers[0].dir().to_path_buf();
    let (status, raw, screen) = tokio::task::spawn_blocking(move || {
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let mut client = PtyClient::spawn(&dir, &arguments, &[], 120, 24);
        let status = client.wait_exit(STATE_BOUND);
        (status, client.raw_text(), client.screen_text())
    })
    .await
    .expect("the pty task must end");
    assert!(
        status.is_some_and(|status| status.success()),
        "the get on a pty exits 0: {status:?} {raw:?}"
    );
    assert_eq!(sha_of(&tty_copy), expected, "the pty copy matches");
    let draws = progress_draws(&raw);
    assert!(
        draws.len() >= 2,
        "the line is drawn more than once: {raw:?}"
    );
    for draw in &draws {
        let text = draw
            .strip_suffix("\x1b[K")
            .or_else(|| draw.strip_suffix("\x1b[K\n"))
            .unwrap_or_else(|| panic!("each draw erases the tail of the line: {draw:?}"));
        assert!(
            is_progress_line(text, size),
            "each draw shows bytes, total, rate, and time: {text:?}"
        );
    }
    assert!(
        draws
            .last()
            .is_some_and(|last| last.starts_with(&format!("{size}/{size} bytes"))),
        "the last draw shows the full count: {draws:?}"
    );
    assert_eq!(
        raw.matches('\n').count(),
        1,
        "the line is rewritten in place and ends once: {raw:?}"
    );
    let rows: Vec<&str> = screen
        .lines()
        .filter(|row| row.contains(" bytes/s, "))
        .collect();
    assert_eq!(
        rows.len(),
        1,
        "the screen holds one progress row: {screen:?}"
    );
    let secs = check_full_row(rows[0], size);
    assert!(secs > 0.0, "the row has a time above zero: {screen:?}");

    // Step 2: stderr on a pipe, then `--json`.
    let output = transfer.file(&["get", &remote, "pipe.bin"]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(
        output.stderr.is_empty(),
        "a pipe sees no progress: {:?}",
        output.stderr
    );
    assert!(output.stdout.is_empty(), "no stdout without --json");
    assert_eq!(sha_of(&transfer.local().join("pipe.bin")), expected);

    let output = transfer.file(&["get", &remote, "json.bin", "--json"]).await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(
        output.stderr.is_empty(),
        "--json draws no line on stderr: {:?}",
        output.stderr
    );
    let end = output.transfer_end();
    let events = output.json_lines();
    let progress = &events[..events.len() - 1];
    assert!(
        progress.len() >= 2,
        "stdout holds progress events: {events:?}"
    );
    for event in progress {
        assert_eq!(event["total"], size, "{event}");
        assert!(
            event["rate"].is_u64() && event["secs"].is_f64(),
            "each event has the rate and the time: {event}"
        );
    }
    check_last_progress(&progress[progress.len() - 1], size);
    assert_eq!(end["size"], size);
    assert_eq!(end["sha256"], expected);
    assert_eq!(sha_of(&transfer.local().join("json.bin")), expected);

    // Step 3: `--json` with stderr alone on a pty.
    let pty_copy = transfer.local().join("pty-json.bin");
    let arguments = [
        "file".to_string(),
        "get".to_string(),
        remote.clone(),
        pty_copy.to_str().expect("UTF-8").to_string(),
        "--json".to_string(),
    ];
    let dir = transfer.fixture.controllers[0].dir().to_path_buf();
    let (status, raw, stdout) = tokio::task::spawn_blocking(move || {
        let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
        let mut client = PtyClient::spawn_error_only(&dir, &arguments, &[], 120, 24);
        let mut pipe = client.take_stdout().expect("the output goes to a pipe");
        let reader = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = pipe.read_to_end(&mut bytes);
            bytes
        });
        let status = client.wait_exit(STATE_BOUND);
        let raw = client.raw_text();
        // The drop ends a command that outlived the bound, so the pipe
        // closes and the reader ends.
        drop(client);
        let stdout = reader.join().expect("the reader must not panic");
        (status, raw, stdout)
    })
    .await
    .expect("the pty task must end");
    assert!(
        status.is_some_and(|status| status.success()),
        "the get with stderr on a pty exits 0: {status:?} {raw:?}"
    );
    assert!(raw.is_empty(), "--json draws nothing on the pty: {raw:?}");
    let output = Output {
        code: 0,
        stdout,
        stderr: String::new(),
    };
    let end = output.transfer_end();
    assert!(
        output.json_lines().len() >= 3,
        "stdout holds progress events: {}",
        output.stdout_text()
    );
    assert_eq!(end["sha256"], expected);
    assert_eq!(sha_of(&pty_copy), expected);

    // Step 4: `file put --json`.
    let output = transfer
        .file(&["put", "json.bin", &transfer.remote("put.bin"), "--json"])
        .await;
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(
        output.stderr.is_empty(),
        "--json draws no line on stderr: {:?}",
        output.stderr
    );
    let end = output.transfer_end();
    let events = output.json_lines();
    let progress = &events[..events.len() - 1];
    assert!(
        progress.len() >= 2,
        "the put prints progress events: {events:?}"
    );
    for event in progress {
        assert_eq!(event["total"], size, "{event}");
    }
    check_last_progress(&progress[progress.len() - 1], size);
    assert_eq!(end["size"], size);
    assert_eq!(end["sha256"], expected);
    assert_eq!(sha_of(&transfer.home().join("put.bin")), expected);
}
