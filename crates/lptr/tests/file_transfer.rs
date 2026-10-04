//! Command-line tests of `lptr file cat` and `lptr file get`.
//!
//! One Target and one Controller run inside the test process, over the
//! loopback address. The Target serves the files of a fixture home in a
//! temporary folder on the local disk. A command of the Controller runs
//! in a local folder of its own, so a test sees every name it writes.
//! The test hooks of the Target corrupt one chunk and hold a read at an
//! offset. No case advertises or browses on the local network.

mod common;

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::services::{Fixture, Guard, Output, wait_for_output};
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

/// A thread that samples the names of a folder until it stops.
struct Watcher {
    /// Set to stop the thread.
    stop: Arc<AtomicBool>,
    /// The thread, which returns every sample in order.
    thread: Option<std::thread::JoinHandle<Vec<BTreeSet<String>>>>,
}

impl Watcher {
    /// Start sampling a folder every millisecond.
    fn start(folder: &Path) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let folder = folder.to_path_buf();
        let flag = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut samples = Vec::new();
            while !flag.load(Ordering::Acquire) {
                samples.push(names_in(&folder));
                std::thread::sleep(Duration::from_millis(1));
            }
            samples
        });
        Self {
            stop,
            thread: Some(thread),
        }
    }

    /// Stop sampling and return the samples.
    fn finish(mut self) -> Vec<BTreeSet<String>> {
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
    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("one JSON line");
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
    assert!(transfer.files().read_held(), "the Target holds at 30 %");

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
    transfer.files().release_read();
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
    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("one JSON line");
    assert_eq!(document["size"], 5 * MIB, "the final size");
    let copy = transfer.local().join("log.bin");
    assert_eq!(std::fs::metadata(&copy).expect("stat").len(), 5 * MIB);
    assert_eq!(sha_of(&copy), sha_of(&source), "the hash of the bytes sent");
    assert_eq!(document["sha256"], sha_of(&source));
}

/// `file cat` of a 200 MiB file goes to a reader that takes 10 bytes
/// and closes. The reader gets 10 bytes. `lptr` ends with no panic text
/// and the status 0 or 141. The Target sees the stream close.
///
/// Falsification: let `run_cat` report a failed write of stdout as an
/// error. The command then exits 1, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cat_closed_pipe() {
    let transfer = Transfer::start().await;
    let source = std::fs::File::create(transfer.home().join("big.bin")).expect("create");
    source.set_len(200 * MIB).expect("the size must apply");
    drop(source);

    let mut child = transfer
        .command(&["cat", &transfer.remote("big.bin")])
        .spawn()
        .expect("the lptr binary must start");
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut stderr = child.stderr.take().expect("stderr is piped");
    let head = tokio::task::spawn_blocking(move || {
        let mut ten = [0u8; 10];
        stdout.read_exact(&mut ten).map(|()| ten)
    })
    .await
    .expect("the reader must not panic")
    .expect("ten bytes arrive");
    assert_eq!(head, [0u8; 10], "head prints 10 bytes");
    let mut guard = Guard::new(child);
    let mut code = None;
    wait_until(STATE_BOUND, "the command ends", || {
        code = guard.try_code();
        code.is_some()
    })
    .await;
    let mut text = String::new();
    stderr.read_to_string(&mut text).expect("stderr must read");
    assert!(!text.contains("panicked"), "no panic text: {text}");
    // `try_code` gives -1 for an end by a signal. Only SIGPIPE may end it.
    let status = code.expect("the command ended");
    assert!(
        status == 0 || status == 141 || status == -1,
        "the status is 0 or 141: {status}, {text}"
    );
    let files = Arc::clone(transfer.files());
    wait_until(CLEANUP_BOUND, "the Target closes the stream", || {
        files.reads_cancelled() >= 1
    })
    .await;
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
    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("one JSON line");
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
/// of the Target. The command then exits 1 with the lost connection, and
/// no local file remains.
///
/// Falsification: drop the bound of `FilesTarget::next`. The command
/// then waits for the held Target past the bound, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_target_ends_the_read() {
    let transfer = Transfer::start().await;
    std::fs::write(transfer.home().join("a.bin"), random_bytes(MIB, 13)).expect("write");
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
            .contains("the connection to the target point ended"),
        "the line of a lost Session: {}",
        output.stderr
    );
    assert!(
        elapsed >= Duration::from_secs(9) && elapsed < Duration::from_secs(30),
        "the bound of one wait ends the command: {elapsed:?}"
    );
    assert!(transfer.local_names().is_empty(), "no file remains");
}
