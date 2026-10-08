//! Command-line tests of transfers that end early, run side by side, or
//! meet a slow Controller.
//!
//! One Target and its Controllers run inside the test process, over the
//! loopback address, unless a case says otherwise. The Target serves a
//! fixture home in a temporary folder on the local disk. The restart
//! case runs the Target as an `lptr service run` process with a
//! temporary `HOME`. No case advertises or browses on the local network,
//! and no case reads the home of the host.

mod common;

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::services::{Fixture, Guard, Output, Service, wait_for_output, wait_for_output_within};
use sha2::{Digest, Sha256};

/// The bound of a cleanup after the end of a Session, as the case
/// states it.
const CLEANUP_BOUND: Duration = Duration::from_secs(5);

/// The bound of a wait for a state of a running transfer.
const STATE_BOUND: Duration = Duration::from_secs(60);

/// One MiB.
const MIB: u64 = 1024 * 1024;

/// The line of a lost Session in the C locale.
const LOST_LINE: &str = "the connection to the target point ended";

/// One Target with a fixture home, its Controllers, and one local
/// folder per Controller.
struct Robust {
    /// The Target and the Controllers.
    fixture: Fixture,
    /// The folder that holds the home of the Target.
    root: tempfile::TempDir,
    /// The current folder of the commands of each Controller.
    locals: Vec<tempfile::TempDir>,
}

impl Robust {
    /// Start the Services and set the home of the Target.
    async fn start(controllers: usize) -> Self {
        let fixture = Fixture::start(controllers).await;
        let root = tempfile::TempDir::new().expect("the fixture root must exist");
        std::fs::create_dir(root.path().join("home")).expect("the home must exist");
        fixture
            .target
            .daemon()
            .files()
            .set_home(root.path().join("home"));
        let locals = (0..controllers)
            .map(|_| tempfile::TempDir::new().expect("the local folder must exist"))
            .collect();
        Self {
            fixture,
            root,
            locals,
        }
    }

    /// The home of the Target.
    fn home(&self) -> PathBuf {
        self.root.path().join("home")
    }

    /// The local folder of one Controller.
    fn local(&self, controller: usize) -> &Path {
        self.locals[controller].path()
    }

    /// The files service of the Target.
    fn files(&self) -> &Arc<lptr_daemon::FilesService> {
        self.fixture.target.daemon().files()
    }

    /// One remote argument: the Target prefix, a colon, and the path.
    fn remote(&self, path: &str) -> String {
        format!("{}:{path}", self.fixture.target_prefix())
    }

    /// Start one `file` command of one Controller in its local folder.
    fn spawn(&self, controller: usize, arguments: &[&str]) -> Guard {
        let mut command = Fixture::command(self.fixture.controllers[controller].dir(), "C");
        command
            .current_dir(self.local(controller))
            .env_remove("LPTR_POINT")
            .arg("file")
            .args(arguments);
        Guard::new(command.spawn().expect("the lptr binary must start"))
    }

    /// Drop every Session of one Controller, as a lost path does.
    fn drop_sessions(&self, controller: usize) {
        let daemon = self.fixture.controllers[controller].daemon();
        let mut table = daemon.sessions().lock().expect("the table lock must hold");
        *table = lptr_secure::session::SessionTable::new(daemon.identity().device_id().clone());
    }
}

/// The names in one folder.
fn names_in(folder: &Path) -> BTreeSet<String> {
    std::fs::read_dir(folder)
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// Whether a name is the temporary name of `name`:
/// `.<name>.<8 hex>.lptr-part`.
fn is_temporary_of(candidate: &str, name: &str) -> bool {
    candidate
        .strip_prefix(&format!(".{name}."))
        .and_then(|rest| rest.strip_suffix(".lptr-part"))
        .is_some_and(|random| {
            random.len() == 8
                && random
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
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

/// Make a sparse file of `len` bytes.
fn sparse(path: &Path, len: u64) {
    let file = std::fs::File::create(path).expect("create");
    file.set_len(len).expect("the size must apply");
}

/// Wait until a condition holds, inside a bound.
async fn wait_until(bound: Duration, what: &str, mut condition: impl FnMut() -> bool) {
    let start = Instant::now();
    while !condition() {
        assert!(start.elapsed() < bound, "{what} within {bound:?}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Check the end of a transfer that lost its Session: exit 1 with the
/// reason, and no name left in the folder of the receiver within 5 s.
async fn ends_with_the_reason(output: &Output, receiver: &Path, ended: Instant) {
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(
        output.stderr.contains(LOST_LINE),
        "the reason: {}",
        output.stderr
    );
    wait_until(CLEANUP_BOUND, "the temporary file goes", || {
        names_in(receiver).is_empty()
    })
    .await;
    assert!(ended.elapsed() < CLEANUP_BOUND, "{:?}", ended.elapsed());
}

/// A transfer whose Session ends in the middle ends with exit 1 and the
/// reason. The receiver deletes its temporary file within 5 s. The
/// Session ends three ways: a lost path, a revoke on the Target, and a
/// restart of the Target Service. The revoked Controller then gets
/// `no_grant` on its next `files` stream.
///
/// Falsification: let the CLI keep its temporary file when the stream
/// of a get ends early. The lost path and the revoke then leave the
/// name, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ends_mid_transfer() {
    // A lost path during a get.
    let robust = Robust::start(1).await;
    sparse(&robust.home().join("big.bin"), 500 * MIB);
    robust.files().hold_read_at(150 * MIB);
    let child = robust.spawn(0, &["get", &robust.remote("big.bin"), "big.bin"]);
    let files = Arc::clone(robust.files());
    wait_until(STATE_BOUND, "the read reaches 30 %", || files.read_held()).await;
    let local = robust.local(0).to_path_buf();
    wait_until(STATE_BOUND, "the temporary file exists", || {
        let names = names_in(&local);
        names.len() == 1 && names.iter().all(|name| is_temporary_of(name, "big.bin"))
    })
    .await;
    robust.drop_sessions(0);
    let dropped = Instant::now();
    let output = wait_for_output(child).await;
    ends_with_the_reason(&output, &local, dropped).await;
    files.release_read();
    drop(robust);

    // A revoke on the Target during a get. The Target controls the
    // Controller too, so the revoke keeps the record, and the next
    // stream meets the stream gate.
    let robust = Robust::start(1).await;
    robust.fixture.target.seed_record(
        &robust.fixture.controllers[0],
        true,
        true,
        &common::services::controller_name(0),
    );
    sparse(&robust.home().join("big.bin"), 500 * MIB);
    robust.files().hold_read_at(150 * MIB);
    let child = robust.spawn(0, &["get", &robust.remote("big.bin"), "big.bin"]);
    let files = Arc::clone(robust.files());
    wait_until(STATE_BOUND, "the read reaches 30 %", || files.read_held()).await;
    let local = robust.local(0).to_path_buf();
    wait_until(STATE_BOUND, "the temporary file exists", || {
        names_in(&local).len() == 1
    })
    .await;
    let controller = robust.fixture.controllers[0].device_id().full()[..12].to_string();
    let revoked = robust
        .fixture
        .target_run(&["grant", "revoke", &controller])
        .await;
    assert_eq!(revoked.code, 0, "the revoke passes: {}", revoked.stderr);
    let ended = Instant::now();
    let output = wait_for_output(child).await;
    ends_with_the_reason(&output, &local, ended).await;
    files.release_read();
    let listed = wait_for_output(robust.spawn(0, &["ls", &robust.remote("")])).await;
    assert_eq!(listed.code, 1, "{}", listed.stderr);
    let no_grant = lptr::i18n::Catalog::load(&["en".parse().expect("a valid language tag")])
        .get("error-no-grant");
    let squash = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        squash(&listed.stderr).contains(&squash(&no_grant)),
        "the revoked Controller gets no_grant: {}",
        listed.stderr
    );
    drop(robust);

    put_across_a_restart().await;
}

/// A put whose Target Service stops at 30 % ends with exit 1 and the
/// reason. After the new start of the Service, the home of the Target
/// holds no temporary file within 5 s of the stop.
async fn put_across_a_restart() {
    let mut controller = Service::start();
    controller.serve_ipc();
    let target_dir = tempfile::TempDir::new().expect("the data directory must exist");
    let _holder = common::holders::HolderGuard {
        data_dir: target_dir.path().to_path_buf(),
    };
    let home = tempfile::TempDir::new().expect("the home must exist");
    common::write_identity(target_dir.path());
    common::seeded::write_trust(
        target_dir.path(),
        &[(
            controller.dir(),
            common::seeded::Markers {
                grant: Some(1_789_000_000),
                link: None,
            },
        )],
    );
    let start = || {
        common::ServiceProcess::builder(target_dir.path())
            .without_local_discovery()
            .env("HOME", &home.path().display().to_string())
            .start()
    };
    let target = start();
    controller.seed_peer_process(target_dir.path(), "target", target.port);
    let (target_id, _) = common::seeded::identity_id(target_dir.path());
    let local = tempfile::TempDir::new().expect("the local folder must exist");
    sparse(&local.path().join("big.bin"), 500 * MIB);
    let mut command = Fixture::command(controller.dir(), "C");
    command
        .current_dir(local.path())
        .env_remove("LPTR_POINT")
        .args(["file", "put", "big.bin"])
        .arg(format!("{}:big.bin", &target_id[..12]));
    let child = Guard::new(command.spawn().expect("the lptr binary must start"));
    let written = |names: &BTreeSet<String>| -> u64 {
        names
            .iter()
            .filter(|name| is_temporary_of(name, "big.bin"))
            .filter_map(|name| std::fs::metadata(home.path().join(name)).ok())
            .map(|meta| meta.len())
            .sum()
    };
    wait_until(STATE_BOUND, "the put reaches 30 %", || {
        written(&names_in(home.path())) >= 150 * MIB
    })
    .await;
    common::holders::send_signal(target.pid(), libc::SIGINT);
    let stopped = Instant::now();
    let output = wait_for_output(child).await;
    assert_eq!(output.code, 1, "{}", output.stderr);
    assert!(
        output.stderr.contains(LOST_LINE),
        "the reason: {}",
        output.stderr
    );
    let mut target = target;
    assert!(
        target.wait(STATE_BOUND).is_some(),
        "the Service must stop on SIGINT"
    );
    let target_again = start();
    wait_until(CLEANUP_BOUND, "the temporary file goes", || {
        names_in(home.path()).is_empty()
    })
    .await;
    assert!(stopped.elapsed() < CLEANUP_BOUND, "{:?}", stopped.elapsed());
    drop(target_again);
}

/// Two Controllers get two files from one Target at the same time. Each
/// transfer runs on a Session of its own, and each file arrives with its
/// own hash.
///
/// Falsification: let the Target serve one `files` stream at a time per
/// Service. The second get then waits for the first, the two transfers
/// never overlap, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_controllers() {
    let robust = Robust::start(2).await;
    let mut expected = Vec::new();
    for (index, seed) in [(0u64, 31u64), (1, 37)] {
        let source = robust.home().join(format!("f{index}.bin"));
        std::fs::write(&source, random_bytes(200 * MIB, seed)).expect("write");
        expected.push(sha_of(&source));
    }
    assert_ne!(expected[0], expected[1], "two files");
    let guards: Vec<Guard> = (0..2)
        .map(|index| {
            let name = format!("f{index}.bin");
            robust.spawn(index, &["get", &robust.remote(&name), &name])
        })
        .collect();
    let locals: Vec<PathBuf> = (0..2)
        .map(|index| robust.local(index).to_path_buf())
        .collect();
    wait_until(STATE_BOUND, "both transfers run", || {
        locals.iter().enumerate().all(|(index, local)| {
            names_in(local)
                .iter()
                .any(|name| is_temporary_of(name, &format!("f{index}.bin")))
        })
    })
    .await;
    let peers: BTreeSet<String> = robust
        .fixture
        .target
        .daemon()
        .session_channels()
        .lock()
        .expect("the channel lock must hold")
        .keys()
        .map(|peer| peer.full())
        .collect();
    let controllers: BTreeSet<String> = robust
        .fixture
        .controllers
        .iter()
        .map(|controller| controller.device_id().full())
        .collect();
    assert_eq!(peers, controllers, "one Session per Controller");
    for (index, guard) in guards.into_iter().enumerate() {
        let output = wait_for_output(guard).await;
        assert_eq!(output.code, 0, "{index}: {}", output.stderr);
        let copy = robust.local(index).join(format!("f{index}.bin"));
        assert_eq!(sha_of(&copy), expected[index], "the hash of {index}");
        assert_eq!(
            names_in(robust.local(index)),
            BTreeSet::from([format!("f{index}.bin")]),
            "no temporary name stays"
        );
    }
}

/// The number of transfers of the close race.
const RACE_ROUNDS: u64 = 200;

/// A transfer that ends while the peer closes the stream ends the
/// command within 5 s, 200 times in a row. A test hold stands between
/// the reserve and the send of the close on the Target. The Controller
/// closes the stream at the end of the transfer, so each close of the
/// Target meets the drop of its slot: during the hold, or before its
/// reserve. Every held close returns.
///
/// Falsification: let the close of the Target wait for the answer of
/// the Session alone. A close that meets the drop of its slot then
/// never returns, and the count of the returned closes goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_race() {
    let robust = Robust::start(1).await;
    std::fs::write(robust.home().join("s.txt"), b"race\n").expect("write");
    lptr_daemon::files::close_hold::arm(true);
    for round in 0..RACE_ROUNDS {
        let started = Instant::now();
        let guard = robust.spawn(0, &["cat", &robust.remote("s.txt")]);
        let output = wait_for_output_within(guard, CLEANUP_BOUND).await;
        assert_eq!(output.code, 0, "round {round}: {}", output.stderr);
        assert_eq!(output.stdout, b"race\n", "round {round}");
        assert!(started.elapsed() < CLEANUP_BOUND, "round {round}");
    }
    let bound = lptr_daemon::files::close_hold::HOLD_BOUND + CLEANUP_BOUND;
    let waited = Instant::now();
    let mut counts = lptr_daemon::files::close_hold::counts();
    while counts.2 < RACE_ROUNDS && waited.elapsed() < bound {
        tokio::time::sleep(Duration::from_millis(20)).await;
        counts = lptr_daemon::files::close_hold::counts();
    }
    let (held, raced, returned) = counts;
    assert_eq!(
        (held, returned),
        (RACE_ROUNDS, RACE_ROUNDS),
        "every close was held and returned: {counts:?}"
    );
    assert_eq!(raced, RACE_ROUNDS, "each close met the drop of its slot");
    lptr_daemon::files::close_hold::arm(false);
}

/// A Controller that stops reading holds the Target. The Target sends
/// no more than one credit window while the client reads nothing for
/// 2 s, and drops nothing: every byte arrives with the hash of the
/// source.
///
/// Falsification: let the files stream of the Target send without
/// credit. The Target then sends past the window while the client
/// holds, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_controller_holds_the_target() {
    let robust = Robust::start(1).await;
    let source = robust.home().join("big.bin");
    std::fs::write(&source, random_bytes(64 * MIB, 41)).expect("write");
    let expected = sha_of(&source);
    let params = lptr_ipc::encode_body(&lptr_ipc::FileReadParams {
        point: robust.fixture.target_prefix(),
        path: "big.bin".to_string(),
        network: None,
        recursive: false,
    })
    .expect("the params encode");
    let (mut reader, mut writer) =
        lptr::client::open_connection(robust.fixture.controllers[0].dir())
            .await
            .expect("the IPC socket must open");
    lptr::client::send_request(&mut writer, lptr_ipc::CMD_FILE_GET, &params)
        .await
        .expect("the request goes out");
    let mut hasher = Sha256::new();
    let mut received = 0u64;
    let mut held = false;
    let result = loop {
        let message: lptr_ipc::ServerMsg =
            tokio::time::timeout(STATE_BOUND, lptr_ipc::read_msg(&mut reader))
                .await
                .expect("each message arrives inside the bound")
                .expect("each message reads");
        match message {
            lptr_ipc::ServerMsg::Update { body } => {
                let update: lptr_ipc::FileReadUpdate =
                    lptr_ipc::decode_body(&body).expect("the update decodes");
                if let lptr_ipc::FileReadUpdate::Chunk { data } = update {
                    hasher.update(&data);
                    received += data.len() as u64;
                }
                if !held && received >= 4 * MIB {
                    // The client reads nothing for 2 s.
                    held = true;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let in_flight = robust.files().max_in_flight();
                    assert!(
                        in_flight > 0 && in_flight <= MIB,
                        "the Target holds inside one window: {in_flight}"
                    );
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
    assert!(held, "the client held its reads");
    assert_eq!(received, 64 * MIB, "nothing is dropped");
    assert_eq!(hex(&hasher.finalize()), expected, "the hash matches");
    assert_eq!(hex(&result.sha256), expected);
    let in_flight = robust.files().max_in_flight();
    assert!(in_flight <= MIB, "the bound holds to the end: {in_flight}");
}

/// A command that passes the bound of its wait ends before the case
/// fails. The wait sends SIGKILL and reaps the command, so no child of
/// the case outlives it.
///
/// Falsification: drop the SIGKILL of `wait_for_output_within`. The
/// command then runs on after the failed wait, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ends_children() {
    let mut command = std::process::Command::new("sleep");
    command
        .arg("30")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let guard = Guard::new(command.spawn().expect("sleep must start"));
    let pid = guard.pid().expect("the command runs");
    let waited = tokio::spawn(wait_for_output_within(guard, Duration::from_millis(300)));
    let failed = tokio::time::timeout(Duration::from_secs(10), waited)
        .await
        .expect("the failed wait returns inside its bound");
    assert!(
        failed.is_err_and(|error| error.is_panic()),
        "the wait fails"
    );
    assert!(
        !common::holders::alive(pid),
        "the command ended before the wait failed"
    );
}
