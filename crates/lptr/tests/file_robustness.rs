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

/// Check the end of a transfer that lost its Session.
///
/// The command exits 1 with the reason. The folder of the receiver holds
/// no name within 5 s.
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
/// Session ends in two ways here: a lost path and a revoke on the
/// Target. The restart of the Target Service is the case
/// `lan_put_across_a_restart`.
///
/// The revoke runs twice. When the Target also controls the Controller,
/// the record stays, and the next `files` stream of the Controller gets
/// `no_grant`. A revoke of the grant alone drops the record, and the
/// next command meets the handshake refusal.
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

    let squash = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    let catalog = lptr::i18n::Catalog::load(&["en".parse().expect("a valid language tag")]);

    // The Target controls the Controller too, so the revoke keeps the
    // record, and the next stream meets the stream gate.
    let listed = revoke_during_a_get(true).await;
    let no_grant = catalog.get("error-no-grant");
    assert!(
        squash(&listed.stderr).contains(&squash(&no_grant)),
        "the revoked Controller gets no_grant: {}",
        listed.stderr
    );

    // The revoke of the grant alone drops the record.
    let listed = revoke_during_a_get(false).await;
    let refused = catalog.get("error-peer-rejected");
    assert!(
        squash(&listed.stderr).contains(&squash(&refused)),
        "the Controller without a record meets the handshake refusal: {}",
        listed.stderr
    );
}

/// Revoke the grant of the Controller on the Target during a get, and
/// check the end of the get. `link_back` gives the Target control of the
/// Controller too. The answer is the output of the next `file ls` of the
/// Controller, which must fail with exit 1.
async fn revoke_during_a_get(link_back: bool) -> Output {
    let robust = Robust::start(1).await;
    if link_back {
        robust.fixture.target.seed_record(
            &robust.fixture.controllers[0],
            true,
            true,
            &common::services::controller_name(0),
        );
    }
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
    listed
}

/// A put whose Target Service stops at 30 % ends with exit 1 and the
/// reason. The Service then starts again. Its home holds no temporary
/// file within 5 s of the stop.
///
/// The Target runs as an `lptr service run` process. It tries the
/// default port first, so the case carries the `lan_` prefix and runs
/// in the serial group.
///
/// Falsification: let the Target keep the temporary file of a write
/// that its Session lost. The restarted Service then finds the name,
/// and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_put_across_a_restart() {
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
/// The Target holds the first read that reaches 16 MiB until the case
/// lets it go. While it holds, the case waits until both temporary files
/// hold more than 4 MiB. The held transfer is open the whole time. Only
/// a second transfer that runs beside it can thus pass 4 MiB. The case
/// reads the first file again after the second, as the held file must
/// stay. It then waits until the Target holds one Session for each
/// Controller.
///
/// Falsification: let the Target serve one `files` stream at a time per
/// Service. The second get then waits for the held one. Its temporary
/// file never grows, and the test goes RED.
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
    robust.files().hold_read_at(16 * MIB);
    let guards: Vec<Guard> = (0..2)
        .map(|index| {
            let name = format!("f{index}.bin");
            robust.spawn(index, &["get", &robust.remote(&name), &name])
        })
        .collect();
    let files = Arc::clone(robust.files());
    wait_until(STATE_BOUND, "one read holds at 16 MiB", || {
        files.read_held()
    })
    .await;
    let locals: Vec<PathBuf> = (0..2)
        .map(|index| robust.local(index).to_path_buf())
        .collect();
    let grown = |index: usize| -> u64 {
        names_in(&locals[index])
            .iter()
            .filter(|name| is_temporary_of(name, &format!("f{index}.bin")))
            .filter_map(|name| std::fs::metadata(locals[index].join(name)).ok())
            .map(|meta| meta.len())
            .sum()
    };
    wait_until(
        STATE_BOUND,
        "both temporary files hold more than 4 MiB at one time",
        || grown(0) > 4 * MIB && grown(1) > 4 * MIB && grown(0) > 4 * MIB,
    )
    .await;
    files.release_read();
    let controllers: BTreeSet<String> = robust
        .fixture
        .controllers
        .iter()
        .map(|controller| controller.device_id().full())
        .collect();
    let daemon = robust.fixture.target.daemon();
    let peers = || -> BTreeSet<String> {
        daemon
            .session_channels()
            .lock()
            .expect("the channel lock must hold")
            .keys()
            .map(|peer| peer.full())
            .collect()
    };
    wait_until(STATE_BOUND, "one Session per Controller", || {
        peers() == controllers
    })
    .await;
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
/// command within 5 s. The case runs 200 transfers. A test hold stands
/// between the reserve and the send of the close on the Target. The
/// Controller closes the stream at the end of the transfer. Each close
/// of the Target thus meets the drop of its slot. The drop comes during
/// the hold or before the reserve. Every held close returns.
///
/// Falsification: let the close of the Target wait for the answer of
/// the Session alone. A close that meets the drop of its slot then
/// never returns. The count of the returned closes goes RED.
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

/// A Controller that stops reading holds the Target. The client reads
/// nothing for 2 s. The Target then sends no more than one credit
/// window. It drops nothing: every byte arrives with the hash of the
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
/// The command starts a child of its own that holds the output pipes
/// for 2 s. The reader of the wait thus reaps the command about 2 s
/// after the start, long after the kill. Only a wait for the reader
/// sees the command reaped before the case fails.
///
/// Falsification: drop the SIGKILL of `wait_for_output_within`, or its
/// wait for the reader after the kill. The command then stays as a
/// running or an unreaped process, and the test goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ends_children() {
    let mut command = std::process::Command::new("sh");
    command
        .args(["-c", "(sleep 2) & exec sleep 30"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let guard = Guard::new(command.spawn().expect("sh must start"));
    let pid = guard.pid().expect("the command runs");
    let waited = tokio::spawn(wait_for_output_within(guard, Duration::from_millis(300)));
    let failed = tokio::time::timeout(Duration::from_secs(10), waited)
        .await
        .expect("the failed wait returns inside its bound");
    let reason = match failed {
        Err(error) if error.is_panic() => {
            let payload = error.into_panic();
            payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|text| text.to_string()))
                .unwrap_or_default()
        }
        Ok(output) => panic!("the wait fails, but it ended with {}", output.code),
        Err(error) => panic!("the wait fails with a panic: {error}"),
    };
    assert!(
        reason.starts_with("the command must end inside the bound"),
        "the wait fails on its bound, after the reap: {reason}"
    );
    assert!(
        common::holders::absent(pid),
        "the command is gone and reaped before the wait fails"
    );
}

// -- Over a headscale tailnet ------------------------------------------------

/// The bytes of each transfer over the tailnet: one gibibyte and one
/// byte.
#[cfg(feature = "net-tailscale")]
const ONE_GIB_AND_ONE: u64 = 1_073_741_825;

/// The bound of one transfer of one gibibyte over the tailnet.
#[cfg(feature = "net-tailscale")]
const ONE_GIB_BOUND: Duration = Duration::from_secs(1800);

/// The bound of a command that dials the Target over the tailnet.
#[cfg(feature = "net-tailscale")]
const OVERLAY_BOUND: Duration = Duration::from_secs(90);

/// The record of one key refresh in the log of a Service.
#[cfg(feature = "net-tailscale")]
const KEY_UPDATE_LINE: &str = "key update sent";

/// Wait until `network show` reports the joined state of a profile, and
/// return its tailnet address.
#[cfg(feature = "net-tailscale")]
fn joined_address(dir: &Path, name: &str) -> String {
    let mut last = String::new();
    for _ in 0..60 {
        let show = common::lptr_cmd(dir)
            .env("LC_ALL", "C")
            .args(["network", "show", name])
            .timeout(Duration::from_secs(10))
            .output()
            .expect("show must run");
        last = String::from_utf8_lossy(&show.stdout).into_owned();
        if common::detail_field(&last, "State").as_deref() == Some("joined") {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    let ips = common::detail_field(&last, "IPs")
        .unwrap_or_else(|| panic!("show must carry the address line: {last}"));
    ips.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .find(|value| value.starts_with("100.64."))
        .unwrap_or_else(|| panic!("the profile must hold a tailnet address: {last}"))
        .to_string()
}

/// Run one `file` command of the Controller over the tailnet, and give
/// its output and its time.
#[cfg(feature = "net-tailscale")]
fn timed_file(controller: &Path, local: &Path, arguments: &[&str]) -> (Output, Duration) {
    let started = Instant::now();
    let output = common::lptr_cmd(controller)
        .env("LC_ALL", "C")
        .env_remove("LPTR_POINT")
        .current_dir(local)
        .arg("file")
        .args(arguments)
        .timeout(ONE_GIB_BOUND)
        .output()
        .expect("the command line must run");
    let output = Output {
        code: output.status.code().unwrap_or(-1),
        stdout: output.stdout,
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    };
    (output, started.elapsed())
}

/// The distance between two marks of the file of the tailnet case.
///
/// The step is shorter than one chunk of the wire, so each full chunk
/// holds at least one mark. The last chunk of the tailnet file takes
/// 6825 bytes and holds no mark. The mark at 1 GiB needs eight bytes,
/// and one byte is left. That chunk differs from the others by its length.
#[cfg(feature = "net-tailscale")]
const MARK_STEP: u64 = 32 * 1024;

/// Make a sparse file of `len` bytes that holds its own offset every
/// [`MARK_STEP`] bytes.
///
/// Each full chunk of a transfer holds a mark of its own. A full chunk
/// that moves, repeats, or goes thus changes the hash. A mark that does
/// not fit before `len` stays out. Only one page per mark takes
/// space on the disk.
#[cfg(feature = "net-tailscale")]
fn marked(path: &Path, len: u64) {
    use std::os::unix::fs::FileExt;
    sparse(path, len);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("the file must open");
    let mut offset = 0u64;
    while offset + 8 <= len {
        file.write_all_at(&offset.to_le_bytes(), offset)
            .expect("the mark must write");
        offset += MARK_STEP;
    }
}

/// The rate of one transfer in MiB per second.
#[cfg(feature = "net-tailscale")]
fn rate(bytes: u64, took: Duration) -> f64 {
    bytes as f64 / MIB as f64 / took.as_secs_f64().max(0.001)
}

/// Check that the fixture log at `path` holds the rate note of this
/// process with the values of `note`.
///
/// The log can hold the lines of other processes, so the check takes the
/// last `rate` note of this process. A rate can lose its last bit in the
/// JSON text. The check thus compares each rate with a small tolerance.
#[cfg(feature = "net-tailscale")]
fn assert_rate_note(path: &Path, note: &serde_json::Value) {
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("read the fixture log {}: {e}", path.display()));
    let line = text
        .lines()
        .rev()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|line| {
            line["event"] == "note"
                && line["name"] == "rate"
                && line["pid"] == serde_json::json!(std::process::id())
        })
        .unwrap_or_else(|| {
            panic!(
                "the fixture log {} holds no rate note of this case",
                path.display()
            )
        });
    let value = &line["value"];
    for key in ["bytes", "get_ms", "put_ms"] {
        assert_eq!(value[key], note[key], "the rate note: {key} in {line}");
    }
    for key in ["get_mib_s", "put_mib_s"] {
        let (logged, measured) = (value[key].as_f64(), note[key].as_f64());
        assert!(
            logged
                .zip(measured)
                .is_some_and(|(a, b)| (a - b).abs() <= 1e-9 * b.abs()),
            "the rate note: {key} in {line}, measured {measured:?}"
        );
    }
}

/// One gibibyte and one byte goes both ways over a headscale tailnet,
/// and the hash matches on both ends. The Session refreshes its keys
/// inside the run. The case prints the rate of each direction and
/// writes it to the fixture log. It then reads the rate note back from
/// that log. The file holds a mark in each full chunk, so a full chunk
/// out of order changes the hash.
///
/// Two Services join one tailnet and reach no discovery daemon. The
/// Target runs with a temporary `HOME` and writes its debug records. The
/// Controller gets the file from the Target and puts it back under a new
/// name.
///
/// Falsification: let the Target send chunk 20 of a read after chunk 21.
/// The get then fails with `hash_mismatch`, and the case goes RED. A file
/// of zeros alone would hide the swap. Remove the `log_note` call, and
/// the check of the rate note goes RED.
#[cfg(feature = "net-tailscale")]
#[test]
fn lan_gigabyte_over_overlay() {
    let controller_dir = tempfile::TempDir::new().expect("the data directory must exist");
    let target_dir = tempfile::TempDir::new().expect("the data directory must exist");
    let home = tempfile::TempDir::new().expect("the home must exist");
    let local = tempfile::TempDir::new().expect("the local folder must exist");
    let _holder = common::holders::HolderGuard {
        data_dir: target_dir.path().to_path_buf(),
    };
    let tailnet = common::headscale::HeadscaleFixture::start();
    let _controller_service = common::ServiceProcess::builder(controller_dir.path())
        .without_local_discovery()
        .start();
    let target_service = common::ServiceProcess::builder(target_dir.path())
        .without_local_discovery()
        .env("RUST_LOG", "debug")
        .env("HOME", &home.path().display().to_string())
        .start();
    common::headscale::join_one(
        controller_dir.path(),
        "ts-a",
        "node-a",
        &tailnet.url,
        &tailnet.key1,
    );
    common::headscale::join_one(
        target_dir.path(),
        "ts-b",
        "node-b",
        &tailnet.url,
        &tailnet.key2,
    );
    let controller_address = joined_address(controller_dir.path(), "ts-a");
    let target_address = joined_address(target_dir.path(), "ts-b");
    assert!(
        common::wait_for_overlay_peer(target_dir.path(), "ts-b", &controller_address),
        "the Controller must reach the peer list of the Target"
    );
    assert!(
        common::wait_for_overlay_peer(controller_dir.path(), "ts-a", &target_address),
        "the Target must reach the peer list of the Controller"
    );
    let run = common::link::drive_grant_add_network(
        target_dir.path(),
        controller_dir.path(),
        &controller_address,
        "ts-b",
        common::link::Pick::True,
    );
    assert!(
        run.request.success(),
        "the offer must complete: {} {}",
        run.request.stdout_text(),
        run.request.stderr_text()
    );
    let target = lptr_identity::DeviceId::parse(&common::link::self_device_id(target_dir.path()))
        .expect("the Device ID must parse")
        .short();

    let source = home.path().join("big.bin");
    marked(&source, ONE_GIB_AND_ONE);
    let expected = sha_of(&source);
    let ready = common::lptr_cmd(controller_dir.path())
        .env("LC_ALL", "C")
        .args(["file", "stat", &format!("{target}:big.bin")])
        .timeout(OVERLAY_BOUND)
        .output()
        .expect("the stat must run");
    assert!(
        ready.status.success(),
        "the first dial reaches the Target: {}",
        String::from_utf8_lossy(&ready.stderr)
    );

    let remote = format!("{target}:big.bin");
    let (got, got_took) = timed_file(
        controller_dir.path(),
        local.path(),
        &["get", &remote, "big.bin"],
    );
    assert_eq!(got.code, 0, "{}", got.stderr);
    assert_eq!(
        sha_of(&local.path().join("big.bin")),
        expected,
        "the get hash"
    );
    let back = format!("{target}:back.bin");
    let (put, put_took) = timed_file(
        controller_dir.path(),
        local.path(),
        &["put", "big.bin", &back],
    );
    assert_eq!(put.code, 0, "{}", put.stderr);
    assert_eq!(
        sha_of(&home.path().join("back.bin")),
        expected,
        "the put hash"
    );
    let (get_rate, put_rate) = (
        rate(ONE_GIB_AND_ONE, got_took),
        rate(ONE_GIB_AND_ONE, put_took),
    );
    eprintln!(
        "rate: get {get_rate:.1} MiB/s in {got_took:?}, put {put_rate:.1} MiB/s in {put_took:?}"
    );
    // A passing case keeps no output in the junit report. The fixture
    // log keeps the rate. With the log off, a file of the case keeps it.
    let notes = tempfile::TempDir::new().expect("the notes folder must exist");
    let log = common::fixture_log::note_settings(&notes.path().join("notes.jsonl"));
    let note = serde_json::json!({
        "bytes": ONE_GIB_AND_ONE,
        "get_mib_s": get_rate,
        "get_ms": got_took.as_millis(),
        "put_mib_s": put_rate,
        "put_ms": put_took.as_millis(),
    });
    common::fixture_log::log_note(&log, "rate", note.clone());
    assert_rate_note(&log.path, &note);
    assert!(
        target_service
            .wait_for_log_line(KEY_UPDATE_LINE, Duration::from_secs(10))
            .is_some(),
        "the Session refreshes its keys inside the run"
    );
    drop(target_service);
}
