//! Shared test helpers for `lptr` CLI tests.

pub mod agents;
pub mod deep;
pub mod default_point;
pub mod easytier;
pub mod fake_agent;
pub mod fixture_log;
pub mod headscale;
pub mod holders;
pub mod link;
pub mod log_sink;
pub mod pty;
pub mod seeded;
pub mod services;
#[cfg(feature = "net-tailcat")]
pub mod tailcat;
#[cfg(feature = "net-tailcat")]
pub mod tailcat_services;
pub mod threads;
pub mod watch;

use assert_cmd::Command;
use data_encoding::{BASE32_NOPAD, BASE64};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// The one marker that a seeded record carries.
#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum SeededMarker {
    /// This Point controls the peer.
    ControlLink,
    /// The peer controls this Point.
    ControlGrant,
}

/// Build a trust file with one record of the peer and one marker.
///
/// The record carries the key of the peer, the Device ID that the key
/// derives, and the named marker alone. The file keeps the mode of the
/// store, so the service reads it. The call returns the Device ID of
/// the peer.
#[allow(dead_code)]
pub fn write_seeded_record(data_dir: &Path, peer_data_dir: &Path, marker: SeededMarker) -> String {
    let identity = std::fs::read_to_string(peer_data_dir.join("identity").join("identity.toml"))
        .expect("the identity file of the peer must exist");
    let table: toml::Table = identity
        .parse()
        .expect("the identity file of the peer must be valid TOML");
    let peer_key = table["public_key_spki"]
        .as_str()
        .expect("the identity file must hold the public key")
        .to_string();
    let spki = BASE64
        .decode(peer_key.as_bytes())
        .expect("the public key must be base64");
    let peer_id = BASE32_NOPAD
        .encode(&Sha256::digest(&spki))
        .to_ascii_lowercase();

    let mut record = serde_json::json!({
        "device_id": peer_id,
        "public_key_spki": peer_key,
        "display_name": "peer",
        "linked_at": 1_789_000_000u64,
        "last_seen": 1_789_000_000u64,
    });
    match marker {
        SeededMarker::ControlLink => {
            record["control_link"] = serde_json::json!({ "since": 1_789_000_000u64 });
        }
        SeededMarker::ControlGrant => {
            record["control_grant"] = serde_json::json!({
                "controller_id": peer_id,
                "granted_at": 1_789_000_000u64,
                "capabilities": [],
            });
        }
    }
    let file = serde_json::json!({ "schema_version": 3, "peers": [record] });
    let path = data_dir.join("trust.json");
    std::fs::write(
        &path,
        serde_json::to_string(&file).expect("the record must serialize"),
    )
    .expect("the trust file must be written");
    let mut mode = std::fs::metadata(&path)
        .expect("the trust file must exist")
        .permissions();
    mode.set_mode(0o600);
    std::fs::set_permissions(&path, mode).expect("the trust file must hold the store mode");
    peer_id
}

/// Read the trust file of one data directory.
///
/// The answer is `None` when the file is absent. A failed command must
/// leave the file as it was, so a case reads it before and after.
#[allow(dead_code)]
pub fn trust_file(data_dir: &Path) -> Option<serde_json::Value> {
    let content = std::fs::read_to_string(data_dir.join("trust.json")).ok()?;
    Some(
        serde_json::from_str(&content)
            .unwrap_or_else(|e| panic!("the trust file must be valid JSON: {e}")),
    )
}

/// How long a service may take to write its link state file.
///
/// The write is atomic and durable: the service writes a temporary
/// file, syncs it, renames it, and syncs the directory. macOS syncs
/// the whole drive cache. The call can therefore end after the exit
/// of the command of the flow.
#[allow(dead_code)]
pub const LINK_STATE_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

/// Read the link state file of one data directory.
///
/// The answer is `None` when the file is absent. A service writes the
/// file at the first end of a link flow.
#[allow(dead_code)]
pub fn link_state(data_dir: &Path) -> Option<serde_json::Value> {
    let content = std::fs::read_to_string(data_dir.join("link-state.json")).ok()?;
    Some(
        serde_json::from_str(&content)
            .unwrap_or_else(|e| panic!("the link state must be valid JSON: {e}")),
    )
}

/// Wait until the link state of one data directory counts failures.
///
/// The call polls the file until `failures` stands in it. Returns that
/// state, so the caller reads the cooldown field of the same read.
///
/// The service writes the file after the end of a link flow. That
/// write can end after the exit of the command of the flow. One read
/// at the exit of the command is therefore a false failure.
///
/// The call panics at the bound. The message names the last state.
#[allow(dead_code)]
pub fn wait_for_link_failures(
    data_dir: &Path,
    failures: u64,
    bound: std::time::Duration,
) -> serde_json::Value {
    let deadline = std::time::Instant::now() + bound;
    loop {
        let state = link_state(data_dir);
        let counted = state
            .as_ref()
            .and_then(|state| state["consecutive_failures"].as_u64());
        if counted == Some(failures) {
            return state.unwrap_or_else(|| serde_json::json!({}));
        }
        // An absent file counts no failure. Such a state answers the
        // wait for zero at once.
        if failures == 0 && state.is_none() {
            return serde_json::json!({ "consecutive_failures": 0 });
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the link state of {} must count {failures} failures inside {bound:?}; \
             the last state was {}",
            data_dir.display(),
            match state {
                Some(state) => state.to_string(),
                None => "no file".to_string(),
            }
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Return the record of one peer in the trust file of a data directory.
#[allow(dead_code)]
pub fn record_of(data_dir: &Path, peer_id: &str) -> Option<serde_json::Value> {
    let value = trust_file(data_dir)?;
    let peers = value["peers"].as_array()?.clone();
    peers.into_iter().find(|row| row["device_id"] == peer_id)
}

/// Write one address hint into the hint store of a data directory.
///
/// The hint binds an overlay address of one profile to a Device ID. The
/// Service reads it to name the Point behind a candidate. The file
/// keeps the mode of the store.
#[allow(dead_code)]
pub fn write_address_hint(
    data_dir: &Path,
    device_id: &str,
    profile_id: &str,
    address: &str,
    port: u16,
) {
    let file = serde_json::json!({
        "v": 1,
        "hints": {
            device_id: {
                profile_id: {
                    "address": address,
                    "port": port,
                    "last_success_utc": 1_789_000_000u64,
                    "profile_added_utc": 1_789_000_000u64,
                }
            }
        }
    });
    let path = data_dir.join("paths.json");
    std::fs::write(
        &path,
        serde_json::to_string(&file).expect("the hint must serialize"),
    )
    .expect("the hint file must be written");
    let mut mode = std::fs::metadata(&path)
        .expect("the hint file must exist")
        .permissions();
    mode.set_mode(0o600);
    std::fs::set_permissions(&path, mode).expect("the hint file must hold the store mode");
}

/// Read one address hint of the hint store of a data directory.
///
/// The answer holds the address and the port of that hint. It is
/// `None` when the store names no route for that Point on that
/// profile.
#[allow(dead_code)]
pub fn address_hint(data_dir: &Path, device_id: &str, profile_id: &str) -> Option<(String, u16)> {
    let text = std::fs::read_to_string(data_dir.join("paths.json")).ok()?;
    let file: serde_json::Value = serde_json::from_str(&text).ok()?;
    let hint = &file["hints"][device_id][profile_id];
    let address = hint["address"].as_str()?.to_string();
    let port = u16::try_from(hint["port"].as_u64()?).ok()?;
    Some((address, port))
}

/// How long a node needs to reach the peer list of a Service.
#[allow(dead_code)]
pub const PEER_LIST_BUDGET_SECS: u64 = 45;

/// Return the identifier of one network profile.
///
/// The first column of the `network list` row holds the identifier. The
/// hint store keys its entries with that value. `network_type` names
/// the stack kind of the row, such as `tailscale` or `easytier`.
#[allow(dead_code)]
pub fn profile_id_of(data_dir: &Path, network_type: &str) -> String {
    let output = lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("network list must run");
    assert!(output.status.success(), "network list must succeed");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.lines()
        .find(|line| line.contains(network_type))
        .and_then(|line| line.split_whitespace().next())
        .unwrap_or_else(|| panic!("network list must hold a {network_type} row: {text}"))
        .to_string()
}

/// Poll `network peers` until one address enters the list.
///
/// The overlay peer list is the candidate source of a network command.
/// A candidate that is absent gives the target error, so a case waits
/// for the row first.
#[allow(dead_code)]
pub fn wait_for_overlay_peer(data_dir: &Path, network: &str, address: &str) -> bool {
    for _ in 0..PEER_LIST_BUDGET_SECS {
        let output = lptr_cmd(data_dir)
            .env("LC_ALL", "C")
            .args(["network", "peers", network])
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("network peers must run");
        if String::from_utf8_lossy(&output.stdout).contains(address) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    false
}

/// Return the identifier of every inbound link request of a Point.
///
/// The first column of a request row holds the identifier. A case reads
/// the set before and after a command, so a new request shows up as a
/// new identifier.
#[allow(dead_code)]
pub fn request_ids(data_dir: &Path) -> Vec<String> {
    let output = lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .args(["grant", "requests"])
        .timeout(std::time::Duration::from_secs(20))
        .output()
        .expect("grant requests must run");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let first = line.split_whitespace().next()?;
            let is_id = first.len() == 8 && first.chars().all(|c| c.is_ascii_hexdigit());
            is_id.then(|| first.to_string())
        })
        .collect()
}

/// Write the identity file of one Point without a trust file.
///
/// The service creates no identity while a trust file exists, so a
/// seeded record goes in after this call.
///
/// The call writes the file through the key store of the service. It
/// starts no service. It therefore binds no port and it advertises
/// nothing on the local network.
#[allow(dead_code)]
pub fn write_identity(data_dir: &Path) {
    let store = lptr_identity::keystore::FileKeyStore::new(data_dir.to_path_buf());
    store
        .load_or_create(&lptr_identity::keystore::SystemHostname)
        .expect("the identity file must exist");
}

/// Prepare the signal handlers of a test process that runs a node.
///
/// A command with a bound (`timeout`) waits through the `wait-timeout`
/// crate. That crate installs a child signal handler at its first wait,
/// without `SA_ONSTACK`. Such a handler on a thread of the Go runtime
/// can break the stack of a goroutine. The call therefore runs one
/// command with a bound, so the handler is in place. It then adds the
/// flag to each handler of the process. Call it before the first Go
/// call of the test process. A later wait reuses the same handler.
#[allow(dead_code)]
pub fn cover_signal_handlers() {
    Command::new("true")
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("the command with a bound must run");
    lptr_transport::signal_stack::add_onstack_flag();
}

/// Build an `lptr` command with LPTR_DATA_DIR set to the given temp directory.
#[allow(dead_code)]
pub fn lptr_cmd(data_dir: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("lptr").expect("lptr binary must exist");
    cmd.env("LPTR_DATA_DIR", data_dir);
    // A client writes log lines to stderr under `RUST_LOG`. A value in
    // the shell of the test run would change the stderr of a case. A
    // case therefore sets the variable itself.
    cmd.env_remove("RUST_LOG");
    // A `service run` of this command panics before it uses the
    // Tailscale control plane. The returned command takes the variables
    // of a case after this one, so no case sets the switch again.
    cmd.env(TAILSCALE_PANIC_VARIABLE, "1");
    cmd
}

/// Read one stream to its end, keep every byte, and split the lines.
///
/// The call starts one thread and returns at once. The byte buffer holds
/// the raw stream, which a leak scan needs. The line buffer holds the same
/// content, split at every newline, with a lossy conversion of each line.
/// A line reader alone stops at the first byte that is not UTF-8. A scan of
/// its output would then miss the rest of the stream.
///
/// `sender` receives every line as it arrives. A caller that waits for one
/// line passes a channel; another caller passes `None`.
///
/// The caller must keep the returned handle and join the thread before it
/// reads the buffers. The thread ends when the stream reaches its end. A
/// snapshot that a caller takes earlier can miss the tail of the stream.
/// [`join_reader`] holds the bound of that join.
#[allow(dead_code)]
#[must_use = "the reader thread must be joined before a snapshot"]
pub fn capture_stream<R>(
    stream: R,
    bytes: Arc<Mutex<Vec<u8>>>,
    lines: Arc<Mutex<Vec<String>>>,
    sender: Option<std::sync::mpsc::Sender<String>>,
) -> JoinHandle<()>
where
    R: Read + Send + 'static,
{
    capture_stream_with_error(stream, bytes, lines, sender, None)
}

/// Read one stream and preserve a read error when requested.
fn capture_stream_with_error<R>(
    mut stream: R,
    bytes: Arc<Mutex<Vec<u8>>>,
    lines: Arc<Mutex<Vec<String>>>,
    sender: Option<std::sync::mpsc::Sender<String>>,
    read_error: Option<Arc<Mutex<Option<String>>>>,
) -> JoinHandle<()>
where
    R: Read + Send + 'static,
{
    std::thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        let mut pending: Vec<u8> = Vec::new();
        loop {
            let read = match stream.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => count,
                Err(error) => {
                    if let Some(sink) = read_error.as_ref()
                        && let Ok(mut kept) = sink.lock()
                    {
                        *kept = Some(error.to_string());
                    }
                    break;
                }
            };
            if let Ok(mut kept) = bytes.lock() {
                kept.extend_from_slice(&buffer[..read]);
            }
            pending.extend_from_slice(&buffer[..read]);
            while let Some(index) = pending.iter().position(|byte| *byte == b'\n') {
                let mut line: Vec<u8> = pending.drain(..=index).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                push_line(&lines, sender.as_ref(), &line);
            }
        }
        // The last line of a stream can arrive without a newline.
        if !pending.is_empty() {
            push_line(&lines, sender.as_ref(), &pending);
        }
    })
}

/// How long a reader thread may take to reach the end of its stream.
///
/// The thread ends when the process closes the write end of the pipe. The
/// bound covers the scheduling of that last read on a loaded host.
#[allow(dead_code)]
const READER_JOIN_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a service may take to exit after SIGTERM.
///
/// The shutdown closes the sessions, stops the discovery, and closes every
/// overlay stack. The wait for the rejoin task alone carries a 10-second
/// bound. The observed time of an idle service is 2.1 seconds.
#[allow(dead_code)]
const SERVICE_STOP_BOUND: std::time::Duration = std::time::Duration::from_secs(20);

/// How long a service may take to exit inside a drop.
///
/// A drop runs on the failure path of a test, where the output no longer
/// matters. It keeps a short bound and then sends SIGKILL.
#[allow(dead_code)]
const SERVICE_DROP_BOUND: std::time::Duration = std::time::Duration::from_secs(2);

/// How long the stop waits for the reap after SIGKILL.
///
/// The kernel releases a killed child at once. A wait without a bound
/// still holds the whole suite when that release stalls.
#[allow(dead_code)]
const SERVICE_KILL_REAP_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

/// Wait for one reader thread to reach the end of its stream.
///
/// The caller must close the write end of the pipe first. It closes when
/// the process that holds it exits.
///
/// The wait carries a bound. A thread that still runs at the bound fails
/// the test with the name of its stream. Without the bound one stuck
/// reader would hold the whole suite.
#[allow(dead_code)]
pub fn join_reader(handle: JoinHandle<()>, label: &str) {
    let deadline = std::time::Instant::now() + READER_JOIN_BOUND;
    while !handle.is_finished() {
        assert!(
            std::time::Instant::now() < deadline,
            "the {label} reader must reach the end of the stream within \
             {READER_JOIN_BOUND:?}"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    handle
        .join()
        .unwrap_or_else(|_| panic!("the {label} reader must not panic"));
}

/// Add one captured line to the buffer and to the channel.
fn push_line(
    lines: &Arc<Mutex<Vec<String>>>,
    sender: Option<&std::sync::mpsc::Sender<String>>,
    line: &[u8],
) {
    let text = String::from_utf8_lossy(line).into_owned();
    if let Ok(mut kept) = lines.lock() {
        kept.push(text.clone());
    }
    if let Some(tx) = sender {
        let _ = tx.send(text);
    }
}

/// A running `lptr service run` process with RAII cleanup.
///
/// The child process is killed and reaped on every exit path, including
/// assertion panics in tests. Drop sends SIGTERM for a clean shutdown,
/// waits up to 2 seconds, then sends SIGKILL as a fallback.
#[allow(dead_code)]
pub struct ServiceProcess {
    child: Child,
    /// The port the service bound, parsed from the ready line.
    pub port: u16,
    /// Captured stderr lines, buffered by a background reader thread.
    stderr_lines: Arc<Mutex<Vec<String>>>,
    /// Captured stdout lines, buffered by a background reader thread.
    stdout_lines: Arc<Mutex<Vec<String>>>,
    /// Every raw stderr byte of the process.
    stderr_bytes: Arc<Mutex<Vec<u8>>>,
    /// Every raw stdout byte of the process.
    stdout_bytes: Arc<Mutex<Vec<u8>>>,
    /// The first stderr read error, if one occurred.
    stderr_read_error: Arc<Mutex<Option<String>>>,
    /// The first stdout read error, if one occurred.
    stdout_read_error: Arc<Mutex<Option<String>>>,
    /// The reader thread of stderr, until the join takes it.
    stderr_reader: Option<JoinHandle<()>>,
    /// The reader thread of stdout, until the join takes it.
    stdout_reader: Option<JoinHandle<()>>,
    /// Whether the child stayed after SIGKILL.
    ///
    /// The reap after the kill carries a bound. A child that the system
    /// does not release inside that bound sets this flag. The next stop
    /// then returns at once, so the drop path starts no second wait.
    unreaped: bool,
    /// The facts of the process for the fixture log, until its stop line.
    tracked: Option<fixture_log::Tracked>,
}

/// End a service whose start failed, and log its start and its stop.
fn abandon_start(child: &mut Child, tracked: &fixture_log::Tracked) {
    let _ = child.kill();
    let end = fixture_log::End::of_wait(child.wait());
    tracked.log_start();
    tracked.log_stop(end);
}

/// The `JOURNAL_STREAM` value of one pipe end: `<device>:<inode>`.
///
/// The read goes through a duplicate of the descriptor, as the service
/// reads its own fd 2.
#[cfg(unix)]
fn journal_stream_of(writer: &std::io::PipeWriter) -> String {
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;
    let owned = writer
        .as_fd()
        .try_clone_to_owned()
        .expect("duplicate the pipe end");
    let metadata = std::fs::File::from(owned)
        .metadata()
        .expect("the metadata of the pipe end");
    format!("{}:{}", metadata.dev(), metadata.ino())
}

/// Every raw byte that one service wrote before it stopped.
///
/// [`ServiceProcess::stop_and_collect`] is the only source of this value.
/// The service has exited and both reader threads have joined, so each
/// buffer holds the whole stream. A leak scan needs that guarantee: a
/// missing tail byte would pass a negative scan.
#[allow(dead_code)]
pub struct ServiceCapture {
    /// Every raw stdout byte of the service.
    pub stdout: Vec<u8>,
    /// Every raw stderr byte of the service.
    pub stderr: Vec<u8>,
    /// The successful or failed status from the child process.
    pub status: std::process::ExitStatus,
    /// The stdout read error, if the capture ended with an error.
    pub stdout_read_error: Option<String>,
    /// The stderr read error, if the capture ended with an error.
    pub stderr_read_error: Option<String>,
}

/// The source of the local discovery of one Service.
#[derive(Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum LocalDiscovery {
    /// The Service uses the discovery daemon of the platform.
    Platform,
    /// The Service reaches no discovery daemon.
    Blocked,
}

/// The history file of every shell under a Service or a holder of a test.
///
/// An interactive shell writes its history file at its end. A pane shell
/// keeps the environment of its holder. The null device therefore keeps
/// the typed keys of a test out of the history of the user.
#[allow(dead_code)]
pub const TEST_HISTFILE: &str = "/dev/null";

/// Give the shells under one child the history file of the tests.
///
/// The value goes on this command alone. A variable of the whole test
/// process would reach every test that runs beside this one.
#[allow(dead_code)]
pub fn with_test_history(command: &mut std::process::Command) -> &mut std::process::Command {
    command.env("HISTFILE", TEST_HISTFILE)
}

/// The sandbox tool of macOS.
#[cfg(target_os = "macos")]
const SANDBOX_TOOL: &str = "/usr/bin/sandbox-exec";

/// The sandbox rule that hides the Bonjour daemon.
///
/// The rule denies the socket of mDNSResponder and allows every other
/// operation. The client library of the Service then reports that the
/// daemon does not run. The rule also stops each name lookup of the
/// Service, so every address of such a case must be numeric.
#[cfg(target_os = "macos")]
const NO_BONJOUR_PROFILE: &str = "(version 1)(allow default)\
     (deny network-outbound (literal \"/private/var/run/mDNSResponder\"))";

/// Build the command that starts one Service.
///
/// A blocked Service on macOS runs under the sandbox rule. The tool
/// replaces itself with the Service, so the process keeps one
/// identifier. Linux needs no wrapper here: the environment of the
/// child holds the invalid bus address.
fn service_command(
    discovery: LocalDiscovery,
    program: Option<&std::path::Path>,
) -> std::process::Command {
    let bin = program.map_or_else(|| assert_cmd::cargo::cargo_bin("lptr"), Path::to_path_buf);
    match discovery {
        LocalDiscovery::Platform => std::process::Command::new(bin),
        LocalDiscovery::Blocked => {
            #[cfg(target_os = "macos")]
            {
                let mut cmd = std::process::Command::new(SANDBOX_TOOL);
                cmd.args(["-p", NO_BONJOUR_PROFILE]).arg(bin);
                cmd
            }
            #[cfg(not(target_os = "macos"))]
            {
                std::process::Command::new(bin)
            }
        }
    }
}

/// The variable that makes a Tailscale node panic at a use of the
/// Tailscale control plane.
///
/// The control client reads it when it starts against a URL of
/// `controlplane.tailscale.com`. A login, a map poll, or a noise
/// request of that client then panics. The `tailscale.com` module reads
/// it in `control/controlclient/direct.go`.
#[allow(dead_code)]
pub const TAILSCALE_PANIC_VARIABLE: &str = "TS_PANIC_IF_HIT_MAIN_CONTROL";

/// Builder for a `ServiceProcess` with extra configuration.
#[allow(dead_code)]
pub struct ServiceProcessBuilder {
    data_dir: std::path::PathBuf,
    /// The path that starts the service, such as a link to the `lptr`
    /// binary of cargo. `None` means that binary itself.
    program: Option<std::path::PathBuf>,
    env_vars: Vec<(String, String)>,
    discovery: LocalDiscovery,
    args: Vec<String>,
    stderr: StderrMode,
    wait_for_ready: bool,
}

/// How the harness connects the stderr of the service.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StderrMode {
    /// A pipe that `spawn` creates.
    Piped,
    /// A pipe of the harness, named in `JOURNAL_STREAM` as the device
    /// and inode of its write end. The service then takes stderr for
    /// the journal stream and prefixes each line.
    JournalStream,
}

#[allow(dead_code)]
impl ServiceProcessBuilder {
    /// Add an environment variable to the child process.
    pub fn env(mut self, key: &str, value: &str) -> Self {
        self.env_vars.push((key.to_string(), value.to_string()));
        self
    }

    /// Keep the Service away from the discovery daemon of the platform.
    ///
    /// Linux: an invalid bus address stops the Avahi contact. macOS: a
    /// sandbox rule denies the socket of mDNSResponder. The Service
    /// then finds no Point over the local network, and it advertises
    /// itself to none. A case with one overlay keeps one path.
    pub fn without_local_discovery(mut self) -> Self {
        self.discovery = LocalDiscovery::Blocked;
        self
    }

    /// Start the service through `program`, such as a link to the
    /// `lptr` binary. The path is the first argument word of the process.
    pub fn program(mut self, program: &std::path::Path) -> Self {
        self.program = Some(program.to_path_buf());
        self
    }

    /// Add one argument after `service run`, such as `--log-level`.
    pub fn arg(mut self, arg: &str) -> Self {
        self.args.push(arg.to_string());
        self
    }

    /// Present the stderr pipe as the journal stream.
    ///
    /// The harness creates the pipe and names its write end in
    /// `JOURNAL_STREAM`, as the systemd user manager does. The service
    /// then prefixes each line with the `<N>` priority.
    pub fn stderr_as_journal_stream(mut self) -> Self {
        self.stderr = StderrMode::JournalStream;
        self
    }

    /// Return right after the spawn, without the wait for the ready
    /// line. A case whose level hides the `info` lines uses this. Such a
    /// case waits for the service on its own, for example with `lptr
    /// status`. The port of the process is then 0.
    pub fn without_ready_wait(mut self) -> Self {
        self.wait_for_ready = false;
        self
    }

    /// Spawn the service and wait for the ready line.
    pub fn start(self) -> ServiceProcess {
        ServiceProcess::start_inner(&self)
    }
}

impl ServiceProcess {
    /// Create a builder with extra configuration for the child process.
    #[allow(dead_code)]
    pub fn builder(data_dir: &std::path::Path) -> ServiceProcessBuilder {
        ServiceProcessBuilder {
            data_dir: data_dir.to_path_buf(),
            program: None,
            env_vars: Vec::new(),
            discovery: LocalDiscovery::Platform,
            args: Vec::new(),
            stderr: StderrMode::Piped,
            wait_for_ready: true,
        }
    }

    /// Spawn `lptr service run` and wait for the ready line on stderr.
    ///
    /// Returns the running process with the bound port. Panics when the
    /// service does not print the ready line within 15 seconds. Both stdout
    /// and stderr are captured in background threads and available via
    /// `captured_stdout` and `captured_stderr`. The service writes every
    /// log line on stderr; stdout stays empty.
    #[allow(dead_code)]
    pub fn start(data_dir: &std::path::Path) -> Self {
        Self::builder(data_dir).start()
    }

    /// Internal constructor of the builder.
    fn start_inner(builder: &ServiceProcessBuilder) -> Self {
        let discovery = builder.discovery;
        let mut cmd = service_command(discovery, builder.program.as_deref());
        // A case that wants a log filter sets `RUST_LOG` through the
        // builder, after this line.
        cmd.env_remove("RUST_LOG");
        with_test_history(&mut cmd);
        cmd.env("LPTR_DATA_DIR", &builder.data_dir)
            .args(["service", "run"])
            .args(&builder.args)
            .stdout(Stdio::piped());
        // The stderr pipe. In the journal form the harness creates the
        // pipe. The device and inode of its write end are then known
        // before the spawn, and they go into `JOURNAL_STREAM`.
        let mut journal_reader = None;
        match builder.stderr {
            StderrMode::Piped => {
                cmd.stderr(Stdio::piped());
            }
            StderrMode::JournalStream => {
                let (reader, writer) = std::io::pipe().expect("a pipe for stderr");
                cmd.env("JOURNAL_STREAM", journal_stream_of(&writer));
                cmd.stderr(writer);
                journal_reader = Some(reader);
            }
        }
        if discovery == LocalDiscovery::Blocked {
            // An invalid address stops the contact with the system bus.
            // The Avahi client of the Service then reaches no daemon.
            let bus = format!("unix:path=/nonexistent-{}", std::process::id());
            cmd.env("DBUS_SYSTEM_BUS_ADDRESS", bus);
        }
        // A fatal error of the Go runtime then prints each goroutine.
        cmd.env("GOTRACEBACK", "all");
        for (key, value) in &builder.env_vars {
            cmd.env(key, value);
        }
        // A Tailscale node of a test Service panics when it would use
        // the Tailscale control plane. A test that reaches that plane by
        // mistake thus fails at once. The switch comes after the
        // variables of a case, so no case can turn it off.
        cmd.env(TAILSCALE_PANIC_VARIABLE, "1");
        let mut child = cmd.spawn().expect("spawn must succeed");
        let tracked = fixture_log::Tracked::child(&cmd, &child);

        let stdout = child.stdout.take().expect("stdout must be piped");
        let stderr: Box<dyn Read + Send> = match journal_reader {
            Some(reader) => Box::new(reader),
            None => Box::new(child.stderr.take().expect("stderr must be piped")),
        };

        // Buffer stderr in the background, as bytes and as lines. The
        // channel lets the constructor wait for the ready line. The line
        // carries the time and the level of the log sink. Under the
        // journal stream it also carries the `<N>` priority prefix.
        let stderr_lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let stderr_bytes = Arc::new(Mutex::new(Vec::<u8>::new()));
        let stderr_read_error = Arc::new(Mutex::new(None));
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        let stderr_reader = capture_stream_with_error(
            stderr,
            Arc::clone(&stderr_bytes),
            Arc::clone(&stderr_lines),
            Some(tx),
            Some(Arc::clone(&stderr_read_error)),
        );

        // Buffer stdout the same way.
        let stdout_lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let stdout_bytes = Arc::new(Mutex::new(Vec::<u8>::new()));
        let stdout_read_error = Arc::new(Mutex::new(None));
        let stdout_reader = capture_stream_with_error(
            stdout,
            Arc::clone(&stdout_bytes),
            Arc::clone(&stdout_lines),
            None,
            Some(Arc::clone(&stdout_read_error)),
        );

        let timeout = std::time::Duration::from_secs(15);
        let deadline = std::time::Instant::now() + timeout;
        let mut port = 0u16;

        if builder.wait_for_ready {
            loop {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    abandon_start(&mut child, &tracked);
                    panic!("service did not print ready line within {timeout:?}");
                }
                match rx.recv_timeout(remaining) {
                    Ok(line) if line.contains("service ready:") => {
                        if let Some(port_str) = line.rsplit("port ").next() {
                            port = port_str
                                .trim()
                                .parse()
                                .expect("port in ready line must be a number");
                        }
                        break;
                    }
                    Ok(_) => continue,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        abandon_start(&mut child, &tracked);
                        panic!("service did not print ready line within {timeout:?}");
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        abandon_start(&mut child, &tracked);
                        panic!("service stderr closed before ready line");
                    }
                }
            }
        }
        // The listener binds every IPv4 address on the port of the ready
        // line.
        let tracked = if port == 0 {
            tracked
        } else {
            tracked.listen(format!("0.0.0.0:{port}"))
        };
        tracked.log_start();

        ServiceProcess {
            child,
            port,
            stderr_lines,
            stdout_lines,
            stderr_bytes,
            stdout_bytes,
            stderr_read_error,
            stdout_read_error,
            stderr_reader: Some(stderr_reader),
            stdout_reader: Some(stdout_reader),
            unreaped: false,
            tracked: Some(tracked),
        }
    }

    /// Return true when the child process is still running.
    #[allow(dead_code)]
    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Return a snapshot of the captured stderr lines.
    #[allow(dead_code)]
    pub fn captured_stderr(&self) -> Vec<String> {
        self.stderr_lines
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Return a snapshot of the captured stdout lines.
    #[allow(dead_code)]
    pub fn captured_stdout(&self) -> Vec<String> {
        self.stdout_lines
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Stop the service and return every raw byte of both streams.
    ///
    /// The call stops the process, joins both reader threads, and then
    /// reads the buffers. A leak scan reads the bytes, not the lines: a
    /// lossy conversion can hide a raw key byte.
    ///
    /// The stop comes first for a reason. The write ends of the two pipes
    /// belong to the process. They close when it exits, and only then does
    /// a reader thread reach the end of its stream. A snapshot before that
    /// point can miss the tail of the log, which turns a negative scan
    /// into a false green.
    #[allow(dead_code)]
    pub fn stop_and_collect(&mut self) -> ServiceCapture {
        let Some(status) = self.stop_with_status(SERVICE_STOP_BOUND) else {
            panic!(
                "the service must exit on SIGTERM within {SERVICE_STOP_BOUND:?}; \
                 a killed service writes no tail, and a scan of that log is a \
                 false green"
            );
        };
        if let Some(handle) = self.stdout_reader.take() {
            join_reader(handle, "service stdout");
        }
        if let Some(handle) = self.stderr_reader.take() {
            join_reader(handle, "service stderr");
        }
        ServiceCapture {
            stdout: self
                .stdout_bytes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            stderr: self
                .stderr_bytes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            status,
            stdout_read_error: self
                .stdout_read_error
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone(),
            stderr_read_error: self
                .stderr_read_error
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .clone(),
        }
    }

    /// Stop the process and reap it.
    ///
    /// The call sends SIGTERM for a clean shutdown and waits `bound` for
    /// the exit. It then sends SIGKILL. A process that already exited
    /// keeps its state. The check before the signal avoids a signal to a
    /// reused identifier.
    ///
    /// The reap after SIGKILL carries its own bound. A child that stays
    /// after that bound sets the `unreaped` flag, and every later stop
    /// returns at once. A stalled reap therefore holds no test.
    ///
    /// Returns the status when the process exited by itself.
    /// `None` means that SIGKILL ended it or the reap failed.
    ///
    /// The first stop writes the stop line of the fixture log.
    fn stop_with_status(&mut self, bound: std::time::Duration) -> Option<std::process::ExitStatus> {
        if self.unreaped {
            return None;
        }
        let (status, end) = self.stop_child(bound);
        if let Some(tracked) = self.tracked.take() {
            tracked.log_stop(end);
        }
        status
    }

    /// Stop the process and reap it, as [`Self::stop_with_status`] says.
    ///
    /// The answer also holds the end that the stop observed.
    fn stop_child(
        &mut self,
        bound: std::time::Duration,
    ) -> (Option<std::process::ExitStatus>, fixture_log::End) {
        match self.child.try_wait() {
            // already exited
            Ok(Some(status)) => return (Some(status), fixture_log::End::of(status)),
            // cannot determine state
            Err(_) => return (None, fixture_log::End::Unobserved),
            // still running, continue to signal
            Ok(None) => {}
        }

        let pid = self.child.id() as i32;
        // SAFETY: the identifier belongs to the child of this process. The
        // check above showed that the child did not exit yet. No other
        // code reaps this child.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        if let Some(status) = self.wait(bound) {
            return (Some(status), fixture_log::End::of(status));
        }
        // SIGKILL as a fallback. The reap carries its own bound.
        let _ = self.child.kill();
        match self.wait(SERVICE_KILL_REAP_BOUND) {
            Some(status) => (None, fixture_log::End::of(status)),
            None => {
                self.unreaped = true;
                (None, fixture_log::End::Unobserved)
            }
        }
    }

    /// Wait for one line of the service log.
    ///
    /// The check reads both streams. The log sink of the service writes
    /// every line on stderr; stdout stays empty.
    ///
    /// Returns the first line that holds the text, or `None` at the
    /// bound. The reader threads buffer the lines, and they can lag
    /// the exit of the process, so the check polls.
    #[allow(dead_code)]
    pub fn wait_for_log_line(&self, needle: &str, bound: std::time::Duration) -> Option<String> {
        let deadline = std::time::Instant::now() + bound;
        loop {
            if let Some(line) = self
                .captured_stdout()
                .into_iter()
                .chain(self.captured_stderr())
                .find(|line| line.contains(needle))
            {
                return Some(line);
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    /// Return the child process ID.
    #[allow(dead_code)]
    pub fn pid(&self) -> i32 {
        self.child.id() as i32
    }

    /// Wait for the child to exit within the given timeout.
    ///
    /// Returns `Some(status)` when the child exits, or `None` on timeout.
    #[allow(dead_code)]
    pub fn wait(&mut self, timeout: std::time::Duration) -> Option<std::process::ExitStatus> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(_) => return None,
            }
        }
    }
}

impl Drop for ServiceProcess {
    fn drop(&mut self) {
        let _ = self.stop_with_status(SERVICE_DROP_BOUND);
    }
}

/// Resolve the headscale test binary path.
///
/// The lookup reads `HEADSCALE_PATH` first. It then falls back to
/// `$HOME/.cache/looptier-test/net-env/headscale`.
///
/// The function panics when the binary is absent. Every test host
/// carries the fixture, so an absent binary is a broken host. A skip
/// would hide the overlay tests and turn a broken host into a green
/// run.
#[allow(dead_code)]
pub fn headscale_bin() -> std::path::PathBuf {
    let mut checked: Vec<String> = Vec::new();
    if let Ok(p) = std::env::var("HEADSCALE_PATH") {
        let path = std::path::PathBuf::from(p);
        if path.exists() {
            return path;
        }
        checked.push(format!("HEADSCALE_PATH={}", path.display()));
    }
    if let Ok(home) = std::env::var("HOME") {
        let path = std::path::PathBuf::from(home)
            .join(".cache")
            .join("looptier-test")
            .join("net-env")
            .join("headscale");
        if path.exists() {
            return path;
        }
        checked.push(path.display().to_string());
    }
    panic!(
        "the headscale test fixture is absent. The tests need headscale \
         v0.29.3. Set HEADSCALE_PATH to the binary, or install it at \
         $HOME/.cache/looptier-test/net-env/headscale. Checked: {}",
        checked.join(", ")
    );
}

/// One IPv4 address of a host interface.
#[allow(dead_code)]
pub struct HostAddress {
    /// The interface name, for example "eth0".
    pub name: String,
    /// The IPv4 address in dotted form.
    pub address: String,
}

/// Enumerate the IPv4 addresses of the host interfaces.
///
/// The list comes from the operating system interface table, not from
/// the service under test. A test uses it to require that a shown
/// address and a shown interface name belong to a real host interface.
#[allow(dead_code)]
pub fn host_ipv4_addresses() -> Vec<HostAddress> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs writes one owned list head into `head` on
    // success. The list stays valid until freeifaddrs below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: the cursor points to a list node of the list that
        // getifaddrs returned.
        let node = unsafe { &*cursor };
        if !node.ifa_addr.is_null() {
            // SAFETY: ifa_addr points to a sockaddr. The read is
            // unaligned because the node buffer has sockaddr alignment.
            let family = unsafe { std::ptr::read_unaligned(node.ifa_addr) }.sa_family;
            if i32::from(family) == libc::AF_INET {
                // SAFETY: the AF_INET family tag says the sockaddr is a
                // sockaddr_in. The read is unaligned for the same reason.
                let sin =
                    unsafe { std::ptr::read_unaligned(node.ifa_addr as *const libc::sockaddr_in) };
                let address = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                // SAFETY: ifa_name points to a NUL-terminated C string.
                let name = unsafe { std::ffi::CStr::from_ptr(node.ifa_name) }
                    .to_string_lossy()
                    .into_owned();
                out.push(HostAddress {
                    name,
                    address: address.to_string(),
                });
            }
        }
        cursor = node.ifa_next;
    }
    // SAFETY: the head came from getifaddrs and is freed exactly once.
    unsafe { libc::freeifaddrs(head) };
    out
}

/// Read one labeled line from a detail view such as `network show` or
/// `network local`.
///
/// Returns `None` when the view holds no line with that label. A view
/// prints a field only when the value exists, so an absent line means
/// an absent field.
#[allow(dead_code)]
pub fn detail_field(stdout: &str, label: &str) -> Option<String> {
    let prefix = format!("{label}: ");
    stdout
        .lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .map(|value| value.trim().to_string())
}

/// The network name of the local path in the list of `point paths`.
#[allow(dead_code)]
pub const LOCAL_NETWORK: &str = "local";

/// Report whether one path list holds a row of the local network.
///
/// The Service writes a local row for a Point of its discovery cache
/// alone. A row of that kind therefore proves a live local discovery.
/// The first word of a row is the network name. A star can lead the
/// row, and the test reads the list under the C locale.
#[allow(dead_code)]
pub fn holds_local_row(paths_out: &str) -> bool {
    paths_out
        .lines()
        .filter_map(|line| line.trim_start_matches('*').split_whitespace().next())
        .any(|network| network == LOCAL_NETWORK)
}

// ---------------------------------------------------------------------------
// A silent Service
// ---------------------------------------------------------------------------

/// A socket at the place of the Service that accepts each connection
/// and never answers.
///
/// [`SilentService::closing`] closes each connection at once instead.
/// [`SilentService::answering`] reads one request and writes one frame.
#[allow(dead_code)]
pub struct SilentService {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    path: std::path::PathBuf,
}

/// What the socket of a [`SilentService`] does with a connection.
#[derive(Clone)]
enum SilentMode {
    /// Hold the connection and send nothing.
    Hold,
    /// Close the connection at once.
    Close,
    /// Read one request of connection `n`, write the frame `n` of the
    /// list, and hold the connection. The last frame answers each later
    /// connection.
    Answer(Vec<Vec<u8>>),
    /// Answer as [`SilentMode::Answer`] once for each frame. Then remove
    /// the socket file and stop.
    AnswerThenGone(Vec<Vec<u8>>),
}

#[allow(dead_code)]
impl SilentService {
    /// Bind the socket of `data_dir` and accept on a thread of its own.
    pub fn listen(data_dir: &Path) -> Self {
        Self::start(data_dir, SilentMode::Hold)
    }

    /// Bind the socket of `data_dir` and close each connection at once.
    pub fn closing(data_dir: &Path) -> Self {
        Self::start(data_dir, SilentMode::Close)
    }

    /// Bind the socket of `data_dir`, read one request of each
    /// connection, and answer with the frame `frame`.
    pub fn answering(data_dir: &Path, frame: Vec<u8>) -> Self {
        Self::start(data_dir, SilentMode::Answer(vec![frame]))
    }

    /// Bind the socket of `data_dir` and read one request of each
    /// connection. Connection `n` gets the frame `n` of `frames`, in the
    /// order of the accepts. The last frame answers each later connection.
    pub fn answering_each(data_dir: &Path, frames: Vec<Vec<u8>>) -> Self {
        assert!(!frames.is_empty(), "one frame at least");
        Self::start(data_dir, SilentMode::Answer(frames))
    }

    /// Bind the socket of `data_dir` and answer connection `n` with the
    /// frame `n` of `frames`. After the last frame, remove the socket
    /// file and stop. A later connect then finds no Service.
    pub fn answering_then_gone(data_dir: &Path, frames: Vec<Vec<u8>>) -> Self {
        assert!(!frames.is_empty(), "one frame at least");
        Self::start(data_dir, SilentMode::AnswerThenGone(frames))
    }

    fn start(data_dir: &Path, mode: SilentMode) -> Self {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicBool, Ordering};
        let path = data_dir.join("lptr.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let socket = path.clone();
        let thread = std::thread::spawn(move || {
            let mut held = Vec::new();
            let mut accepted = 0usize;
            while !flag.load(Ordering::SeqCst) {
                let Ok((mut stream, _)) = listener.accept() else {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                    continue;
                };
                match &mode {
                    SilentMode::Hold => held.push(stream),
                    SilentMode::Close => drop(stream),
                    SilentMode::Answer(frames) | SilentMode::AnswerThenGone(frames) => {
                        let frame = &frames[accepted.min(frames.len() - 1)];
                        accepted += 1;
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                        let mut length = [0u8; 4];
                        if stream.read_exact(&mut length).is_ok() {
                            let mut request = vec![0u8; u32::from_be_bytes(length) as usize];
                            if stream.read_exact(&mut request).is_ok() {
                                let _ = stream.write_all(frame);
                            }
                        }
                        held.push(stream);
                        if matches!(mode, SilentMode::AnswerThenGone(_)) && accepted == frames.len()
                        {
                            let _ = std::fs::remove_file(&socket);
                            break;
                        }
                    }
                }
            }
            // The held connections stay open until the test drops the
            // fixture.
            while !flag.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            drop(held);
        });
        Self {
            stop,
            thread: Some(thread),
            path,
        }
    }
}

impl Drop for SilentService {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// A socket at the place of the Service with a full backlog.
///
/// The socket listens with a backlog of zero and never accepts. Held
/// connections fill the queue, so the next connect fails at once with
/// `EAGAIN`. That is a reachable Service that takes no connection.
///
/// The fixture works on Linux only. On macOS `unp_connect` refuses a
/// connect to a full queue with `ECONNREFUSED`, so the fill loop panics.
#[allow(dead_code)]
pub struct FullBacklogService {
    _listener: socket2::Socket,
    _held: Vec<socket2::Socket>,
    path: std::path::PathBuf,
}

#[allow(dead_code)]
impl FullBacklogService {
    /// Bind the socket of `data_dir` and fill its backlog.
    pub fn listen(data_dir: &Path) -> Self {
        use socket2::{Domain, SockAddr, Socket, Type};
        let path = data_dir.join("lptr.sock");
        let address = SockAddr::unix(&path).unwrap();
        let listener = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        listener.bind(&address).unwrap();
        listener.listen(0).unwrap();
        let mut held = Vec::new();
        loop {
            assert!(held.len() < 256, "the backlog must fill");
            let socket = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
            socket.set_nonblocking(true).unwrap();
            match socket.connect(&address) {
                Ok(()) => held.push(socket),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("an unexpected connect error: {error}"),
            }
        }
        Self {
            _listener: listener,
            _held: held,
            path,
        }
    }
}

impl Drop for FullBacklogService {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Fake manager tools
// ---------------------------------------------------------------------------

/// Fake `systemctl`, `loginctl`, `journalctl`, `launchctl`, and `log`
/// scripts on a folder for `PATH`.
///
/// Each script appends its name and its arguments as one line to a
/// record file. It then answers as the builder set it. A manager script
/// joins its arguments with `|` and matches each complete list of the
/// manager table. Each argument and the count of arguments must match.
/// `show` permits two property sets: the active state of the foreground
/// check and the full set of the status read. With
/// [`FakeToolsBuilder::show_after_restart`], `restart lptr.service`
/// replaces the `show` answer. An argument list outside
/// the table fails with exit 2 and a stderr line, as the real tool
/// would. The `journalctl` script prints two JSON lines and
/// exits with the code of the builder. The `launchctl` script keeps the
/// loaded state of the agent in a file of the folder; see
/// [`FakeToolsBuilder::launchctl`]. The `log` script answers as
/// [`FakeLog`] says. A test puts the folder first on `PATH` and reads
/// [`FakeTools::records`].
#[allow(dead_code)]
pub struct FakeTools {
    dir: tempfile::TempDir,
    record: std::path::PathBuf,
}

/// The answers of the fake tools.
#[allow(dead_code)]
pub struct FakeToolsBuilder {
    /// The word of `is-system-running`; `None` writes no `systemctl`.
    state: Option<String>,
    /// The output of `show`.
    show: String,
    /// The output of `show` after `restart lptr.service`; `None` keeps
    /// `show`.
    restart_show: Option<String>,
    /// The answer of `show-user -p Linger`.
    linger: bool,
    /// The `systemctl` argument lists that fail, with the exit code and
    /// the stderr line of each.
    failing: Vec<(String, i32, String)>,
    /// The exit code of `journalctl`; `None` writes no `journalctl`.
    journalctl_exit: Option<i32>,
    /// The fake `launchctl`; `None` writes no `launchctl`.
    launchctl: Option<FakeLaunchctl>,
    /// The fake `log`; `None` writes no `log`.
    log: Option<FakeLog>,
    /// A file whose presence the fake `systemctl` records at each call.
    watched: Option<std::path::PathBuf>,
}

/// The answers of the fake `log` of macOS.
///
/// The script records its call as `log` and each argument in brackets,
/// such as `log [show] [--last] [1h]`. It reads the word after `--style`.
/// `show` prints the column header with `compact`, then `show_events`
/// events of [`fake_log_event`], then the trailing record with `ndjson`.
/// `stream` prints [`FAKE_LOG_FILTERING`] first, then the column header
/// with `compact`, then `stream_events` events. These lines follow the
/// output of `log` on macOS 26.6.1. With `stream_pause_ms` the script
/// waits that many milliseconds after each stream event. The script
/// records the index of each stream event before its print; see
/// [`FakeTools::stream_events_printed`].
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct FakeLog {
    /// The number of `show` events.
    pub show_events: u32,
    /// The exit code of `show`.
    pub show_exit: i32,
    /// The number of `stream` events.
    pub stream_events: u32,
    /// The exit code of `stream`.
    pub stream_exit: i32,
    /// The wait after each `stream` event, in milliseconds; 0 is no wait.
    pub stream_pause_ms: u64,
}

impl Default for FakeLog {
    fn default() -> Self {
        Self {
            show_events: 120,
            show_exit: 0,
            stream_events: 2,
            stream_exit: 0,
            stream_pause_ms: 0,
        }
    }
}

/// The column header of `log show` and `log stream` with `--style compact`.
#[allow(dead_code)]
pub const FAKE_LOG_COLUMNS: &str = "Timestamp               Ty Process[PID:TID]";

/// The first line of `log stream` on stdout, a text line in each style.
#[allow(dead_code)]
pub const FAKE_LOG_FILTERING: &str =
    r#"Filtering the log data using "subsystem == "dev.looptier.lptr"""#;

/// The event `index` of the fake `log`. `source` is `show` or `stream`.
/// With `json` the event is one JSON object, as `--style ndjson` gives.
#[allow(dead_code)]
pub fn fake_log_event(source: &str, index: u32, json: bool) -> String {
    if json {
        format!(r#"{{"eventMessage":"{source} line {index}","category":"lptr"}}"#)
    } else {
        format!(
            "2026-10-15 12:00:00.000 I  lptr[1:2] [dev.looptier.lptr:lptr] {source} line {index}"
        )
    }
}

/// The trailing record of `log show --style ndjson` after `count` events.
#[allow(dead_code)]
pub fn fake_log_finished(count: u32) -> String {
    format!(r#"{{"count":{count},"finished":1}}"#)
}

/// The answers of the fake `launchctl`.
#[allow(dead_code)]
struct FakeLaunchctl {
    /// True when the agent is loaded before the first call.
    loaded: bool,
    /// True when the loaded agent does not run before the first call.
    stopped: bool,
    /// True when `print` of a running agent gives
    /// [`fake_launchctl_print_killed`].
    killed: bool,
    /// The `program` path of the `print` output.
    program: std::path::PathBuf,
    /// The argument lists that fail, with the exit code and the stderr
    /// line of each.
    failing: Vec<(String, i32, String)>,
    /// The number of `print` calls that still find the agent after a
    /// `bootout`.
    linger: u32,
}

/// The label of the LaunchAgent.
#[allow(dead_code)]
pub const FAKE_LAUNCHD_LABEL: &str = "dev.looptier.lptr";

/// The `print` output of the fake `launchctl` for a loaded agent.
///
/// The layout follows a `launchctl print` sample of macOS 26.6.1: a tab
/// per level and nested blocks that repeat `state`. The agent runs with
/// pid 4242, and its last exit code is 1.
#[allow(dead_code)]
pub fn fake_launchctl_print(uid: u32, program: &Path) -> String {
    let program = program.display();
    format!(
        "gui/{uid}/{FAKE_LAUNCHD_LABEL} = {{\n\
         \tactive count = 1\n\
         \ttype = LaunchAgent\n\
         \tstate = running\n\
         \n\
         \tprogram = {program}\n\
         \targuments = {{\n\
         \t\t{program}\n\
         \t\tservice\n\
         \t\trun\n\
         \t}}\n\
         \n\
         \truns = 2\n\
         \tpid = 4242\n\
         \tlast exit code = 1\n\
         \n\
         \tresource coalition = {{\n\
         \t\tstate = active\n\
         \t}}\n\
         \n\
         \tjob state = running\n\
         }}"
    )
}

/// The `print` output of the fake `launchctl` for an agent after
/// `bootout`, while its process has not exited.
///
/// The fields follow the `print` of the LoopTier agent after a `bootout`
/// on macOS 26.6.1. launchd keeps the pid, and the state is `SIGTERMed`.
#[allow(dead_code)]
pub fn fake_launchctl_print_sigtermed(uid: u32, program: &Path) -> String {
    let program = program.display();
    format!(
        "gui/{uid}/{FAKE_LAUNCHD_LABEL} = {{\n\
         \tactive count = 1\n\
         \ttype = LaunchAgent\n\
         \tstate = SIGTERMed\n\
         \n\
         \tprogram = {program}\n\
         \texit timeout = 5\n\
         \truns = 1\n\
         \tpid = 4242\n\
         \tlast exit code = (never exited)\n\
         \n\
         \tresource coalition = {{\n\
         \t\tstate = active\n\
         \t}}\n\
         }}"
    )
}

/// The `print` output of the fake `launchctl` for a loaded agent that
/// does not run.
///
/// The layout follows the same sample. The agent has no pid, and its
/// last exit code is 0.
#[allow(dead_code)]
pub fn fake_launchctl_print_stopped(uid: u32, program: &Path) -> String {
    let program = program.display();
    format!(
        "gui/{uid}/{FAKE_LAUNCHD_LABEL} = {{\n\
         \tactive count = 0\n\
         \ttype = LaunchAgent\n\
         \tstate = not running\n\
         \n\
         \tprogram = {program}\n\
         \truns = 1\n\
         \tlast exit code = 0\n\
         \n\
         \tjetsam coalition = {{\n\
         \t\tstate = active\n\
         \t}}\n\
         }}"
    )
}

/// The `print` output of the fake `launchctl` after a SIGKILL of the
/// agent.
///
/// The text is a copy of a sample of macOS 26.6.1. launchd started the
/// agent again, so it runs with a new pid. Only the uid, the home folder,
/// the data folder, the program path, and the socket name are replaced.
/// The output holds `last terminating signal = Killed: 9` and no `last
/// exit code` line.
#[allow(dead_code)]
pub fn fake_launchctl_print_killed(uid: u32, program: &Path) -> String {
    let program = program.display();
    format!(
        "gui/{uid}/{FAKE_LAUNCHD_LABEL} = {{\n\
         \tactive count = 1\n\
         \tpath = /Users/tester/Library/LaunchAgents/{FAKE_LAUNCHD_LABEL}.plist\n\
         \ttype = LaunchAgent\n\
         \tstate = running\n\
         \n\
         \tprogram = {program}\n\
         \targuments = {{\n\
         \t\t{program}\n\
         \t\tservice\n\
         \t\trun\n\
         \t}}\n\
         \n\
         \tinherited environment = {{\n\
         \t\tSSH_AUTH_SOCK => /var/run/com.apple.launchd.AbCdEfGhIj/Listeners\n\
         \t}}\n\
         \n\
         \tdefault environment = {{\n\
         \t\tPATH => /usr/bin:/bin:/usr/sbin:/sbin\n\
         \t}}\n\
         \n\
         \tenvironment = {{\n\
         \t\tOSLogRateLimit => 64\n\
         \t\tLPTR_DATA_DIR => /Users/tester/lptr-data\n\
         \t\tXPC_SERVICE_NAME => {FAKE_LAUNCHD_LABEL}\n\
         \t}}\n\
         \n\
         \tdomain = gui/{uid} [100015]\n\
         \tasid = 100015\n\
         \tminimum runtime = 10\n\
         \texit timeout = 5\n\
         \truns = 3\n\
         \tpid = 20034\n\
         \timmediate reason = semaphore\n\
         \tforks = 0\n\
         \texecs = 1\n\
         \tinitialized = 1\n\
         \ttrampolined = 1\n\
         \tstarted suspended = 0\n\
         \tproxy started suspended = 0\n\
         \tchecked allocations = 0 (queried = 1)\n\
         \tchecked allocations reason = no host\n\
         \tchecked allocations flags = 0x0\n\
         \tlast terminating signal = Killed: 9\n\
         \n\
         \tsemaphores = {{\n\
         \t\tsuccessful exit => 0\n\
         \t}}\n\
         \n\
         \tresource coalition = {{\n\
         \t\tID = 178752\n\
         \t\ttype = resource\n\
         \t\tstate = active\n\
         \t\tactive count = 1\n\
         \t\tname = {FAKE_LAUNCHD_LABEL}\n\
         \t}}\n\
         \n\
         \tjetsam coalition = {{\n\
         \t\tID = 178753\n\
         \t\ttype = jetsam\n\
         \t\tstate = active\n\
         \t\tactive count = 1\n\
         \t\tname = {FAKE_LAUNCHD_LABEL}\n\
         \t}}\n\
         \n\
         \tspawn type = interactive (4)\n\
         \tjetsam priority = 40\n\
         \tjetsam memory limit (active) = (unlimited)\n\
         \tjetsam memory limit (inactive) = (unlimited)\n\
         \tjetsamproperties category = daemon\n\
         \tjetsam thread limit = 32\n\
         \tcpumon = default\n\
         \tjob state = running\n\
         \n\
         \tproperties = runatload | abandon process group | inferred program\n\
         }}"
    )
}

/// The two lines that the fake `journalctl` prints, as `-o json` would.
#[allow(dead_code)]
pub const FAKE_JOURNAL_LINES: [&str; 2] = [
    r#"{"PRIORITY":"6","MESSAGE":"service ready: abcdefghijkl port 11010"}"#,
    r#"{"PRIORITY":"4","MESSAGE":"inbound connection closed: refused"}"#,
];

/// The two `show` forms of the manager table, one property set each:
/// the foreground check and the status read.
const SHOW_FORMS: [&str; 2] = [
    "--user|show|-p|ActiveState|lptr.service",
    "--user|show|-p|LoadState,UnitFileState,ActiveState,SubState,MainPID,\
     NRestarts,ExecMainCode,ExecMainStatus,ExecStart|lptr.service",
];

#[allow(dead_code)]
impl FakeToolsBuilder {
    /// The state word of `systemctl --user is-system-running`.
    pub fn state(mut self, state: &str) -> Self {
        self.state = Some(state.to_string());
        self
    }

    /// Write no `systemctl` script.
    pub fn without_systemctl(mut self) -> Self {
        self.state = None;
        self
    }

    /// The property lines of `systemctl --user show`.
    pub fn show(mut self, properties: &str) -> Self {
        self.show = properties.to_string();
        self
    }

    /// The property lines of `show` after the first `restart
    /// lptr.service`. A new main process of the unit then shows.
    pub fn show_after_restart(mut self, properties: &str) -> Self {
        self.restart_show = Some(properties.to_string());
        self
    }

    /// The answer of `loginctl`: `--no-ask-password enable-linger`
    /// fails with the polkit refusal text and the readback prints
    /// `Linger=no` when `linger` is false. The script accepts the linger
    /// call only with `--no-ask-password` first, as the one argument
    /// list of the table.
    pub fn linger(mut self, linger: bool) -> Self {
        self.linger = linger;
        self
    }

    /// The `systemctl` call with this complete argument list, such as
    /// `--user enable --now lptr.service`, writes `stderr` and exits
    /// with `code`. The arguments are the words of `args`.
    pub fn fail(mut self, args: &str, code: i32, stderr: &str) -> Self {
        self.failing
            .push((args.to_string(), code, stderr.to_string()));
        self
    }

    /// The exit code of `journalctl`.
    pub fn journalctl_exit(mut self, code: i32) -> Self {
        self.journalctl_exit = Some(code);
        self
    }

    /// Write no `journalctl` script.
    pub fn without_journalctl(mut self) -> Self {
        self.journalctl_exit = None;
        self
    }

    /// Write a `launchctl` script for the agent `dev.looptier.lptr` of
    /// the caller. `loaded` is the state before the first call.
    /// `program` is the program path of the `print` output.
    ///
    /// The script keeps the state in a file. The file holds `running` or
    /// `stopped` while the agent is loaded. It is absent while the agent
    /// is not loaded. `print` of the service target exits 0 when the
    /// agent is loaded, else 113. It prints [`fake_launchctl_print`] for
    /// a running agent and
    /// [`fake_launchctl_print_stopped`] for a stopped agent. `bootstrap`
    /// of `gui/<uid>` loads the agent and runs it. It fails with 5 when
    /// the agent is loaded or when its plist path is not a file.
    /// `bootout` unloads it and fails with 3 when it is not loaded.
    /// `kickstart -k` and `kickstart` run a loaded agent and fail with
    /// 113 when it is not loaded. `enable` and `disable` exit 0. Any
    /// other list fails with exit 2.
    pub fn launchctl(mut self, loaded: bool, program: &Path) -> Self {
        self.launchctl = Some(FakeLaunchctl {
            loaded,
            stopped: false,
            killed: false,
            program: program.to_path_buf(),
            failing: Vec::new(),
            linger: 0,
        });
        self
    }

    /// After each `bootout`, the next `prints` calls of `print` still find
    /// the agent, as launchd does until the process exits. They print
    /// [`fake_launchctl_print_sigtermed`]. The call after them fails with
    /// 113 and unloads the agent. Until then `bootstrap` fails with 5,
    /// and `bootout` and `kickstart` exit 0 with no change. Call
    /// [`Self::launchctl`] first.
    pub fn launchctl_bootout_linger(mut self, prints: u32) -> Self {
        if let Some(fake) = self.launchctl.as_mut() {
            fake.linger = prints;
        }
        self
    }

    /// The loaded agent of [`Self::launchctl`] does not run before the
    /// first call. Call [`Self::launchctl`] with `loaded` true first.
    pub fn launchctl_stopped(mut self) -> Self {
        if let Some(fake) = self.launchctl.as_mut() {
            fake.stopped = true;
        }
        self
    }

    /// `print` of a running agent gives [`fake_launchctl_print_killed`],
    /// the output after a SIGKILL. Call [`Self::launchctl`] first.
    pub fn launchctl_killed(mut self) -> Self {
        if let Some(fake) = self.launchctl.as_mut() {
            fake.killed = true;
        }
        self
    }

    /// The `launchctl` call with this complete argument list writes
    /// `stderr` and exits with `code`. Call [`Self::launchctl`] first.
    pub fn launchctl_fail(mut self, args: &str, code: i32, stderr: &str) -> Self {
        if let Some(fake) = self.launchctl.as_mut() {
            fake.failing
                .push((args.to_string(), code, stderr.to_string()));
        }
        self
    }

    /// Write a fake `log` that answers as `fake` says.
    pub fn log_tool(mut self, fake: FakeLog) -> Self {
        self.log = Some(fake);
        self
    }

    /// Let the fake `systemctl` record whether `path` exists at each call.
    ///
    /// Each call adds one line `<arguments> : present` or `<arguments> :
    /// absent` to a file of its own; see [`FakeTools::presence`].
    pub fn watch_file(mut self, path: &Path) -> Self {
        self.watched = Some(path.to_path_buf());
        self
    }

    /// Write the scripts.
    pub fn write(self) -> FakeTools {
        let dir = tempfile::TempDir::new().expect("a folder for the fake tools");
        let record = dir.path().join("records.log");
        let record_text = record.display();
        if let Some(state) = &self.state {
            let state_exit = if state == "running" { 0 } else { 1 };
            let show = show_path(dir.path());
            std::fs::write(&show, format!("{}\n", self.show)).expect("write the show answer");
            let after = show_path(dir.path()).with_extension("after");
            if let Some(text) = &self.restart_show {
                std::fs::write(&after, format!("{text}\n")).expect("write the second answer");
            }
            let failing: String = self
                .failing
                .iter()
                .map(|(args, code, stderr)| {
                    let stderr = stderr.replace('\'', "'\\''");
                    let args = args.split_whitespace().collect::<Vec<_>>().join("|");
                    format!("\"{args}\") printf '%s\\n' '{stderr}' >&2; exit {code} ;;\n")
                })
                .collect();
            let watch = match &self.watched {
                Some(path) => format!(
                    "if [ -e '{}' ]; then echo \"$* : present\"; else echo \"$* : absent\"; fi >> '{}'\n",
                    path.display(),
                    presence_path(dir.path()).display()
                ),
                None => String::new(),
            };
            write_script(
                &dir.path().join("systemctl"),
                &format!(
                    "#!/bin/sh\n\
                     echo \"systemctl $*\" >> '{record_text}'\n\
                     {watch}\
                     holder_word() {{ if [ -e '{holder_active}' ]; then cat '{holder_active}'; else echo inactive; fi; }}\n\
                     socket_word() {{ if [ -e '{socket_active}' ]; then cat '{socket_active}'; else echo inactive; fi; }}\n\
                     refuse() {{ echo 'Job for lptr-holder.socket failed: its service is active.' >&2; exit 1; }}\n\
                     holder_running() {{ word=$(holder_word); [ \"$word\" != inactive ] && [ \"$word\" != failed ]; }}\n\
                     IFS='|'\n\
                     case \"$*\" in\n\
                     {failing}\
                     \"--user|is-system-running\") echo '{state}'; exit {state_exit} ;;\n\
                     \"--user|is-active|lptr-holder.service\") word=inactive; \
                     if [ -e '{holder_active}' ]; then word=$(cat '{holder_active}'); fi; \
                     echo \"$word\"; [ \"$word\" = active ] && exit 0; exit 3 ;;\n\
                     \"--user|is-active|lptr-holder.socket\") word=inactive; \
                     if [ -e '{socket_active}' ]; then word=$(cat '{socket_active}'); fi; \
                     echo \"$word\"; [ \"$word\" = active ] && exit 0; exit 3 ;;\n\
                     \"{show_active}\"|\"{show_status}\") cat '{show}'; exit 0 ;;\n\
                     \"--user|restart|lptr.service\") \
                     if [ -e '{after}' ]; then mv '{after}' '{show}'; fi; exit 0 ;;\n\
                     \"--user|stop|lptr-holder.service\") printf inactive > '{holder_active}'; exit 0 ;;\n\
                     \"--user|stop|lptr-holder.socket\") printf inactive > '{socket_active}'; exit 0 ;;\n\
                     \"--user|enable|--now|lptr-holder.socket\"|\"--user|start|lptr-holder.socket\") \
                     if holder_running && [ \"$(socket_word)\" != active ]; then refuse; fi; \
                     printf active > '{socket_active}'; exit 0 ;;\n\
                     \"--user|restart|lptr-holder.socket\") \
                     if holder_running; then refuse; fi; \
                     printf active > '{socket_active}'; exit 0 ;;\n\
                     \"--user|daemon-reload\"|\
                     \"--user|enable|--now|lptr.service\"|\
                     \"--user|enable|lptr.service\"|\
                     \"--user|stop|lptr.service\"|\
                     \"--user|disable|--now|lptr.service|lptr-holder.socket\"|\
                     \"--user|disable|--now|lptr.service\") exit 0 ;;\n\
                     *) echo \"fake systemctl: unknown arguments: $*\" >&2; exit 2 ;;\n\
                     esac\n",
                    show_active = SHOW_FORMS[0],
                    show_status = SHOW_FORMS[1],
                    show = show.display(),
                    after = after.display(),
                    holder_active = holder_active_path(dir.path()).display(),
                    socket_active = holder_socket_active_path(dir.path()).display(),
                ),
            );
        }
        let linger_answer = if self.linger {
            "exit 0"
        } else {
            "echo 'Could not enable linger: Interactive authentication required.' >&2; exit 1"
        };
        let linger_word = if self.linger { "yes" } else { "no" };
        write_script(
            &dir.path().join("loginctl"),
            &format!(
                "#!/bin/sh\n\
                 echo \"loginctl $*\" >> '{record_text}'\n\
                 uid=$(id -u)\n\
                 IFS='|'\n\
                 case \"$*\" in\n\
                 \"--no-ask-password|enable-linger\") {linger_answer} ;;\n\
                 \"show-user|$uid|-p|Linger\") echo 'Linger={linger_word}'; exit 0 ;;\n\
                 *) echo \"fake loginctl: unknown arguments: $*\" >&2; exit 2 ;;\n\
                 esac\n"
            ),
        );
        if let Some(code) = self.journalctl_exit {
            let lines = FAKE_JOURNAL_LINES
                .iter()
                .map(|line| format!("'{line}'"))
                .collect::<Vec<_>>()
                .join(" ");
            write_script(
                &dir.path().join("journalctl"),
                &format!(
                    "#!/bin/sh\n\
                     echo \"journalctl $*\" >> '{record_text}'\n\
                     printf '%s\\n' {lines}\n\
                     exit {code}\n"
                ),
            );
        }
        if let Some(fake) = &self.launchctl {
            write_launchctl(dir.path(), &record, fake);
        }
        if let Some(fake) = &self.log {
            write_log(dir.path(), &record, fake);
        }
        FakeTools { dir, record }
    }
}

/// The file of the `show` answer of the fake `systemctl` in `dir`.
fn show_path(dir: &Path) -> std::path::PathBuf {
    dir.join("show")
}

/// The file of the presence records of [`FakeToolsBuilder::watch_file`].
fn presence_path(dir: &Path) -> std::path::PathBuf {
    dir.join("presence.log")
}

/// The state file of the fake `systemctl` in `dir`: it holds the answer
/// word of `is-active lptr-holder.service`.
fn holder_active_path(dir: &Path) -> std::path::PathBuf {
    dir.join("holder-active")
}

/// The state file of the fake `systemctl`. It holds the answer word of
/// `is-active lptr-holder.socket`.
fn holder_socket_active_path(dir: &Path) -> std::path::PathBuf {
    dir.join("holder-socket-active")
}

/// The state file of the fake `launchctl` in `dir`. It exists while the
/// agent is loaded and holds `running` or `stopped`.
fn launchctl_state(dir: &Path) -> std::path::PathBuf {
    dir.join("launchd-loaded")
}

/// The counter file of the fake `launchctl` in `dir`. It holds the
/// number of `print` calls that still find the agent after a `bootout`.
fn launchctl_linger(dir: &Path) -> std::path::PathBuf {
    dir.join("launchd-linger")
}

/// Write the fake `launchctl` of [`FakeToolsBuilder::launchctl`].
fn write_launchctl(dir: &Path, record: &Path, fake: &FakeLaunchctl) {
    let state = launchctl_state(dir);
    if fake.loaded {
        let word = if fake.stopped { "stopped" } else { "running" };
        std::fs::write(&state, word).expect("write the loaded state");
    }
    // SAFETY: `getuid` reads one value of the process and never fails.
    let uid = unsafe { libc::getuid() };
    let print = if fake.killed {
        fake_launchctl_print_killed(uid, &fake.program)
    } else {
        fake_launchctl_print(uid, &fake.program)
    };
    let print = print.replace('\'', "'\\''");
    let print_stopped = fake_launchctl_print_stopped(uid, &fake.program).replace('\'', "'\\''");
    let print_sigtermed = fake_launchctl_print_sigtermed(uid, &fake.program).replace('\'', "'\\''");
    let failing: String = fake
        .failing
        .iter()
        .map(|(args, code, stderr)| {
            let stderr = stderr.replace('\'', "'\\''");
            let args = args.split_whitespace().collect::<Vec<_>>().join("|");
            format!("\"{args}\") printf '%s\\n' '{stderr}' >&2; exit {code} ;;\n")
        })
        .collect();
    write_script(
        &dir.join("launchctl"),
        &format!(
            "#!/bin/sh\n\
             echo \"launchctl $*\" >> '{record}'\n\
             state='{state}'\n\
             linger='{linger_file}'\n\
             service='gui/{uid}/{FAKE_LAUNCHD_LABEL}'\n\
             IFS='|'\n\
             case \"$*\" in\n\
             {failing}\
             \"print|$service\")\n\
             \x20 if [ \"$(cat \"$state\" 2>/dev/null)\" = sigtermed ]; then\n\
             \x20   left=$(cat \"$linger\")\n\
             \x20   if [ \"$left\" -gt 0 ]; then echo $((left - 1)) > \"$linger\"; printf '%s\\n' '{print_sigtermed}'; exit 0; fi\n\
             \x20   rm -f \"$state\" \"$linger\"\n\
             \x20 fi\n\
             \x20 if [ \"$(cat \"$state\" 2>/dev/null)\" = stopped ]; then printf '%s\\n' '{print_stopped}'; exit 0; fi\n\
             \x20 if [ -e \"$state\" ]; then printf '%s\\n' '{print}'; exit 0; fi\n\
             \x20 echo \"Could not find service in domain for user gui: {uid}\" >&2; exit 113 ;;\n\
             \"bootstrap|gui/{uid}|\"*)\n\
             \x20 if [ -e \"$state\" ]; then echo 'fake launchctl: the agent is loaded' >&2; exit 5; fi\n\
             \x20 if [ ! -f \"$3\" ]; then echo 'fake launchctl: the plist is not a file' >&2; exit 5; fi\n\
             \x20 echo running > \"$state\"; exit 0 ;;\n\
             \"bootout|$service\")\n\
             \x20 if [ \"$(cat \"$state\" 2>/dev/null)\" = sigtermed ]; then exit 0; fi\n\
             \x20 if [ -e \"$state\" ] && [ {linger} -gt 0 ]; then echo sigtermed > \"$state\"; echo {linger} > \"$linger\"; exit 0; fi\n\
             \x20 if [ -e \"$state\" ]; then rm -f \"$state\"; exit 0; fi\n\
             \x20 echo 'fake launchctl: the agent is not loaded' >&2; exit 3 ;;\n\
             \"kickstart|-k|$service\"|\"kickstart|$service\")\n\
             \x20 if [ \"$(cat \"$state\" 2>/dev/null)\" = sigtermed ]; then exit 0; fi\n\
             \x20 if [ -e \"$state\" ]; then echo running > \"$state\"; exit 0; fi\n\
             \x20 echo 'fake launchctl: the agent is not loaded' >&2; exit 113 ;;\n\
             \"enable|$service\"|\"disable|$service\") exit 0 ;;\n\
             *) echo \"fake launchctl: unknown arguments: $*\" >&2; exit 2 ;;\n\
             esac\n",
            record = record.display(),
            state = state.display(),
            linger_file = launchctl_linger(dir).display(),
            linger = fake.linger,
        ),
    );
}

/// The file of the fake `log` in `dir`. It holds the index of each
/// stream event that the script printed, one line each.
fn log_stream_printed(dir: &Path) -> std::path::PathBuf {
    dir.join("log-stream-printed")
}

/// Write the fake `log` of [`FakeToolsBuilder::log_tool`].
fn write_log(dir: &Path, record: &Path, fake: &FakeLog) {
    let pause = if fake.stream_pause_ms > 0 {
        format!("sleep {}; ", fake.stream_pause_ms as f64 / 1000.0)
    } else {
        String::new()
    };
    write_script(
        &dir.join("log"),
        &format!(
            "#!/bin/sh\n\
             {{ printf 'log'; printf ' [%s]' \"$@\"; printf '\\n'; }} >> '{record}'\n\
             style=compact\n\
             prev=\n\
             for arg in \"$@\"; do\n\
             \x20 if [ \"$prev\" = --style ]; then style=$arg; fi\n\
             \x20 prev=$arg\n\
             done\n\
             event() {{\n\
             \x20 if [ \"$style\" = ndjson ]; then\n\
             \x20   printf '{{\"eventMessage\":\"%s line %d\",\"category\":\"lptr\"}}\\n' \"$1\" \"$2\"\n\
             \x20 else\n\
             \x20   printf '2026-10-15 12:00:00.000 I  lptr[1:2] [dev.looptier.lptr:lptr] %s line %d\\n' \"$1\" \"$2\"\n\
             \x20 fi\n\
             }}\n\
             case \"$1\" in\n\
             show)\n\
             \x20 if [ \"$style\" = compact ]; then printf '%s\\n' '{columns}'; fi\n\
             \x20 i=1\n\
             \x20 while [ $i -le {show_events} ]; do event show $i; i=$((i + 1)); done\n\
             \x20 if [ \"$style\" = ndjson ]; then printf '{{\"count\":%d,\"finished\":1}}\\n' {show_events}; fi\n\
             \x20 exit {show_exit} ;;\n\
             stream)\n\
             \x20 printf '%s\\n' '{filtering}'\n\
             \x20 if [ \"$style\" = compact ]; then printf '%s\\n' '{columns}'; fi\n\
             \x20 i=1\n\
             \x20 while [ $i -le {stream_events} ]; do echo $i >> '{printed}'; event stream $i; {pause}i=$((i + 1)); done\n\
             \x20 exit {stream_exit} ;;\n\
             *) echo \"fake log: unknown arguments: $*\" >&2; exit 64 ;;\n\
             esac\n",
            record = record.display(),
            printed = log_stream_printed(dir).display(),
            columns = FAKE_LOG_COLUMNS,
            filtering = FAKE_LOG_FILTERING,
            show_events = fake.show_events,
            show_exit = fake.show_exit,
            stream_events = fake.stream_events,
            stream_exit = fake.stream_exit,
        ),
    );
}

/// Write one executable script.
fn write_script(path: &Path, text: &str) {
    std::fs::write(path, text).expect("write the fake tool");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
        .expect("mark the fake tool executable");
}

#[allow(dead_code)]
impl FakeTools {
    /// A builder with a running manager, an active unit, and linger on.
    pub fn builder() -> FakeToolsBuilder {
        FakeToolsBuilder {
            state: Some("running".to_string()),
            show: "LoadState=loaded\nUnitFileState=enabled\nActiveState=active\n\
                   SubState=running\nMainPID=4242\nNRestarts=0\nExecMainCode=0\n\
                   ExecMainStatus=0\n"
                .to_string(),
            restart_show: None,
            linger: true,
            failing: Vec::new(),
            journalctl_exit: Some(0),
            launchctl: None,
            log: None,
            watched: None,
        }
    }

    /// Set the answer word of the fake `systemctl --user is-active
    /// lptr-holder.service`, such as `active`, `activating`, or `failed`.
    ///
    /// The answer starts as `inactive`. The fake exits 0 for `active`
    /// alone, as the real tool does, and 3 for every other word.
    ///
    /// The fake keeps the states as systemd does. A stop of a holder unit
    /// makes it `inactive`. A start of the socket unit makes it `active`.
    /// The product reads each word but `inactive` and `failed` as active.
    /// While the service reads such a word, the fake refuses each restart
    /// of the socket unit. It also refuses a start of an inactive socket
    /// unit. It then exits 1, as systemd refuses such a start.
    pub fn set_holder_active(&self, word: &str) {
        std::fs::write(holder_active_path(self.dir.path()), word)
            .expect("the state file of the holder service");
    }

    /// Set the answer word of the fake `systemctl --user is-active
    /// lptr-holder.socket`. The answer starts as `inactive`.
    pub fn set_holder_socket_active(&self, word: &str) {
        std::fs::write(holder_socket_active_path(self.dir.path()), word)
            .expect("the state file of the holder socket");
    }

    /// The presence records of [`FakeToolsBuilder::watch_file`], one line
    /// per `systemctl` call.
    pub fn presence(&self) -> Vec<String> {
        std::fs::read_to_string(presence_path(self.dir.path()))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// True while the fake `launchctl` holds the agent as loaded.
    pub fn launchd_loaded(&self) -> bool {
        launchctl_state(self.dir.path()).exists()
    }

    /// True while the fake `launchctl` holds the agent as loaded and
    /// running.
    pub fn launchd_running(&self) -> bool {
        std::fs::read_to_string(launchctl_state(self.dir.path()))
            .is_ok_and(|word| word.trim() == "running")
    }

    /// The folder of the scripts.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// A `PATH` value with the script folder first.
    ///
    /// With `only` the value holds the script folder alone, so that no
    /// real tool is found.
    pub fn path_env(&self, only: bool) -> String {
        let dir = self.dir.path().display();
        if only {
            return dir.to_string();
        }
        match std::env::var("PATH") {
            Ok(path) if !path.is_empty() => format!("{dir}:{path}"),
            _ => dir.to_string(),
        }
    }

    /// The recorded calls, one line each: `<tool> <arguments>`.
    pub fn records(&self) -> Vec<String> {
        std::fs::read_to_string(&self.record)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// The number of stream events that the fake `log` printed.
    pub fn stream_events_printed(&self) -> usize {
        std::fs::read_to_string(log_stream_printed(self.dir.path()))
            .unwrap_or_default()
            .lines()
            .count()
    }
}
