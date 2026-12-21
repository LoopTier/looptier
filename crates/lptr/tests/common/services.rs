//! Services inside the test process, for the command-line cases.
//!
//! One case starts one Target and one or more Controllers. Each
//! service runs inside the test process and carries its own data
//! directory. The Target listens on the loopback address, and every
//! service binds its own IPC socket. The real `lptr` binary then talks
//! to the service of one data directory.
//!
//! The trust store and the discovery cache of each service hold seeded
//! values. No DNS-SD daemon takes part, so these cases run in the
//! normal suite.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use lptr_daemon::{Daemon, TrustLinkGate, TrustPeerLookup, ipc_server};
use lptr_identity::{DeviceId, SpkiDer};
use lptr_secure::session::Session;
use lptr_secure::{LinkGate, ServerConfigs, SessionMode, TrustLookup};
use lptr_transport::DiscoveredPoint;
use lptr_trust::store::{ControlGrant, ControlLink, PeerRecord};
use tokio::net::TcpListener;

/// The bound on one command-line call of these cases.
#[allow(dead_code)]
pub const CLI_BOUND: Duration = Duration::from_secs(60);

/// The bound on one wait of these cases.
#[allow(dead_code)]
pub const WAIT_BOUND: Duration = Duration::from_secs(30);

/// One running service with its data directory.
#[allow(dead_code)]
pub struct Service {
    /// The daemon state of the service.
    daemon: Arc<Daemon>,
    /// The loopback port of the channel listener, when it listens.
    port: u16,
    /// The accept task of the channel listener.
    accept: Option<tokio::task::JoinHandle<()>>,
    /// The accept task of the IPC socket.
    ipc: Option<tokio::task::JoinHandle<()>>,
    /// The data directory. The service ends when it drops.
    dir: tempfile::TempDir,
    /// The fixture log record of the loopback listener, while it runs.
    listener: Option<super::fixture_log::Tracked>,
}

#[allow(dead_code)]
impl Service {
    /// Start a service with a fresh identity in a fresh directory.
    pub fn start() -> Self {
        let dir = tempfile::TempDir::new().expect("the data directory must exist");
        ipc_server::ensure_dir_permissions(dir.path())
            .expect("the data directory permissions must apply");
        let daemon =
            Arc::new(Daemon::start(dir.path().to_path_buf()).expect("the service must start"));
        Self {
            daemon,
            port: 0,
            accept: None,
            ipc: None,
            dir,
            listener: None,
        }
    }

    /// Start a service whose watches hold at most `events` events each.
    ///
    /// A case then reaches the lag end of a watch with few changes.
    pub fn start_with_watch_queue(events: usize) -> Self {
        let dir = tempfile::TempDir::new().expect("the data directory must exist");
        ipc_server::ensure_dir_permissions(dir.path())
            .expect("the data directory permissions must apply");
        let daemon = Arc::new(
            Daemon::start_with_watch_queue(dir.path().to_path_buf(), events)
                .expect("the service must start"),
        );
        Self {
            daemon,
            port: 0,
            accept: None,
            ipc: None,
            dir,
            listener: None,
        }
    }

    /// The data directory of the service.
    pub fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// The daemon state of the service.
    pub fn daemon(&self) -> &Arc<Daemon> {
        &self.daemon
    }

    /// The Device of the service.
    pub fn device_id(&self) -> DeviceId {
        self.daemon.identity().device_id().clone()
    }

    /// The short Device ID of the service.
    pub fn short_id(&self) -> String {
        self.daemon.identity().device_id().short()
    }

    /// The loopback port of the channel listener, or 0 before
    /// [`Service::listen`].
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The public key of the service.
    fn spki(&self) -> SpkiDer {
        self.daemon.identity().public_key().clone()
    }

    /// The listener configurations of the service.
    fn configs(&self) -> Arc<ServerConfigs> {
        let gate: Arc<dyn LinkGate> =
            Arc::new(TrustLinkGate::new(Arc::clone(self.daemon.link_manager())));
        let trust: Arc<dyn TrustLookup> =
            Arc::new(TrustPeerLookup::new(Arc::clone(self.daemon.trust_store())));
        Arc::new(
            ServerConfigs::new(self.daemon.identity().signer(), trust, gate)
                .expect("the listener configurations must build"),
        )
    }

    /// Start the channel listener of the Target.
    ///
    /// A linked dial opens a Session. A link dial runs the responder of
    /// the link flow, as the Service binary does at a Local accept.
    pub async fn listen(&mut self) {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("the loopback listener must bind");
        self.port = listener
            .local_addr()
            .expect("the listener must report its address")
            .port();
        // The listener lives in the test process. The fixture log names
        // it with the process of the test.
        let tracked =
            super::fixture_log::Tracked::found(i32::try_from(std::process::id()).unwrap_or(-1))
                .listen(format!("127.0.0.1:{}", self.port));
        tracked.log_start();
        self.listener = Some(tracked);
        let configs = self.configs();
        self.daemon
            .set_handshake_materials(self.port, Arc::clone(&configs));
        let daemon = Arc::clone(&self.daemon);
        self.accept = Some(tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let _ = stream.set_nodelay(true);
                let configs = Arc::clone(&configs);
                let daemon = Arc::clone(&daemon);
                tokio::spawn(async move {
                    let (stream, outcome) =
                        match lptr_secure::accept(stream, configs.as_ref()).await {
                            Ok(admitted) => admitted,
                            Err(error) => {
                                lptr_daemon::log_handshake_refusal(&error);
                                return;
                            }
                        };
                    match outcome.mode() {
                        SessionMode::Linked => {
                            let session = Session::new(
                                outcome.peer_device_id().clone(),
                                outcome.mode(),
                                false,
                            );
                            let _ = daemon.admit_session(stream, outcome, session).await;
                        }
                        // A Local accept records no route: discovery
                        // names that path.
                        SessionMode::LinkOnly => {
                            let _ = daemon.serve_link_only(stream, outcome, None).await;
                        }
                    }
                });
            }
        }));
    }

    /// Start the IPC socket of the service.
    pub fn serve_ipc(&mut self) {
        let listener = ipc_server::bind_ipc_socket(self.dir()).expect("the IPC socket must bind");
        // SAFETY: `getuid` reads the real user of this process. It takes
        // no argument and touches no memory.
        let uid = unsafe { libc::getuid() };
        let server = ipc_server::IpcServer::new(Arc::clone(&self.daemon), uid);
        self.ipc = Some(tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                server.handle_connection(stream).await;
            }
        }));
    }

    /// Stop the daemon of the service, and start a new daemon in the
    /// same data directory.
    ///
    /// The stop runs the stop steps of `service run`. The new daemon
    /// reads the saved files of the directory. A channel listener and an
    /// IPC socket that ran before the stop start again, on a new port.
    /// The call then starts the saved network profiles in the background,
    /// as `service run` does. The discovery cache starts empty.
    pub async fn restart(&mut self) {
        let listened = self.accept.is_some();
        let served = self.ipc.is_some();
        if let Some(task) = self.accept.take() {
            task.abort();
        }
        if let Some(tracked) = self.listener.take() {
            tracked.log_stop(super::fixture_log::End::InProcess);
        }
        if let Some(task) = self.ipc.take() {
            task.abort();
        }
        ipc_server::remove_socket(self.dir.path());
        self.daemon.shutdown(None).await;
        self.daemon = Arc::new(
            Daemon::start(self.dir.path().to_path_buf()).expect("the service must start again"),
        );
        self.port = 0;
        if listened {
            self.listen().await;
        }
        if served {
            self.serve_ipc();
        }
        let daemon = Arc::clone(&self.daemon);
        tokio::spawn(async move { daemon.rejoin_saved_profiles().await });
    }

    /// Write one record of a peer into the trust store.
    ///
    /// `grant` says that the peer controls this service. `link` says
    /// that this service controls the peer. `name` is the display name
    /// of the record.
    pub fn seed_record(&self, peer: &Service, grant: bool, link: bool, name: &str) {
        let record = PeerRecord {
            device_id: peer.device_id(),
            public_key_spki: peer.spki(),
            display_name: name.to_string(),
            linked_at: 1000,
            last_seen: 1000,
            control_grant: grant.then(|| ControlGrant {
                controller_id: peer.device_id(),
                granted_at: 1000,
                capabilities: Vec::new(),
            }),
            control_link: link.then_some(ControlLink { since: 1000 }),
        };
        self.daemon
            .trust_store()
            .lock()
            .expect("the trust store lock must hold")
            .insert(record)
            .expect("the record must be written");
    }

    /// Write the record and the loopback address of a peer process.
    ///
    /// The peer runs as its own `lptr service run` process. Its identity
    /// file names its Device, and `port` is its listener. This service
    /// controls the peer.
    pub fn seed_peer_process(&self, peer_dir: &Path, name: &str, port: u16) {
        let device_id = self.seed_peer_record(peer_dir, name);
        self.daemon
            .discovery_cache()
            .lock()
            .expect("the discovery cache lock must hold")
            .insert(DiscoveredPoint {
                device_id,
                addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                port,
                target_capable: true,
                seen_at: Instant::now(),
            });
    }

    /// Write the record of a peer process, and no address.
    ///
    /// The peer runs as its own `lptr service run` process. Its identity
    /// file names its Device. This service controls the peer. The call
    /// returns the Device of the peer.
    pub fn seed_peer_record(&self, peer_dir: &Path, name: &str) -> DeviceId {
        let (_, key) = super::seeded::identity_id(peer_dir);
        let spki = data_encoding::BASE64
            .decode(key.as_bytes())
            .expect("the public key must be base64");
        let device_id = DeviceId::from_spki(&spki);
        let record = PeerRecord {
            device_id: device_id.clone(),
            public_key_spki: SpkiDer::from(spki),
            display_name: name.to_string(),
            linked_at: 1000,
            last_seen: 1000,
            control_grant: None,
            control_link: Some(ControlLink { since: 1000 }),
        };
        let mut store = self
            .daemon
            .trust_store()
            .lock()
            .expect("the trust store lock must hold");
        if store.get(&device_id).is_none() {
            store.insert(record).expect("the record must be written");
        }
        device_id
    }

    /// Write the loopback address of a peer into the discovery cache.
    pub fn seed_discovery(&self, peer: &Service) {
        self.daemon
            .discovery_cache()
            .lock()
            .expect("the discovery cache lock must hold")
            .insert(DiscoveredPoint {
                device_id: peer.device_id(),
                addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                port: peer.port,
                target_capable: true,
                seen_at: Instant::now(),
            });
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(task) = self.accept.take() {
            task.abort();
        }
        if let Some(tracked) = self.listener.take() {
            tracked.log_stop(super::fixture_log::End::InProcess);
        }
        if let Some(task) = self.ipc.take() {
            task.abort();
        }
        ipc_server::remove_socket(self.dir.path());
    }
}

/// One Target and the Controllers that control it.
///
/// The guard of the session holder comes first. It thus ends the holder
/// before the data directory of the Target goes.
#[allow(dead_code)]
pub struct Fixture {
    /// The guard of the session holder of the Target.
    _holder: super::holders::HolderGuard,
    /// The Point that runs the commands and holds the registry.
    pub target: Service,
    /// The Points that ask for the commands.
    pub controllers: Vec<Service>,
}

#[allow(dead_code)]
impl Fixture {
    /// Start one Target and a number of Controllers.
    ///
    /// Every Controller controls the Target, and the Target holds the
    /// grant of each Controller. The record of each Controller carries
    /// its own display name.
    pub async fn start(controllers: usize) -> Self {
        let mut target = Service::start();
        // The Target runs inside the test process. Its session holder
        // runs from the `lptr` binary of this build.
        target
            .daemon()
            .terminal()
            .set_holder_exe(assert_cmd::cargo::cargo_bin("lptr"));
        target.listen().await;
        target.serve_ipc();
        let mut points = Vec::with_capacity(controllers);
        for index in 0..controllers {
            let mut controller = Service::start();
            controller.seed_record(&target, false, true, "target");
            target.seed_record(&controller, true, false, &controller_name(index));
            controller.seed_discovery(&target);
            controller.serve_ipc();
            points.push(controller);
        }
        Self {
            _holder: super::holders::HolderGuard {
                data_dir: target.dir().to_path_buf(),
            },
            target,
            controllers: points,
        }
    }

    /// The prefix of the Target for the command line.
    pub fn target_prefix(&self) -> String {
        self.target.device_id().full()[..12].to_string()
    }

    /// Build one `lptr` command against a data directory.
    pub fn command(dir: &Path, locale: &str) -> std::process::Command {
        let mut command = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"));
        command.env_remove("RUST_LOG");
        command
            .env("LPTR_DATA_DIR", dir)
            .env("LC_ALL", locale)
            .env("LANG", locale)
            .env_remove("COLUMNS")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        command
    }

    /// Start one command of a Controller on the Target.
    ///
    /// The command keeps running under the guard. The guard ends the
    /// client, and the holder of the Target then ends the process group.
    pub fn start_exec(&self, controller: usize, arguments: &[&str]) -> Guard {
        let mut command = Self::command(self.controllers[controller].dir(), "C");
        command
            .arg("terminal")
            .arg("exec")
            .arg(self.target_prefix());
        command.args(arguments);
        Guard::new(command.spawn().expect("the lptr binary must start"))
    }

    /// Run one `lptr` command against the Target and collect the output.
    pub async fn target_run(&self, arguments: &[&str]) -> Output {
        self.target_run_in_locale("C", arguments).await
    }

    /// Run one `lptr` command against the Target under one locale.
    pub async fn target_run_in_locale(&self, locale: &str, arguments: &[&str]) -> Output {
        let mut command = Self::command(self.target.dir(), locale);
        command.args(arguments);
        wait_for_output(Guard::new(
            command.spawn().expect("the lptr binary must start"),
        ))
        .await
    }

    /// Run one `lptr` command against one Controller.
    pub async fn controller_run(&self, controller: usize, arguments: &[&str]) -> Output {
        let mut command = Self::command(self.controllers[controller].dir(), "C");
        command.args(arguments);
        wait_for_output(Guard::new(
            command.spawn().expect("the lptr binary must start"),
        ))
        .await
    }

    /// End every running command of this fixture.
    ///
    /// The guard ends the client of one command. The Target sees the
    /// stream close, ends the process group, and drops the entry. The
    /// wait therefore proves that no process of the case survives it.
    ///
    /// Every case that starts a long command ends it this way. A case
    /// that returns with a running command leaves an orphan process on
    /// the host.
    pub async fn end_commands(&self, guards: Vec<Guard>) {
        for mut guard in guards {
            guard.end();
        }
        self.wait_entries(0).await;
    }

    /// The number of rows in the registry of the Target.
    ///
    /// The rows hold the processes of the Service and the mirror of the
    /// session holder. A command runs as a child of the holder, so its row
    /// is a row of the mirror.
    pub fn entry_count(&self) -> usize {
        self.target.daemon().processes().rows(None).len()
    }

    /// Wait until the registry of the Target holds a number of rows.
    pub async fn wait_entries(&self, count: usize) {
        let deadline = Instant::now() + WAIT_BOUND;
        while self.entry_count() != count {
            assert!(
                Instant::now() < deadline,
                "the registry must hold {count} entries, it holds {}",
                self.entry_count()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// The display name of the record of one Controller.
#[allow(dead_code)]
pub fn controller_name(index: usize) -> String {
    format!("controller-{index}")
}

/// The output of one finished command.
#[allow(dead_code)]
pub struct Output {
    /// The exit code of the command line.
    pub code: i32,
    /// Every byte of the standard output.
    pub stdout: Vec<u8>,
    /// The error output as text.
    pub stderr: String,
}

#[allow(dead_code)]
impl Output {
    /// The standard output as text.
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// The lines of the standard output.
    pub fn lines(&self) -> Vec<String> {
        self.stdout_text()
            .lines()
            .map(|line| line.to_string())
            .collect()
    }

    /// The JSON lines of the standard output, one document per line.
    pub fn json_lines(&self) -> Vec<serde_json::Value> {
        self.lines()
            .iter()
            .map(|line| serde_json::from_str(line).expect("each line must be one JSON document"))
            .collect()
    }

    /// The end event of a transfer with `--json`.
    ///
    /// Every line before the last is a progress event, and its byte
    /// count never falls. The last line is the end event. A file above
    /// one chunk has at least one progress event. The last progress
    /// event holds the full size, as [`check_last_progress`] reads it.
    pub fn transfer_end(&self) -> serde_json::Value {
        let events = self.json_lines();
        let (end, progress) = events
            .split_last()
            .expect("the output must hold the end event");
        let mut bytes = 0;
        for event in progress {
            assert_eq!(event["type"], "progress", "{events:?}");
            let now = event["bytes"].as_u64().expect("the bytes must be a number");
            assert!(now >= bytes, "the byte count never falls: {events:?}");
            bytes = now;
        }
        assert_eq!(end["type"], "end", "{events:?}");
        let size = end["size"].as_u64().expect("the end must hold the size");
        if size > ONE_CHUNK {
            assert!(
                !progress.is_empty(),
                "a file above one chunk has progress events: {events:?}"
            );
        }
        if let Some(last) = progress.last() {
            check_last_progress(last, size);
        }
        end.clone()
    }
}

/// The most data bytes of one chunk.
#[allow(dead_code)]
pub const ONE_CHUNK: u64 = lptr_cap_files::files_msg::MAX_CHUNK_BYTES as u64;

/// Check the last progress event of one file.
///
/// The event holds the full size. Its time is above zero, and so is its
/// rate when the file has bytes.
#[allow(dead_code)]
pub fn check_last_progress(event: &serde_json::Value, size: u64) {
    assert_eq!(event["type"], "progress", "{event}");
    assert_eq!(
        event["bytes"], size,
        "the last event has the full count: {event}"
    );
    let rate = event["rate"].as_u64().expect("the rate must be a number");
    let secs = event["secs"].as_f64().expect("the time must be a number");
    assert!(secs > 0.0, "the time is above zero: {event}");
    if size > 0 {
        assert!(rate > 0, "the rate is above zero: {event}");
    }
}

/// The draws of a progress line in the raw bytes of a pty.
///
/// Each draw starts with a carriage return and a digit, and ends with
/// the erase of the line tail.
#[allow(dead_code)]
pub fn progress_draws(raw: &str) -> Vec<String> {
    raw.split('\r')
        .filter(|part| part.starts_with(|first: char| first.is_ascii_digit()))
        .map(str::to_string)
        .collect()
}

/// The parts of a progress line: `<bytes>/<total> bytes, <rate>
/// bytes/s, <seconds> s`.
///
/// The answer is the bytes, the total, the rate, and the seconds, or
/// nothing for another text.
#[allow(dead_code)]
pub fn progress_parts(text: &str) -> Option<(u64, u64, u64, f64)> {
    let (bytes, rest) = text.split_once('/')?;
    let (total, rest) = rest.split_once(" bytes, ")?;
    let (rate, rest) = rest.split_once(" bytes/s, ")?;
    let secs = rest.strip_suffix(" s")?;
    Some((
        bytes.parse().ok()?,
        total.parse().ok()?,
        rate.parse().ok()?,
        secs.parse().ok()?,
    ))
}

/// Whether a text has the form of the progress line of a total, with
/// no more bytes than the total.
#[allow(dead_code)]
pub fn is_progress_line(text: &str, total: u64) -> bool {
    progress_parts(text).is_some_and(|(bytes, of, _, _)| of == total && bytes <= total)
}

/// Check the full row of one file on a screen.
///
/// The row shows the full count of the file and a rate above zero. The
/// answer is the time of the row. The row shows it with one decimal, so
/// a short transfer shows zero.
#[allow(dead_code)]
pub fn check_full_row(row: &str, size: u64) -> f64 {
    let (bytes, total, rate, secs) =
        progress_parts(row.trim_end()).unwrap_or_else(|| panic!("a progress row: {row:?}"));
    assert_eq!(
        (bytes, total),
        (size, size),
        "the row has the full count: {row:?}"
    );
    assert!(rate > 0, "the row has a rate above zero: {row:?}");
    secs
}

/// A command process that ends when the guard drops.
#[allow(dead_code)]
pub struct Guard(Option<std::process::Child>);

#[allow(dead_code)]
impl Guard {
    /// Take a spawned command under the guard.
    pub fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    /// End the command of this guard and read its exit code.
    pub fn end(&mut self) -> Option<i32> {
        let mut child = self.0.take()?;
        let _ = child.kill();
        child.wait().ok().and_then(|status| status.code())
    }

    /// The process ID of the command, while it stands under the guard.
    pub fn pid(&self) -> Option<i32> {
        self.0
            .as_ref()
            .and_then(|child| i32::try_from(child.id()).ok())
    }

    /// Read the exit code of the command, when it ended.
    ///
    /// The call never blocks. A command that still runs answers
    /// nothing.
    pub fn try_code(&mut self) -> Option<i32> {
        let child = self.0.as_mut()?;
        match child.try_wait() {
            Ok(Some(status)) => {
                self.0 = None;
                Some(status.code().unwrap_or(-1))
            }
            _ => None,
        }
    }

    /// Collect the output of the finished command.
    fn output(&mut self) -> std::process::Output {
        self.0
            .take()
            .expect("the command must still stand under the guard")
            .wait_with_output()
            .expect("the output of the command must arrive")
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Wait for one command to end and take its output.
#[allow(dead_code)]
pub async fn wait_for_output(child: Guard) -> Output {
    wait_for_output_within(child, CLI_BOUND).await
}

/// The bound of the reap of a command after its SIGKILL.
const REAP_BOUND: Duration = Duration::from_secs(5);

/// Wait for one command to end inside `bound` and take its output.
///
/// A command that passes the bound gets SIGKILL. The reader must then
/// reap it within 5 s, before the case fails. A reader that does not end
/// fails the case with that reason. No command thus outlives its case.
#[allow(dead_code)]
pub async fn wait_for_output_within(mut child: Guard, bound: Duration) -> Output {
    let pid = child.pid();
    let mut reader = tokio::task::spawn_blocking(move || child.output());
    let collected = match tokio::time::timeout(bound, &mut reader).await {
        Ok(collected) => collected.expect("the reader task must not panic"),
        Err(_) => {
            if let Some(pid) = pid {
                // SAFETY: `kill` takes two numbers and touches no memory
                // of this process. The pid names the child of this guard,
                // which the reader has not reaped yet.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
            }
            let reaped = tokio::time::timeout(REAP_BOUND, reader).await.is_ok();
            assert!(
                reaped,
                "the reader must reap the command within {REAP_BOUND:?} of the kill"
            );
            panic!("the command must end inside the bound of {bound:?}");
        }
    };
    Output {
        code: collected.status.code().unwrap_or(-1),
        stdout: collected.stdout,
        stderr: String::from_utf8_lossy(&collected.stderr).into_owned(),
    }
}
