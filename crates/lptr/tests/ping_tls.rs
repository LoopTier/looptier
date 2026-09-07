//! Command-line tests of the TLS channel.
//!
//! Each test starts two services inside the test process. Every service owns
//! a data directory, a device identity, a listener on the loopback address,
//! and the real listener policy. One service also binds the standard IPC
//! socket, so the real `lptr` binary talks to it.
//!
//! The trust store and the discovery cache of each service are seeded
//! directly. No DNS-SD daemon takes part, so these tests run in the normal
//! suite. The live pairing cases stay in `pairing_live.rs`.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use data_encoding::{BASE32_NOPAD, BASE64};
use lptr_daemon::{Daemon, TrustPairingGate, TrustPeerLookup, ipc_server};
use lptr_identity::{DeviceId, SoftwareSigner, SpkiDer};
use lptr_secure::session::Session;
use lptr_secure::{PairingGate, ServerConfigs, SessionMode, TrustLookup};
use lptr_transport::DiscoveredPoint;
use lptr_trust::store::PeerRecord;
use tokio::net::{TcpListener, UnixListener};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::util::SubscriberInitExt;

/// The bound on one command-line call of these tests.
///
/// Four probes one second apart take about three seconds. The bound leaves
/// room for the dial and for a slow host.
const CLI_BOUND: Duration = Duration::from_secs(60);

/// The upper bound of one local area network handshake in milliseconds.
const HANDSHAKE_BOUND_MS: u128 = 200;

/// The answer count of a service that answers every probe.
const ANSWER_EVERY_PROBE: usize = usize::MAX;

// ---------------------------------------------------------------------------
// Log capture
// ---------------------------------------------------------------------------

/// A writer that appends every log byte to a shared buffer.
#[derive(Clone)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl LogSink {
    /// Return an empty sink.
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Vec::new())))
    }

    /// Return the whole captured log as one text.
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes()).into_owned()
    }

    /// Return every raw byte of the captured log.
    ///
    /// A leak scan reads the bytes. A lossy conversion can hide a raw key
    /// byte.
    fn bytes(&self) -> Vec<u8> {
        self.0
            .lock()
            .unwrap_or_else(|held| held.into_inner())
            .clone()
    }
}

impl Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut out = self.0.lock().unwrap_or_else(|held| held.into_inner());
        out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// A service inside the test process
// ---------------------------------------------------------------------------

/// One running service: a daemon, a listener, and its accept task.
struct Service {
    /// The daemon state of the service.
    daemon: Arc<Daemon>,
    /// The loopback port of the channel listener.
    port: u16,
    /// The accept task of the channel listener.
    accept_task: tokio::task::JoinHandle<()>,
    /// Whether the accept loop runs a session on a new connection.
    ///
    /// A service with a false flag completes the handshake and then holds
    /// the connection. The dialer then meets a peer that it reaches and
    /// that answers no probe.
    answer: Arc<AtomicBool>,
    /// The data directory. The service ends when it drops.
    dir: tempfile::TempDir,
}

impl Service {
    /// Start a service with a fresh identity in a fresh data directory.
    async fn start() -> Self {
        Self::start_with_answer(true, ANSWER_EVERY_PROBE).await
    }

    /// Start a service that answers no probe.
    ///
    /// The service accepts and completes the handshake. It runs no session
    /// task, so no PONG leaves it.
    async fn start_silent() -> Self {
        Self::start_with_answer(false, ANSWER_EVERY_PROBE).await
    }

    /// Start a service that answers the first `probes` probes only.
    ///
    /// The service answers that many probes and then holds the
    /// connection open. The dialer reaches the peer, measures those
    /// round trips, and loses the rest.
    async fn start_answering(probes: usize) -> Self {
        Self::start_with_answer(true, probes).await
    }

    /// Let the service answer every probe of a new connection.
    fn answer_again(&self) {
        self.answer.store(true, Ordering::SeqCst);
    }

    /// Start a service with the given answer behaviour.
    async fn start_with_answer(answer: bool, probes: usize) -> Self {
        let answer = Arc::new(AtomicBool::new(answer));
        // The answer count of the accept loop. The service keeps no
        // handle of its own, because no case changes the count later.
        let answers = Arc::new(AtomicUsize::new(probes));
        let dir = tempfile::TempDir::new().expect("the data directory must exist");
        ipc_server::ensure_dir_permissions(dir.path())
            .expect("the data directory permissions must apply");
        let daemon = Arc::new(Daemon::start(dir.path().to_path_buf()).expect("the daemon starts"));

        // The listener policy of the service has two parts. The trust store
        // answers for a paired peer. The pairing gate answers for an unknown
        // key.
        let gate: Arc<dyn PairingGate> =
            Arc::new(TrustPairingGate::new(Arc::clone(daemon.pairing_manager())));
        let trust: Arc<dyn TrustLookup> =
            Arc::new(TrustPeerLookup::new(Arc::clone(daemon.trust_store())));
        let configs = Arc::new(
            ServerConfigs::new(daemon.identity().signer(), trust, gate)
                .expect("both listener configurations must build"),
        );

        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("the loopback listener must bind");
        let port = listener
            .local_addr()
            .expect("the listener must report its address")
            .port();
        daemon.set_handshake_materials(port, Arc::clone(&configs));

        let accept_daemon = Arc::clone(&daemon);
        let accept_task = tokio::spawn(accept_loop(
            listener,
            configs,
            accept_daemon,
            Arc::clone(&answer),
            answers,
        ));

        Self {
            daemon,
            port,
            accept_task,
            answer,
            dir,
        }
    }

    /// The data directory of the service.
    fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// The Device ID of the service.
    fn device_id(&self) -> DeviceId {
        self.daemon.identity().device_id().clone()
    }

    /// The public key of the service as SubjectPublicKeyInfo DER.
    fn spki(&self) -> SpkiDer {
        self.daemon.identity().public_key().clone()
    }

    /// Write one peer record into the trust store of the service.
    fn seed_trust(&self, device_id: DeviceId, spki: SpkiDer, name: &str) {
        let record = PeerRecord {
            device_id,
            public_key_spki: spki,
            display_name: name.to_string(),
            paired_at: 1000,
            last_seen: 1000,
            control_grant: None,
        };
        self.daemon
            .trust_store()
            .lock()
            .expect("the trust store lock must hold")
            .insert(record)
            .expect("the record must be written");
    }

    /// Write one loopback address into the discovery cache of the service.
    fn seed_discovery(&self, device_id: DeviceId, port: u16) {
        self.daemon
            .discovery_cache()
            .lock()
            .expect("the discovery cache lock must hold")
            .insert(DiscoveredPoint {
                device_id,
                addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
                port,
                target_capable: true,
                seen_at: std::time::Instant::now(),
            });
    }

    /// Run one `lptr` command against this service and return its output.
    ///
    /// The call binds the standard IPC socket, starts the real binary, and
    /// serves the socket until the binary exits.
    async fn run_cli(&self, args: &[&str]) -> std::process::Output {
        let listener = ipc_server::bind_ipc_socket(self.dir()).expect("the IPC socket must bind");
        // SAFETY: `getuid` reads the real user ID of the process. It takes no
        // argument, touches no memory, and always succeeds.
        let uid = unsafe { libc::getuid() };
        let server = ipc_server::IpcServer::new(Arc::clone(&self.daemon), uid);

        let mut child = ChildGuard::new(
            std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
                .env("LPTR_DATA_DIR", self.dir())
                .env("LC_ALL", "C")
                .env("LANG", "C")
                .args(args)
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .spawn()
                .expect("the lptr binary must start"),
        );

        // The guard holds the process. A command that runs past the bound
        // leaves the serving future unfinished, and the panic below unwinds
        // through the guard. The guard then kills the process and reaps it.
        let output =
            tokio::time::timeout(CLI_BOUND, serve_until_exit(&listener, &server, &mut child))
                .await
                .expect("the command must end inside the bound");
        ipc_server::remove_socket(self.dir());
        output
    }
}

/// A command process that ends when the guard drops.
///
/// Every exit path of a test goes through the drop. The paths are the normal
/// end, a failed assertion, and the bound of the call. No `lptr` process
/// survives the test.
struct ChildGuard(Option<std::process::Child>);

impl ChildGuard {
    /// Take a spawned command under the guard.
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    /// Report whether the command has exited.
    fn exited(&mut self) -> bool {
        match self.0.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(Some(_))),
            None => true,
        }
    }

    /// Collect the output of the finished command.
    ///
    /// The call takes the process out of the guard. The drop of the guard
    /// then has nothing left to kill.
    fn output(&mut self) -> std::process::Output {
        self.0
            .take()
            .expect("the command must still be under the guard")
            .wait_with_output()
            .expect("the command output must arrive")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

/// Serve the IPC socket until the child process exits.
async fn serve_until_exit(
    listener: &UnixListener,
    server: &ipc_server::IpcServer,
    child: &mut ChildGuard,
) -> std::process::Output {
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                if let Ok((stream, _)) = accepted {
                    server.handle_connection(stream).await;
                }
            }
            _ = tokio::time::sleep(Duration::from_millis(20)) => {
                if child.exited() {
                    break;
                }
            }
        }
    }
    child.output()
}

/// Accept inbound connections and run a paired session for each one.
///
/// The loop mirrors the listener of `lptr service run` for a paired dial. A
/// pairing dial needs the whole pairing flow, which these tests do not use.
async fn accept_loop(
    listener: TcpListener,
    configs: Arc<ServerConfigs>,
    daemon: Arc<Daemon>,
    answer: Arc<AtomicBool>,
    answers: Arc<AtomicUsize>,
) {
    loop {
        let Ok((stream, _addr)) = listener.accept().await else {
            return;
        };
        let _ = stream.set_nodelay(true);
        let configs = Arc::clone(&configs);
        let daemon = Arc::clone(&daemon);
        let answer = Arc::clone(&answer);
        let answers = Arc::clone(&answers);
        tokio::spawn(async move {
            let (stream, outcome) = match lptr_secure::accept(stream, configs.as_ref()).await {
                Ok(pair) => pair,
                Err(error) => {
                    lptr_daemon::log_handshake_refusal(&error);
                    return;
                }
            };
            if outcome.mode() != SessionMode::Paired {
                return;
            }
            if !answer.load(Ordering::SeqCst) {
                // A silent peer. The connection stays open and no session
                // runs, so the dialer reaches the peer and gets no answer.
                std::future::pending::<()>().await;
                return;
            }
            let peer_id = outcome.peer_device_id().clone();
            let limit = answers.load(Ordering::SeqCst);
            if limit != ANSWER_EVERY_PROBE {
                // A peer of a partial loss. It answers the first probes
                // and then holds the connection.
                answer_probes(stream, peer_id, limit).await;
                return;
            }
            let session = Session::new(peer_id.clone(), SessionMode::Paired, false);
            let established = session.established_at();
            if let Ok(mut table) = daemon.sessions().lock() {
                table.insert(session);
            }
            let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel(16);
            if let Ok(mut channels) = daemon.session_channels().lock() {
                channels.insert(peer_id.clone(), cmd_tx);
            }
            lptr_daemon::run_session(
                stream,
                peer_id,
                established,
                Arc::clone(daemon.sessions()),
                Arc::clone(daemon.session_channels()),
                cmd_rx,
            )
            .await;
        });
    }
}

/// Answer a fixed number of probes and then hold the connection.
///
/// The peer of a partial loss answers the first probes and reads the
/// rest. It writes no answer after the limit, and it keeps the
/// connection open. The dialer therefore measures a round trip for the
/// answered probes and a timeout for the others.
async fn answer_probes<S>(mut stream: S, peer: DeviceId, limit: usize)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut session = Session::new(peer, SessionMode::Paired, false);
    let mut answered = 0usize;
    while let Ok(frame) = lptr_secure::session::read_frame(&mut stream).await {
        let Ok(Some(lptr_secure::mux::MuxEvent::Ping { token })) =
            session.mux_mut().process_frame(&frame)
        else {
            continue;
        };
        if answered >= limit {
            continue;
        }
        let Ok(pong) = session.mux_mut().build_pong(token) else {
            return;
        };
        if lptr_secure::session::write_frame(&mut stream, &pong)
            .await
            .is_err()
        {
            return;
        }
        answered += 1;
    }
}

// ---------------------------------------------------------------------------
// Test cases
// ---------------------------------------------------------------------------

/// Two paired services ping each other over the TLS channel.
///
/// The command reports four round trips. The service log names the channel
/// parameters of the handshake and the time it took. The log holds no key
/// material.
///
/// The leak scan reads the raw bytes of the log and of both command
/// streams. It covers the private key of both services. The five forms are
/// base64, base32, hexadecimal, the decimal list, and the raw bytes.
///
/// Falsification: remove the `log_handshake` call from `connect` and from
/// `accept` in `lptr-secure`. Every field assertion then goes RED.
#[tokio::test]
async fn paired_ping() {
    // Capture the service log of this test at the debug level. The guard
    // holds the subscriber for the current thread. Every task of the test
    // runtime runs on that thread, so the capture covers both ends.
    let sink = LogSink::new();
    let writer = sink.clone();
    let guard = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::new("debug"))
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .finish()
        .set_default();

    let service_a = Service::start().await;
    let service_b = Service::start().await;
    service_a.seed_trust(service_b.device_id(), service_b.spki(), "point-b");
    service_b.seed_trust(service_a.device_id(), service_a.spki(), "point-a");
    service_a.seed_discovery(service_b.device_id(), service_b.port);

    let target = service_b.device_id().short();
    let output = service_a.run_cli(&["point", "ping", &target]).await;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let raw_stdout = output.stdout.clone();
    let raw_stderr = output.stderr.clone();
    assert!(
        output.status.success(),
        "the ping must succeed; stderr=[{stderr}]"
    );

    let replies = stdout.lines().filter(|line| line.contains("reply")).count();
    assert_eq!(replies, 4, "the ping must report four replies: {stdout}");
    assert!(
        stdout.contains("4 probes sent, 4 received"),
        "the summary must report four round trips: {stdout}"
    );

    drop(guard);
    let log = sink.text();
    for field in [
        "role=dial",
        "role=listen",
        "version=TLS 1.3",
        "alpn=lptr/2",
        "client_certificate_type=raw-public-key",
        "server_certificate_type=raw-public-key",
        "signature_scheme=ecdsa_secp256r1_sha256",
    ] {
        assert!(log.contains(field), "the log must hold {field}: {log}");
    }
    assert!(
        !log.contains("key_exchange_group=none"),
        "the log must name the negotiated key exchange group: {log}"
    );
    let duration = first_duration_ms(&log)
        .unwrap_or_else(|| panic!("the log must report the handshake time: {log}"));
    assert!(
        duration < HANDSHAKE_BOUND_MS,
        "the handshake took {duration} ms, over the {HANDSHAKE_BOUND_MS} ms bound"
    );
    println!("handshake time: {duration} ms");

    // Both services log into one sink, so the sink is the log of both
    // ends. The scan covers the key of each service in every capture.
    let captures = [
        ("the service log", sink.bytes()),
        ("the command output", raw_stdout),
        ("the command errors", raw_stderr),
    ];
    for dir in [service_a.dir(), service_b.dir()] {
        for (label, capture) in &captures {
            assert_no_private_key(capture, dir, label);
        }
    }
}

/// A dial to a service whose key derives to another Device ID is refused.
///
/// The discovery entry names one Device ID and points at another service.
/// The dialer pins the key of the target, so the handshake ends before any
/// application byte.
///
/// Falsification: accept every key in the `Target` arm of
/// `verify_server_cert`. The dial then completes, the ping reports a probe
/// failure, and the message assertion goes RED.
#[tokio::test]
async fn peer_key_mismatch() {
    let service_a = Service::start().await;
    let service_b = Service::start().await;

    // A holds a record for a Point that is not the service behind the port.
    let stranger = SoftwareSigner::generate().expect("the stranger key must generate");
    let stranger_spki = lptr_identity::DeviceSigner::public_key(&stranger);
    let stranger_id = DeviceId::from_spki(stranger_spki.as_bytes());
    service_a.seed_trust(stranger_id.clone(), stranger_spki, "spoofed-point");
    service_a.seed_discovery(stranger_id.clone(), service_b.port);

    let output = service_a
        .run_cli(&["point", "ping", &stranger_id.short()])
        .await;
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        !output.status.success(),
        "the ping must fail on a key mismatch"
    );
    assert!(
        stderr.contains("the peer's identity does not match the target"),
        "the command must report the binding mismatch: {stderr}"
    );
}

/// A dial to a listener of the retired protocol version fails.
///
/// The stub reads the preamble and closes the connection, the way a version 1
/// listener answers a version 2 preamble. The dialer reports a failed dial,
/// never a peer refusal.
///
/// Falsification: map every I/O failure to `PeerRejected` in
/// `dial_secure_error`. The command then prints the refusal text and the
/// message assertion goes RED.
#[tokio::test]
async fn v1_dialer_refused() {
    let service_a = Service::start().await;

    // A stub listener of the retired version: it reads the preamble and
    // closes the connection before any TLS byte.
    let stub = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("the stub must bind");
    let stub_port = stub.local_addr().expect("the stub address").port();
    let stub_thread = std::thread::spawn(move || {
        if let Ok((mut stream, _addr)) = stub.accept() {
            let mut preamble = [0u8; 8];
            let _ = stream.read_exact(&mut preamble);
        }
    });

    let peer = SoftwareSigner::generate().expect("the peer key must generate");
    let peer_spki = lptr_identity::DeviceSigner::public_key(&peer);
    let peer_id = DeviceId::from_spki(peer_spki.as_bytes());
    service_a.seed_trust(peer_id.clone(), peer_spki, "old-point");
    service_a.seed_discovery(peer_id.clone(), stub_port);

    let output = service_a
        .run_cli(&["point", "ping", &peer_id.short()])
        .await;
    stub_thread.join().expect("the stub thread must finish");

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        !output.status.success(),
        "the ping must fail against a version 1 listener"
    );
    assert!(
        stderr.contains("dial failed"),
        "the command must report a failed dial: {stderr}"
    );
    assert!(
        !stderr.contains("the peer rejected the connection"),
        "a closed connection is no peer refusal: {stderr}"
    );
}

// ---------------------------------------------------------------------------
// Assertions on the captured text
// ---------------------------------------------------------------------------

/// Return the first handshake time of the log in milliseconds.
fn first_duration_ms(log: &str) -> Option<u128> {
    let tail = log.split("duration_ms=").nth(1)?;
    let digits: String = tail.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// Assert that a text holds the private key of a service in no known form.
///
/// The scan covers five forms of the key. The first two are the base64 field
/// of the identity file and the raw base64. The other three are the
/// hexadecimal string, the decimal debug list, and the base32 form.
fn assert_no_private_key(capture: &[u8], data_dir: &Path, label: &str) {
    let path = data_dir.join("identity").join("identity.toml");
    let content = std::fs::read_to_string(&path).expect("the identity file must exist");
    let table: toml::Table = content.parse().expect("the identity file must parse");
    let field = table["private_key_pkcs8"]
        .as_str()
        .expect("the software signer keeps the private key in the file");
    let bytes = BASE64
        .decode(field.as_bytes())
        .expect("the private key must decode");

    let text = String::from_utf8_lossy(capture);
    let lower = text.to_ascii_lowercase();
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let base32 = BASE32_NOPAD.encode(&bytes).to_ascii_lowercase();
    let decimal = format!("{bytes:?}");
    let raw = holds_bytes(capture, &bytes);

    assert!(
        !text.contains(field),
        "{label} must hold no key in the base64 form"
    );
    assert!(
        !lower.contains(&hex),
        "{label} must hold no key in the hexadecimal form"
    );
    assert!(
        !lower.contains(&base32),
        "{label} must hold no key in the base32 form"
    );
    assert!(
        !text.contains(&decimal),
        "{label} must hold no key in the decimal form"
    );
    assert!(!raw, "{label} must hold no raw key byte");
}

/// Report whether a byte sequence holds another one.
///
/// An empty needle answers false. `windows` panics on a length of zero, so
/// the guard keeps a failed assertion out of a panic.
fn holds_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// The raw scan answers an empty key instead of a panic.
///
/// A key of zero length reaches the scan when the identity file holds an
/// empty field. The scan must then report a named failure, not a panic of
/// the window iterator.
///
/// Falsification: drop the `!needle.is_empty()` guard of `holds_bytes`.
/// The call then panics on the empty key.
#[test]
fn scan_survives_an_empty_key() {
    assert!(!holds_bytes(b"any command output", b""));
    assert!(!holds_bytes(b"", b""));
}

/// A peer that answers no probe gives exit code 1.
///
/// The specification says the command exits 1 when no probe returns, and
/// 0 when at least one returns. The summary must still print every probe
/// line, and it must name the silence of the peer.
///
/// The peer of the first run reaches the handshake and then holds the
/// connection. The dial therefore succeeds and every probe times out. The
/// peer answers again for the second run.
///
/// Falsification: return `other` in place of `Err(CliError::Reported)` in
/// the ping arm of `main.rs`. The first run then exits 0 and the case
/// goes RED. A second mutation: drop the `msg_ping_no_answer` line from
/// `format_summary` in `commands/point_ping.rs`. The summary then names
/// no silence and the case goes RED again.
#[tokio::test]
async fn unreachable_exit_code() {
    let service_a = Service::start().await;
    let service_b = Service::start_silent().await;
    service_a.seed_trust(service_b.device_id(), service_b.spki(), "point-b");
    service_b.seed_trust(service_a.device_id(), service_a.spki(), "point-a");
    service_a.seed_discovery(service_b.device_id(), service_b.port);

    let target = service_b.device_id().short();
    let output = service_a.run_cli(&["point", "ping", &target]).await;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    assert_eq!(
        output.status.code(),
        Some(1),
        "a silent peer must give exit code 1; stdout=[{stdout}] stderr=[{stderr}]"
    );
    let probe_lines = stdout
        .lines()
        .filter(|line| line.contains("timeout seq="))
        .count();
    assert_eq!(
        probe_lines, 4,
        "the command must print every probe line: {stdout}"
    );
    assert!(
        stdout.contains("4 probes sent, 0 received"),
        "the summary must report the loss: {stdout}"
    );
    assert!(
        stdout.contains("the peer did not answer"),
        "the summary must name the silence: {stdout}"
    );
    assert!(
        !stderr.contains("error:"),
        "the report carries the cause, so no error line follows: {stderr}"
    );

    // The peer answers again. The daemon tore the silent session down
    // after the run above, so this run dials fresh.
    service_b.answer_again();
    let output = service_a.run_cli(&["point", "ping", &target]).await;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    assert_eq!(
        output.status.code(),
        Some(0),
        "an answering peer must give exit code 0; stdout=[{stdout}] stderr=[{stderr}]"
    );
    assert!(
        stdout.contains("4 probes sent, 4 received"),
        "the second run must report four round trips: {stdout}"
    );
    assert!(
        !stdout.contains("the peer did not answer"),
        "an answered ping must name no silence: {stdout}"
    );
}

/// One answer of four probes keeps exit code 0.
///
/// The specification exits 1 only when no probe returns. A partial loss
/// still proves that the peer is reachable, so the command exits 0. The
/// summary names the two counts, and it names no silence.
///
/// The peer of this case answers the first probe and then holds the
/// connection. The three later probes time out.
///
/// Falsification: demand every answer in the ping arm of `main.rs`, for
/// example `answered.set(result.summary.received == result.summary.sent)`.
/// The run then exits 1 and the case goes RED.
#[tokio::test]
async fn partial_loss_keeps_exit_zero() {
    let service_a = Service::start().await;
    let service_b = Service::start_answering(1).await;
    service_a.seed_trust(service_b.device_id(), service_b.spki(), "point-b");
    service_b.seed_trust(service_a.device_id(), service_a.spki(), "point-a");
    service_a.seed_discovery(service_b.device_id(), service_b.port);

    let target = service_b.device_id().short();
    let output = service_a.run_cli(&["point", "ping", &target]).await;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();

    assert_eq!(
        output.status.code(),
        Some(0),
        "one answer must keep exit code 0; stdout=[{stdout}] stderr=[{stderr}]"
    );
    assert!(
        stdout.contains("4 probes sent, 1 received"),
        "the summary must name four sent and one received: {stdout}"
    );
    let answered = stdout
        .lines()
        .filter(|line| line.contains("reply seq="))
        .count();
    assert_eq!(answered, 1, "one probe line must carry an answer: {stdout}");
    let lost = stdout
        .lines()
        .filter(|line| line.contains("timeout seq="))
        .count();
    assert_eq!(lost, 3, "three probe lines must report a loss: {stdout}");
    assert!(
        !stdout.contains("the peer did not answer"),
        "a partial loss must name no silence: {stdout}"
    );
}
