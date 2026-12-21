//! CLI tests for `lptr point ping` and `lptr point paths`.

mod common;

use common::seeded::{
    Markers, UNSAFE_NAME_CHARACTERS, UNSAFE_PEER_ADDRESS, UNSAFE_PEER_NAME, VISIBLE_ROW_ADDRESS,
    VISIBLE_ROW_NAME, column_start_of, debug_service, run_lptr, texts, wait_for_discovery,
    write_trust,
};
use common::{LOCAL_NETWORK, ServiceProcess, lptr_cmd, write_address_hint, write_identity};
use tempfile::TempDir;

/// The marker time of a seeded record (Unix seconds).
const SEEDED_LINK: u64 = 1_789_000_000;

/// The port of the seeded route hint.
const HINT_PORT: &str = "47100";

/// `point ping` against an unlinked Point fails with a clear error that
/// names the correct link command: `lptr control request <point>`.
#[test]
fn ping_without_link_error() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", "abcdabcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("no link with the target point"),
        "error must report that no link exists, got: {stderr}"
    );
}

/// `point ping` with an empty argument fails.
#[test]
fn ping_empty_argument() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", ""])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("empty"),
        "error must say the argument is empty, got: {stderr}"
    );
}

/// `point ping` with a non-base32 argument fails cleanly (no panic).
#[test]
fn ping_non_base32() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", "!!!invalid!!!"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("base32"),
        "error must mention base32, got: {stderr}"
    );
}

/// `point ping` with an over-long argument fails cleanly.
#[test]
fn ping_overlong_argument() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    // 60 characters of valid base32.
    let long_arg = "a".repeat(60);
    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", &long_arg])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("too long"),
        "error must say the argument is too long, got: {stderr}"
    );
}

/// `point ping` with a too-short prefix (< 4 characters) fails.
#[test]
fn ping_short_prefix() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", "abc"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("too short"),
        "error must say the prefix is too short, got: {stderr}"
    );
}

/// `point paths` against an unlinked Point fails with a clear error that
/// names the correct link command.
#[test]
fn paths_without_link_error() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "paths", "abcdabcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("no link with the target point"),
        "error must report that no link exists, got: {stderr}"
    );
}

/// `point ping` without a running service fails with a clear no-service
/// message.
#[test]
fn ping_no_service() {
    let tmp = TempDir::new().unwrap();

    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", "abcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("no service") || stderr.contains("lptr service run"),
        "error must tell the user to start the service, got: {stderr}"
    );
}

/// `point paths` without a running service fails with a clear no-service
/// message.
#[test]
fn paths_no_service() {
    let tmp = TempDir::new().unwrap();

    let output = lptr_cmd(tmp.path())
        .args(["point", "paths", "abcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("no service") || stderr.contains("lptr service run"),
        "error must tell the user to start the service, got: {stderr}"
    );
}

/// No session key material appears in ping output, paths output, or service
/// logs.
#[test]
fn no_key_material_in_ping_or_paths_output() {
    use data_encoding::{BASE32_NOPAD, BASE64};
    use std::fs;

    let tmp = TempDir::new().unwrap();
    let svc = ServiceProcess::start(tmp.path());

    let id_path = tmp.path().join("identity").join("identity.toml");
    let content = fs::read_to_string(&id_path).expect("identity file must exist");
    let table: toml::Table = content.parse().expect("valid TOML");
    let secret_b64_field = table["private_key_pkcs8"]
        .as_str()
        .expect("private_key_pkcs8");
    let secret_bytes = BASE64
        .decode(secret_b64_field.as_bytes())
        .expect("base64 decode");
    let pub_bytes = BASE64
        .decode(
            table["public_key_spki"]
                .as_str()
                .expect("public_key_spki")
                .as_bytes(),
        )
        .expect("base64 decode");

    let secret_hex: String = secret_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let pub_hex: String = pub_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let secret_debug = format!("{secret_bytes:?}");
    let pub_debug = format!("{pub_bytes:?}");
    let secret_b64 = BASE64.encode(&secret_bytes);

    let ping_output = lptr_cmd(tmp.path())
        .args(["point", "ping", "abcdabcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let ping_stdout = String::from_utf8_lossy(&ping_output.get_output().stdout);
    let ping_stderr = String::from_utf8_lossy(&ping_output.get_output().stderr);
    let ping_all = format!("{ping_stdout}{ping_stderr}").to_ascii_lowercase();

    let paths_output = lptr_cmd(tmp.path())
        .args(["point", "paths", "abcdabcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let paths_stdout = String::from_utf8_lossy(&paths_output.get_output().stdout);
    let paths_stderr = String::from_utf8_lossy(&paths_output.get_output().stderr);
    let paths_all = format!("{paths_stdout}{paths_stderr}").to_ascii_lowercase();

    let svc_stderr = svc.captured_stderr();
    let svc_stdout = svc.captured_stdout();
    let svc_all =
        format!("{}\n{}", svc_stdout.join("\n"), svc_stderr.join("\n")).to_ascii_lowercase();

    for (label, output) in [
        ("ping", &ping_all),
        ("paths", &paths_all),
        ("service", &svc_all),
    ] {
        assert!(
            !output.contains(&secret_hex),
            "{label} output must not contain the secret key in hex"
        );
        assert!(
            !output.contains(&pub_hex),
            "{label} output must not contain the public key in hex"
        );
        assert!(
            !output.contains(&secret_debug.to_ascii_lowercase()),
            "{label} output must not contain the secret key in decimal debug"
        );
        assert!(
            !output.contains(&pub_debug.to_ascii_lowercase()),
            "{label} output must not contain the public key in decimal debug"
        );
        assert!(
            !output.contains(&secret_b64.to_ascii_lowercase()),
            "{label} output must not contain the secret key in base64"
        );
    }

    let secret_b32 = BASE32_NOPAD.encode(&secret_bytes).to_ascii_lowercase();
    for (label, output) in [
        ("ping", &ping_all),
        ("paths", &paths_all),
        ("service", &svc_all),
    ] {
        assert!(
            !output.contains(&secret_b32),
            "{label} output must not contain the secret key in base32"
        );
    }

    drop(svc);
}

/// The `point ping` command reports the not-linked message on stderr when
/// no link with the target peer exists.
#[test]
fn ping_error_reports_the_no_link_message() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", "abcdabcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);

    assert!(
        stderr.contains("error"),
        "error output must contain the error prefix, got: {stderr}"
    );

    assert!(
        stderr.contains("no link with the target point"),
        "error output must contain the not-linked message, got: {stderr}"
    );
}

/// A stored route address never reaches the paths table as it stands.
///
/// The route hint of the store holds the address of an overlay path.
/// That value comes from a Session or from the claim of a peer. The
/// value of this case holds the escape character of a terminal. It
/// also holds an override of the writing direction, a line break, and
/// a Chinese character.
///
/// The command needs one live path, so both Points run a service and
/// find each other on the local network. The local row carries the
/// dial, and the hint row carries the unsafe address.
///
/// The hint of this case also carries an unsafe network name. The
/// profile of a hint is a key of the store.
///
/// The row of the hint holds the visible form of both values on one
/// line. No character that a terminal runs reaches the output. The
/// port column starts at one terminal column in every line.
///
/// Falsification: pass `p.address` to the cells in `format_paths`
/// (`lptr/src/commands/point_paths.rs`). The row assertion then goes
/// RED. Pass `p.network` there. The network assertion then goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_unsafe_stored_address_never_reaches_the_paths_table() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    write_identity(tmp.path());
    write_identity(tmp_peer.path());
    let link = Markers {
        grant: None,
        link: Some(SEEDED_LINK),
    };
    let grant = Markers {
        grant: Some(SEEDED_LINK),
        link: None,
    };
    let peer_id = write_trust(tmp.path(), &[(tmp_peer.path(), link)]).remove(0);
    write_trust(tmp_peer.path(), &[(tmp.path(), grant)]);

    let service = debug_service(tmp.path());
    let _peer_service = debug_service(tmp_peer.path());
    wait_for_discovery(&service, &peer_id);
    let port: u16 = HINT_PORT.parse().expect("the port must be a number");
    // The profile of a hint is a key of the store. A record of an
    // older store can hold an unsafe key. The network cell of the row
    // therefore carries one here.
    write_address_hint(
        tmp.path(),
        &peer_id,
        UNSAFE_PEER_NAME,
        UNSAFE_PEER_ADDRESS,
        port,
    );

    let output = run_lptr(tmp.path(), &["point", "paths", &peer_id[..8]]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the paths command must succeed: {stdout} {stderr}"
    );
    assert_eq!(
        stdout.lines().count(),
        3,
        "the header and the two rows keep one line each: {stdout}"
    );
    let row = stdout
        .lines()
        .find(|line| line.contains(VISIBLE_ROW_ADDRESS))
        .unwrap_or_else(|| panic!("the table must hold the row of the hint: {stdout}"))
        .to_string();
    assert!(
        row.contains(VISIBLE_ROW_NAME),
        "the row must hold the visible network name: {row}"
    );
    for character in UNSAFE_NAME_CHARACTERS {
        assert!(
            !stdout.contains(character),
            "no {character:?} reaches the table: {stdout}"
        );
    }

    let header = stdout.lines().next().unwrap_or_default();
    let port_column = column_start_of(header, "PORT");
    assert_eq!(
        column_start_of(&row, HINT_PORT),
        port_column,
        "the wide address must keep the column of the port: {stdout}"
    );
    // The local row holds the port of the peer service. That value
    // comes from the system, so the case reads it from the row.
    let local = stdout
        .lines()
        .find(|line| line.contains(LOCAL_NETWORK))
        .unwrap_or_else(|| panic!("the table must hold the local row: {stdout}"));
    let local_port = local
        .split_whitespace()
        .find(|cell| cell.len() >= 4 && cell.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or_else(|| panic!("the local row must hold a port: {local}"));
    assert_eq!(
        column_start_of(local, local_port),
        port_column,
        "the local row must keep the column of the port: {stdout}"
    );
}

/// The in-process Points of the wire version cases.
///
/// Each Point runs a Service inside the test process. Its listener
/// takes the version rule of one wire version. A case thus meets a
/// Point of another release with the code of this release. The listener
/// counts each connection that reaches it. No DNS-SD daemon takes part:
/// a seeded discovery entry names the loopback port of the peer.
mod wire {
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use lptr_daemon::{Daemon, TrustLinkGate, TrustPeerLookup, ipc_server};
    use lptr_identity::DeviceId;
    use lptr_secure::session::Session;
    use lptr_secure::{LinkGate, ServerConfigs, SessionMode, TrustLookup};
    use lptr_transport::DiscoveredPoint;
    use lptr_transport::stack::{AcceptResult, BoxFut, ConnResult, NetworkStack, StackState};
    use lptr_trust::store::{ControlGrant, ControlLink, PeerRecord};
    use tokio::net::TcpListener;

    /// The bound of one command of these cases.
    const STEP: Duration = Duration::from_secs(30);

    /// The text that each line about a wire version holds.
    pub const VERSION_WORDS: &str = "wire version";

    /// What a listener does with each connection.
    #[derive(Clone, Copy)]
    pub enum Listen {
        /// Run the handshake with the version rule of this wire version.
        Version(u8),
        /// Read the preamble, then close with no answer, as a build
        /// before the version answer does.
        CloseSilently,
    }

    /// One running Point with its data directory.
    pub struct Point {
        /// The daemon state of the Point.
        pub daemon: Arc<Daemon>,
        /// The loopback port of the channel listener.
        pub port: u16,
        /// The number of connections that reached the listener.
        pub connections: Arc<AtomicUsize>,
        /// The tasks of the Point.
        tasks: Vec<tokio::task::JoinHandle<()>>,
        /// The runtime of the IPC socket, when this Point binds it.
        ipc: Option<tokio::runtime::Runtime>,
        /// The data directory.
        pub dir: tempfile::TempDir,
    }

    impl Point {
        /// Start a Point with a fresh identity and its loopback listener.
        pub async fn start(listen: Listen) -> Self {
            let dir = tempfile::TempDir::new().expect("the data directory must exist");
            ipc_server::ensure_dir_permissions(dir.path())
                .expect("the data directory permissions must apply");
            let daemon =
                Arc::new(Daemon::start(dir.path().to_path_buf()).expect("the service must start"));
            let listener = TcpListener::bind(("127.0.0.1", 0))
                .await
                .expect("the loopback listener must bind");
            let port = listener.local_addr().expect("the listener address").port();
            let gate: Arc<dyn LinkGate> =
                Arc::new(TrustLinkGate::new(Arc::clone(daemon.link_manager())));
            let trust: Arc<dyn TrustLookup> =
                Arc::new(TrustPeerLookup::new(Arc::clone(daemon.trust_store())));
            let configs = Arc::new(
                ServerConfigs::new(daemon.identity().signer(), trust, gate)
                    .expect("the listener configurations must build"),
            );
            let connections = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&connections);
            let accept_daemon = Arc::clone(&daemon);
            let accept = tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    count.fetch_add(1, Ordering::SeqCst);
                    let _ = stream.set_nodelay(true);
                    let configs = Arc::clone(&configs);
                    let daemon = Arc::clone(&accept_daemon);
                    tokio::spawn(async move {
                        let version = match listen {
                            Listen::Version(version) => version,
                            Listen::CloseSilently => {
                                close_after_preamble(stream).await;
                                return;
                            }
                        };
                        let Ok((stream, outcome)) =
                            lptr_secure::accept_as_version(stream, configs.as_ref(), version).await
                        else {
                            return;
                        };
                        let session = Session::new(
                            outcome.peer_device_id().clone(),
                            SessionMode::Linked,
                            false,
                        );
                        let _ = daemon.admit_session(stream, outcome, session).await;
                    });
                }
            });
            Self {
                daemon,
                port,
                connections,
                tasks: vec![accept],
                ipc: None,
                dir,
            }
        }

        /// The Device of the Point.
        pub fn device_id(&self) -> DeviceId {
            self.daemon.identity().device_id().clone()
        }

        /// The prefix of the Device ID that a command names.
        pub fn prefix(&self) -> String {
            self.device_id().full()[..12].to_string()
        }

        /// The number of connections that reached the listener.
        pub fn connections(&self) -> usize {
            self.connections.load(Ordering::SeqCst)
        }

        /// Write a record of the peer that names both control directions,
        /// and the loopback address of the peer.
        pub fn know(&self, peer: &Point) {
            self.daemon
                .trust_store()
                .lock()
                .expect("the trust store lock must hold")
                .insert(PeerRecord {
                    device_id: peer.device_id(),
                    public_key_spki: peer.daemon.identity().public_key().clone(),
                    display_name: "peer".to_string(),
                    linked_at: 1000,
                    last_seen: 1000,
                    control_grant: Some(ControlGrant {
                        controller_id: peer.device_id(),
                        granted_at: 1000,
                        capabilities: Vec::new(),
                    }),
                    control_link: Some(ControlLink { since: 1000 }),
                })
                .expect("the record must be written");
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

        /// Bind the IPC socket of this Point on a runtime of its own.
        pub fn serve_ipc(&mut self) {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("the runtime of the service must build");
            let listener = {
                let _guard = runtime.enter();
                ipc_server::bind_ipc_socket(self.dir.path()).expect("the IPC socket must bind")
            };
            // This process made the data directory, so its owner is the
            // user of this process.
            let uid = std::os::unix::fs::MetadataExt::uid(
                &std::fs::metadata(self.dir.path()).expect("the data directory must exist"),
            );
            let server = ipc_server::IpcServer::new(Arc::clone(&self.daemon), uid);
            runtime.spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    server.handle_connection(stream).await;
                }
            });
            self.ipc = Some(runtime);
        }
    }

    impl Drop for Point {
        fn drop(&mut self) {
            for task in &self.tasks {
                task.abort();
            }
            if let Some(runtime) = self.ipc.take() {
                runtime.shutdown_background();
            }
            ipc_server::remove_socket(self.dir.path());
        }
    }

    /// Read the preamble of the dialer, then close with no byte.
    async fn close_after_preamble(mut stream: tokio::net::TcpStream) {
        use tokio::io::AsyncReadExt;
        let mut preamble = [0u8; 8];
        let _ = stream.read_exact(&mut preamble).await;
    }

    /// An overlay stack whose dial fails and counts its calls.
    ///
    /// The counter shows whether the walk reached the hint of this
    /// stack.
    #[derive(Default)]
    pub struct CountingStack {
        dials: AtomicUsize,
    }

    impl CountingStack {
        /// The number of dials of the walk.
        pub fn dials(&self) -> usize {
            self.dials.load(Ordering::SeqCst)
        }
    }

    impl NetworkStack for CountingStack {
        fn state_sync(&self) -> StackState {
            StackState::Joined
        }
        fn self_addrs_sync(&self) -> Vec<IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            Vec::new()
        }
        fn dial(&self, _addr: &str, _port: u16) -> BoxFut<'_, ConnResult> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn listen(&self, _port: u16) -> BoxFut<'_, AcceptResult> {
            Box::pin(std::future::pending())
        }
        fn close(&self) -> BoxFut<'_, ()> {
            Box::pin(async {})
        }
    }

    /// The result of one `lptr` command.
    pub struct Run {
        /// The exit code.
        pub code: i32,
        /// The standard output.
        pub stdout: String,
        /// The standard error.
        pub stderr: String,
        /// The time from the start to the end of the command.
        pub elapsed: Duration,
    }

    /// Run one `lptr` command against the Service of a data directory.
    pub async fn run(data_dir: &Path, args: &[&str]) -> Run {
        let mut command = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"));
        command
            .env("LPTR_DATA_DIR", data_dir)
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .env_remove("RUST_LOG")
            .args(args)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let started = Instant::now();
        let output =
            tokio::time::timeout(STEP, tokio::task::spawn_blocking(move || command.output()))
                .await
                .expect("the command must end inside the bound")
                .expect("the reader task must not panic")
                .expect("the command must run");
        Run {
            code: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            elapsed: started.elapsed(),
        }
    }

    /// Start a dialer of this release and a linked peer.
    ///
    /// The dialer binds the IPC socket, so the `lptr` binary talks to
    /// it. Each Point holds the record of the other.
    pub async fn linked_pair(peer: Listen) -> (Point, Point) {
        let mut dialer = Point::start(Listen::Version(lptr_proto::PROTOCOL_VERSION)).await;
        let peer = Point::start(peer).await;
        dialer.know(&peer);
        peer.know(&dialer);
        dialer.serve_ipc();
        (dialer, peer)
    }
}

/// Assert that a failed ping printed one line about two wire versions.
///
/// The line names both versions and the Point to upgrade. The command
/// exits 1 in under 10 seconds and prints nothing on stdout.
fn assert_version_line(run: &wire::Run, ours: u8, theirs: u8, upgrade: &str) {
    assert_eq!(run.code, 1, "the command fails: {}", run.stderr);
    assert!(
        run.elapsed < std::time::Duration::from_secs(10),
        "the command ends in under 10 s, took {:?}",
        run.elapsed
    );
    assert!(
        run.stdout.is_empty(),
        "stdout holds nothing: {}",
        run.stdout
    );
    let lines: Vec<&str> = run.stderr.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 1, "one line: {}", run.stderr);
    let line = lines[0];
    assert!(
        line.contains(&format!("the peer runs wire version {theirs}")),
        "the line names the version of the peer: {line}"
    );
    assert!(
        line.contains(&format!("this point runs wire version {ours}")),
        "the line names the version of this Point: {line}"
    );
    assert!(
        line.contains(upgrade),
        "the line names the Point to upgrade ({upgrade}): {line}"
    );
}

/// A peer of an older wire version gets the line that names the peer.
///
/// The dialer runs this release. The peer listens with the version rule
/// of the version before it, so it sends the version answer. The command
/// exits 1 in under 10 s. Its one line names both versions and says to
/// upgrade the peer.
///
/// Falsification: let the IPC error of a version answer name this Point
/// to upgrade when the peer is older. The upgrade assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_wire_version_names_the_point_to_upgrade() {
    let ours = lptr_proto::PROTOCOL_VERSION;
    let (dialer, peer) = wire::linked_pair(wire::Listen::Version(ours - 1)).await;
    let run = wire::run(dialer.dir.path(), &["point", "ping", &peer.prefix()]).await;
    assert_version_line(&run, ours, ours - 1, "Upgrade lptr on the peer.");
}

/// A peer of a newer wire version gets the same line, naming this Point.
///
/// The peer listens with the version rule of the version after this
/// release. This Point is then the older side. The command prints the
/// same line with the versions swapped, and says to upgrade this Point.
///
/// Falsification: let the IPC error of a version answer always name the
/// peer to upgrade. The upgrade assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_older_side_prints_the_same_line() {
    let ours = lptr_proto::PROTOCOL_VERSION;
    let (dialer, peer) = wire::linked_pair(wire::Listen::Version(ours + 1)).await;
    let run = wire::run(dialer.dir.path(), &["point", "ping", &peer.prefix()]).await;
    assert_version_line(&run, ours, ours + 1, "Upgrade lptr on this point.");
}

/// The walk ends at the version answer of the first candidate.
///
/// The peer has a Local candidate and one address hint. The Local
/// candidate answers with another wire version. The stack of the hint
/// counts its dials. Each of two commands reaches the Local listener
/// once, and the hint never. Each command ends in under 10 s. Then the
/// Local candidate goes away, and the next command dials the hint.
///
/// Falsification: let the walk try the next candidate after a failed
/// handshake of a Local candidate. The hint stack then counts a dial,
/// and the hint assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_walk_ends_at_the_version_answer() {
    let ours = lptr_proto::PROTOCOL_VERSION;
    let (dialer, peer) = wire::linked_pair(wire::Listen::Version(ours - 1)).await;
    let hint = std::sync::Arc::new(wire::CountingStack::default());
    assert!(
        dialer
            .daemon
            .insert_test_stack("hint-net".to_string(), std::sync::Arc::clone(&hint) as _),
        "the stack of the hint must start"
    );
    write_address_hint(
        dialer.dir.path(),
        &peer.device_id().full(),
        "hint-net",
        "10.99.0.4",
        peer.port,
    );

    for attempt in 1..=2 {
        let run = wire::run(dialer.dir.path(), &["point", "ping", &peer.prefix()]).await;
        assert_version_line(&run, ours, ours - 1, "Upgrade lptr on the peer.");
        assert_eq!(
            peer.connections(),
            attempt,
            "command {attempt} makes one dial attempt"
        );
    }
    assert_eq!(hint.dials(), 0, "the walk never reaches the hint");

    // The control: with no Local candidate, the walk dials the hint.
    // The zero count above therefore comes from the end of the walk.
    dialer
        .daemon
        .discovery_cache()
        .lock()
        .expect("the discovery cache lock must hold")
        .remove(&peer.device_id());
    let run = wire::run(dialer.dir.path(), &["point", "ping", &peer.prefix()]).await;
    assert_eq!(run.code, 1, "the hint fails too: {}", run.stderr);
    assert_eq!(hint.dials(), 1, "the walk reaches the hint without Local");
}

/// Two builds of one wire version ping with no line about a version.
///
/// Both Points run this release. The ping passes. No line of stdout or
/// stderr names a wire version. The build notice does not show either:
/// the CLI compares its build with its own Service only.
///
/// Falsification: let the dialer treat each first byte as a version
/// answer. The ping then fails with the version line, and the exit
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn equal_wire_versions_print_no_version_line() {
    let (dialer, peer) =
        wire::linked_pair(wire::Listen::Version(lptr_proto::PROTOCOL_VERSION)).await;
    let run = wire::run(dialer.dir.path(), &["point", "ping", &peer.prefix()]).await;
    assert_eq!(
        run.code, 0,
        "the ping passes: {} {}",
        run.stdout, run.stderr
    );
    assert!(
        run.stdout.contains("reply seq=1"),
        "the ping prints its replies: {}",
        run.stdout
    );
    let all = format!("{}{}", run.stdout, run.stderr);
    assert!(
        !all.contains(wire::VERSION_WORDS),
        "no line names a wire version: {all}"
    );
    assert!(
        !all.contains("notice:"),
        "the build notice does not show: {all}"
    );
}

/// A peer that closes with no answer keeps the present dial failure.
///
/// The peer reads the preamble and closes, as a build before the version
/// answer does. The command fails with the present line of a failed
/// dial, and no line names a wire version.
///
/// Falsification: map each closed connection of the handshake to the
/// version answer in `dial_secure_error`. The version text then shows,
/// and the last assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_with_no_answer_prints_no_version_line() {
    let (dialer, peer) = wire::linked_pair(wire::Listen::CloseSilently).await;
    let run = wire::run(dialer.dir.path(), &["point", "ping", &peer.prefix()]).await;
    assert_eq!(run.code, 1, "the command fails: {}", run.stderr);
    assert!(
        run.stderr.contains("dial failed"),
        "the present line of a failed dial: {}",
        run.stderr
    );
    let all = format!("{}{}", run.stdout, run.stderr);
    assert!(
        !all.contains(wire::VERSION_WORDS),
        "no line names a wire version: {all}"
    );
}
