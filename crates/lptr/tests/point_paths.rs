//! Command-line tests of `lptr point paths` with a draining Session.
//!
//! Each case starts two services inside the test process. Each listens
//! on the loopback address and knows the other through a seeded record
//! and a seeded discovery entry. The Point with the larger Device ID
//! binds the standard IPC socket, so the real `lptr` binary talks to it.
//! The session holder of the other Point runs from the `lptr` binary.
//! No DNS-SD daemon takes part.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use lptr_daemon::{Daemon, TrustLinkGate, TrustPeerLookup, ipc_server};
use lptr_identity::DeviceId;
use lptr_secure::session::Session;
use lptr_secure::{LinkGate, ServerConfigs, SessionMode, TrustLookup};
use lptr_transport::DiscoveredPoint;
use lptr_trust::store::{ControlGrant, ControlLink, PeerRecord};
use tokio::net::TcpListener;

mod common;

/// The bound of one step of these cases.
const STEP: Duration = Duration::from_secs(30);

/// One running service with its data directory.
struct Service {
    /// The daemon state of the service.
    daemon: Arc<Daemon>,
    /// The loopback port of the channel listener.
    port: u16,
    /// The tasks of the service.
    tasks: Vec<tokio::task::JoinHandle<()>>,
    /// The runtime of the IPC socket, when this service binds it.
    ipc: Option<tokio::runtime::Runtime>,
    /// The data directory.
    dir: tempfile::TempDir,
}

impl Service {
    /// Start a service with a fresh identity and its loopback listener.
    async fn start() -> Self {
        let dir = tempfile::TempDir::new().expect("the data directory must exist");
        ipc_server::ensure_dir_permissions(dir.path())
            .expect("the data directory permissions must apply");
        let daemon =
            Arc::new(Daemon::start(dir.path().to_path_buf()).expect("the service must start"));
        // The session holder runs from the `lptr` binary.
        daemon
            .terminal()
            .set_holder_exe(assert_cmd::cargo::cargo_bin("lptr"));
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
        let accept_daemon = Arc::clone(&daemon);
        let accept = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                let configs = Arc::clone(&configs);
                let daemon = Arc::clone(&accept_daemon);
                tokio::spawn(async move {
                    let Ok((stream, outcome)) = lptr_secure::accept(stream, configs.as_ref()).await
                    else {
                        return;
                    };
                    let session =
                        Session::new(outcome.peer_device_id().clone(), SessionMode::Linked, false);
                    let _ = daemon.admit_session(stream, outcome, session).await;
                });
            }
        });
        Self {
            daemon,
            port,
            tasks: vec![accept],
            ipc: None,
            dir,
        }
    }

    /// The Device of the service.
    fn device_id(&self) -> DeviceId {
        self.daemon.identity().device_id().clone()
    }

    /// Write a record of the peer that names both control directions,
    /// and the loopback address of the peer.
    fn know(&self, peer: &Service) {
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

    /// Bind the IPC socket of this service on a runtime of its own.
    fn serve_ipc(&mut self) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the runtime of the service must build");
        let listener = {
            let _guard = runtime.enter();
            ipc_server::bind_ipc_socket(self.dir.path()).expect("the IPC socket must bind")
        };
        // SAFETY: `getuid` reads the real user of this process. It takes
        // no argument and touches no memory.
        let uid = unsafe { libc::getuid() };
        let server = ipc_server::IpcServer::new(Arc::clone(&self.daemon), uid);
        runtime.spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                server.handle_connection(stream).await;
            }
        });
        self.ipc = Some(runtime);
    }

    /// The open data streams of the active Session of a peer.
    fn active_streams(&self, peer: &DeviceId) -> usize {
        let table = self.daemon.sessions().lock().expect("the table lock");
        table
            .get(peer)
            .map_or(0, |session| session.mux().data_stream_count())
    }

    /// Whether this service holds a draining Session of a peer.
    fn drains(&self, peer: &DeviceId) -> bool {
        let table = self.daemon.sessions().lock().expect("the table lock");
        table.draining(peer).is_some()
    }
}

impl Drop for Service {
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

/// A child process that the drop ends.
struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Build one `lptr` command against the service of a data directory.
fn lptr(data_dir: &Path, args: &[&str]) -> std::process::Command {
    let mut command = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"));
    command.env_remove("RUST_LOG");
    command
        .env("LPTR_DATA_DIR", data_dir)
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .args(args)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    command
}

/// Run one `lptr` command and return its exit code and output.
async fn run(data_dir: &Path, args: &[&str]) -> (i32, String, String) {
    let mut command = lptr(data_dir, args);
    let output = tokio::time::timeout(STEP, tokio::task::spawn_blocking(move || command.output()))
        .await
        .expect("the command must end inside the bound")
        .expect("the reader task must not panic")
        .expect("the command must run");
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Wait until a condition holds, within one step.
async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + STEP;
    while !condition() {
        assert!(tokio::time::Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// `point paths` shows the draining Session next to the active one.
///
/// The loser runs a long command on the winner, over the Session that
/// it dialed. The winner then dials too. Its Session wins the tie-break,
/// and the Session of the loser drains on both ends with its stream.
/// `point paths` at the loser then shows the active row with `yes` and
/// the draining row with `draining`. The JSON form keeps `active` as a
/// boolean and adds `draining`.
///
/// Falsification: print the boolean in the ACTIVE cell of every row
/// (`format_paths`). The draining row then reads `no`, and the case
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_draining_session_shows_draining() {
    let one = Service::start().await;
    let two = Service::start().await;
    // The guards drop after the services, so no service starts a holder
    // after its guard ended the holders. A failed case ends them too.
    let _holders = [&one, &two].map(|service| common::holders::HolderGuard {
        data_dir: service.dir.path().to_path_buf(),
    });
    one.know(&two);
    two.know(&one);
    let (winner, mut loser) =
        if lptr_secure::session::tiebreak_keep_initiator(&one.device_id(), &two.device_id()) {
            (one, two)
        } else {
            (two, one)
        };
    loser.serve_ipc();
    let (winner_id, loser_id) = (winner.device_id(), loser.device_id());
    let prefix = winner_id.full()[..12].to_string();

    // The command of the loser keeps a stream on the Session that it dialed.
    let long = ChildGuard(
        lptr(
            loser.dir.path(),
            &["terminal", "exec", &prefix, "--", "sleep", "20"],
        )
        .spawn()
        .expect("the command must start"),
    );
    wait_until("the long command holds a stream", || {
        winner.active_streams(&loser_id) == 1
    })
    .await;
    lptr_daemon::dial_session_by_id(&winner.daemon, &loser_id)
        .await
        .expect("the winner dials");
    wait_until("the loser Session drains on both ends", || {
        winner.drains(&loser_id) && loser.drains(&winner_id)
    })
    .await;

    let (code, table, stderr) = run(loser.dir.path(), &["point", "paths", &prefix]).await;
    assert_eq!(code, 0, "the paths command passes: {stderr}");
    let rows: Vec<&str> = table.lines().skip(1).collect();
    assert_eq!(
        rows.len(),
        2,
        "one active row and one draining row: {table}"
    );
    assert!(
        rows[0].starts_with("* local") && rows[0].trim_end().ends_with("yes"),
        "the active row reads yes: {table}"
    );
    assert!(
        rows[1].starts_with("  local") && rows[1].trim_end().ends_with("draining"),
        "the draining row reads draining: {table}"
    );

    let (code, json, stderr) = run(loser.dir.path(), &["point", "paths", &prefix, "--json"]).await;
    assert_eq!(code, 0, "the JSON form passes: {stderr}");
    let value: serde_json::Value = serde_json::from_str(&json).expect("the output is JSON");
    let flags: Vec<(serde_json::Value, serde_json::Value)> = value["paths"]
        .as_array()
        .expect("the paths are a list")
        .iter()
        .map(|row| (row["active"].clone(), row["draining"].clone()))
        .collect();
    assert_eq!(
        flags,
        vec![
            (serde_json::json!(true), serde_json::json!(false)),
            (serde_json::json!(false), serde_json::json!(true)),
        ],
        "the JSON flags of the active and the draining row: {json}"
    );
    drop(long);
}
