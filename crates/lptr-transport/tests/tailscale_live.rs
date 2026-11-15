#![allow(missing_docs)]
#![cfg(all(feature = "net-tailscale", unix))]
//! The connection paths of a node against a live tailnet.
//!
//! The other tests of this crate drive the connection steps of the
//! overlay through a test export. A revert of the call in a production
//! entry point therefore stays invisible to them. The tests of this
//! file take the production entry points instead.
//!
//! `TsnetDialTimeout` is the dial entry. `TsnetListenTracked` and its
//! accept loop are the accept entry. Two embedded nodes join one
//! control server, and one node dials the other one. Each side then
//! holds one connection record of the overlay.
//!
//! The tests also cover the lifecycle gate of the dial. The upstream
//! `Server.Dial` calls `Server.Start` (`tsnet.go:214`), and the
//! upstream forbids a start before or with a close (`tsnet.go:434`).
//! A dial in flight therefore holds the close of its node.
//!
//! Every test of this file needs the headscale fixture. A host without
//! that fixture is a broken host, so the lookup panics. A skip would
//! turn such a host into a green run.

use lptr_transport::DEFAULT_PORT;
use lptr_transport::stack::{NetworkStack, PeerSink, PeerUpdate};
use lptr_transport::tailscale::{
    NodeLog, TailscaleNode, accept_test_conn, arm_deferred_close_hold, arm_deferred_log_close_hold,
    arm_dial_hold, arm_drain_recheck_hold, conn_cleanup_total, conn_copy_exit_total,
    deferred_server_closes, fail_next_deferred_close, live_log_readers, log_file_closes,
    open_test_conn, pending_close_transfers, release_held_deferred_close,
    release_held_deferred_log_close, release_held_dial, release_held_drain_recheck,
    reuse_test_conn_number, server_close_starts, server_closes, test_conn_cleanups, tracked_conns,
    wait_for_held_deferred_close, wait_for_held_deferred_log_close, wait_for_held_dial,
    wait_for_held_drain_recheck,
};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

// The opt-in fixture log of the CLI tests serves this fixture too.
#[path = "../../lptr/tests/common/fixture_log.rs"]
mod fixture_log;

use fixture_log::{End, Tracked};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The port of the listen calls and the dial calls of the tests.
const PORT: u16 = DEFAULT_PORT;

/// The wait for the control server to answer on its port.
///
/// The control server makes its keys and its database at the start.
/// The bound covers that work on a loaded host.
const CONTROL_WAIT: Duration = Duration::from_secs(30);

/// The count of error output lines that a failure message carries.
const ERROR_OUTPUT_LINES: usize = 20;

/// The wait for one node to see the other node of the tailnet.
const PEER_WAIT: Duration = Duration::from_secs(60);

/// The wait for the listener record of the node.
const LISTEN_WAIT: Duration = Duration::from_secs(10);

/// The wait for one live connection of the tailnet.
const CONNECT_WAIT: Duration = Duration::from_secs(60);

/// The wait for the bytes of one live connection.
const BYTES_WAIT: Duration = Duration::from_secs(15);

/// The wait for the records of the overlay to drain.
const DRAIN_WAIT: Duration = Duration::from_secs(30);

/// The wait for one node close to return.
const CLOSE_WAIT: Duration = Duration::from_secs(30);

/// The wait for a held dial to return after its release.
///
/// The dial of the gate test never reaches the network: the close of
/// the node cancels it. The bound still covers the whole dial
/// deadline, so a build without the gate reports its own result.
const DIAL_WAIT: Duration = Duration::from_secs(60);

/// The wait for a node close that gives the close of its server away.
///
/// The dial of that test stands in its gate for the whole drain bound
/// of the overlay, two seconds. The close leaves that wait, and it
/// returns without the close of the server. The bound covers the drain
/// bound and a loaded host. It stays under the hold bound of the
/// overlay, thirty seconds.
const DRAIN_CLOSE_WAIT: Duration = Duration::from_secs(10);

/// The time that a step of another thread needs to finish.
///
/// A close that waits for a dial must still stand after this time.
const SETTLE: Duration = Duration::from_millis(400);

/// The wait for the report of a dial that gave a close away.
///
/// The last dial of a node hands the close of the server to a
/// goroutine of its own. The dial then returns at once. The bound
/// stays under the hold bound of the overlay, thirty seconds. A dial
/// that runs that close itself therefore misses this bound.
const DEFERRED_REPORT_WAIT: Duration = Duration::from_secs(10);

/// The wait for one line of a node to reach its log record.
///
/// The reader thread of this side takes the line from the pipe. It
/// then puts the line into the rings of the record. The bound covers
/// a loaded host, and it stays under the hold bound of the overlay.
const LOG_LINE_WAIT: Duration = Duration::from_secs(10);

/// The bound of the runtime shutdown of a test.
///
/// A failed run can leave an accept call on a blocking thread. The
/// drop of the runtime would then wait for that thread. The bound
/// gives the test binary its exit back.
const SHUTDOWN_BOUND: Duration = Duration::from_millis(500);

/// An address of the tailnet prefix of the fixture that no node owns.
///
/// The prefix `100.64.0.0/10` is the shared address space of the
/// carrier-grade NAT range. The fixture hands its nodes the low
/// addresses of that prefix, so nothing answers this one.
const UNROUTED_ADDRESS: &str = "100.64.0.99";

/// The mark that one live connection carries.
const MARK: &[u8] = b"live";

/// The text of the line that a failed deferred close writes.
///
/// `finishDeferredClose` of `go/looptier_node.go` writes it through
/// the log route of the node. No caller reads the error of that close.
const DEFERRED_FAILURE_MARK: &str = "the close of the node after its last dial failed";

/// Resolve the headscale test binary path.
///
/// The lookup reads `HEADSCALE_PATH` first. It then falls back to
/// `$HOME/.cache/looptier-test/net-env/headscale`.
///
/// The function panics when the binary is absent. Every test host
/// carries the fixture, so an absent binary is a broken host. A skip
/// would hide these tests and turn a broken host into a green run.
fn headscale_bin() -> std::path::PathBuf {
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
        "the headscale test fixture is absent. Set HEADSCALE_PATH to \
         the binary, or install it at \
         $HOME/.cache/looptier-test/net-env/headscale. Checked: {}",
        checked.join(", ")
    );
}

/// A running control server with two pre-authentication keys.
///
/// The server listens on a loopback port. It carries its own embedded
/// relay, so two nodes of one host reach each other.
struct ControlFixture {
    child: Child,
    url: String,
    key1: String,
    key2: String,
    /// The binary of the control server.
    bin: std::path::PathBuf,
    /// The configuration file of the control server.
    cfg: std::path::PathBuf,
    _dir: tempfile::TempDir,
    /// The facts of the server for the fixture log.
    tracked: Tracked,
}

impl ControlFixture {
    /// Start the control server and make two keys.
    ///
    /// One attempt takes a free loopback port. Another process of the
    /// host can take that port first, and the control server then
    /// fails. The function therefore runs a second attempt on a new
    /// port. The text of both attempts reaches the panic message.
    fn start() -> Self {
        match Self::try_start() {
            Ok(fixture) => fixture,
            Err(first) => match Self::try_start() {
                Ok(fixture) => fixture,
                Err(second) => panic!(
                    "the control server failed on two ports.\n\
                     --- the first attempt ---\n{first}\n\
                     --- the second attempt ---\n{second}"
                ),
            },
        }
    }

    /// Start one control server on one free loopback port.
    ///
    /// The probe socket holds the port until the start of the child.
    /// The drop of that socket stands right before the start, so the
    /// window for another process stays short.
    ///
    /// The wait for the port watches the child too. It ends at the
    /// exit of the child, and it ends at [`CONTROL_WAIT`]. The failure
    /// text names the wait that ended, the time of the wait, and the
    /// error output of the child. The caller then starts a new
    /// attempt.
    fn try_start() -> Result<Self, String> {
        let bin = headscale_bin();
        let dir = tempfile::TempDir::new().expect("the temporary directory must open");
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("the probe socket must bind");
        let port = listener
            .local_addr()
            .expect("the probe socket must carry an address")
            .port();
        let url = format!("http://127.0.0.1:{port}");
        let cfg_path = dir.path().join("config.yaml");
        let config = format!(
            "server_url: {url}\nlisten_addr: 127.0.0.1:{port}\n\
             metrics_listen_addr: 127.0.0.1:0\ngrpc_listen_addr: 127.0.0.1:0\n\
             disable_check_updates: true\n\
             noise:\n  private_key_path: {n}\nprivate_key_path: {p}\n\
             database:\n  type: sqlite3\n  sqlite:\n    path: {d}\n\
             unix_socket: {s}\nprefixes:\n  v4: 100.64.0.0/10\n  v6: fd7a:115c:a1e0::/48\n\
             ip_allocation:\n  type: sequential\nlog:\n  level: warn\n\
             dns:\n  base_domain: test.local\n  magic_dns: false\n  override_local_dns: false\n\
             \x20 nameservers:\n    global: []\n\
             derp:\n  server:\n    enabled: true\n    region_id: 999\n    region_code: test\n\
             \x20   region_name: Test\n    stun_listen_addr: 127.0.0.1:0\n\
             \x20   automatically_add_embedded_derp_region: true\n\
             \x20   private_key_path: {dk}\n",
            url = url,
            port = port,
            n = dir.path().join("noise.key").display(),
            p = dir.path().join("pk.key").display(),
            d = dir.path().join("hs.db").display(),
            s = dir.path().join("hs.sock").display(),
            dk = dir.path().join("derp.key").display(),
        );
        std::fs::write(&cfg_path, &config).expect("the configuration must write");

        // The failure message of the fixture carries the error output
        // of the control server. A file takes that output: a pipe
        // without a reader would hold the child at a full buffer.
        let error_path = dir.path().join("control.err");
        let error_file = std::fs::File::create(&error_path).expect("the error file must open");

        // The child binds the port at its start, so the probe socket
        // gives the port up here.
        drop(listener);
        let mut command = Command::new(&bin);
        command
            .args([
                "serve",
                "--config",
                cfg_path.to_str().expect("the path must be text"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::from(error_file));
        let mut child = command.spawn().expect("the control server must start");
        let tracked = Tracked::child(&command, &child)
            .listen(format!("127.0.0.1:{port}"))
            .config(&cfg_path);
        tracked.log_start();

        let start = Instant::now();
        loop {
            // A failed bind ends the child. The exit therefore ends
            // this wait, and a new attempt takes another port.
            if let Ok(Some(status)) = child.try_wait() {
                tracked.log_stop(End::of(status));
                return Err(format!(
                    "the control server of port {port} left with {status} \
                     after {:?}. The error output holds:\n{}",
                    start.elapsed(),
                    error_output(&error_path)
                ));
            }
            if std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
                break;
            }
            if start.elapsed() > CONTROL_WAIT {
                let _ = child.kill();
                tracked.log_stop(End::of_wait(child.wait()));
                return Err(format!(
                    "the control server of port {port} answered on no port \
                     inside CONTROL_WAIT ({CONTROL_WAIT:?}). The wait took \
                     {:?}. The error output holds:\n{}",
                    start.elapsed(),
                    error_output(&error_path)
                ));
            }
            std::thread::sleep(Duration::from_millis(200));
        }

        let (key1, key2) = match Self::make_keys(&bin, &cfg_path) {
            Ok(keys) => keys,
            Err(failure) => {
                let _ = child.kill();
                tracked.log_stop(End::of_wait(child.wait()));
                return Err(format!(
                    "{failure} The error output of the control server \
                     holds:\n{}",
                    error_output(&error_path)
                ));
            }
        };

        Ok(Self {
            child,
            url,
            key1,
            key2,
            bin,
            cfg: cfg_path,
            _dir: dir,
            tracked,
        })
    }

    /// Make the user and the two keys of one control server.
    fn make_keys(
        bin: &std::path::Path,
        cfg_path: &std::path::Path,
    ) -> Result<(String, String), String> {
        let cfg = cfg_path.to_str().expect("the path must be text");
        let _ = Command::new(bin)
            .args(["--config", cfg, "users", "create", "live-test"])
            .output()
            .expect("the user must enter the control server");
        Ok((create_key(bin, cfg)?, create_key(bin, cfg)?))
    }
}

impl ControlFixture {
    /// The node row of one hostname, as `nodes list --output json` gives
    /// it, or `None` when the control server holds no such node.
    ///
    /// The list call runs until `deadline` at most ([`output_until`]).
    /// The call panics when the list does not come in time.
    fn node_row(&self, name: &str, deadline: Instant) -> Option<serde_json::Value> {
        let cfg = self.cfg.to_str().expect("the path must be text");
        let mut command = Command::new(&self.bin);
        command.args(["--config", cfg, "nodes", "list", "--output", "json"]);
        let listed = output_until(command, deadline)
            .unwrap_or_else(|e| panic!("the node list must come from the control server: {e}"));
        let nodes: serde_json::Value =
            serde_json::from_slice(&listed.stdout).expect("the node list is JSON");
        nodes
            .as_array()
            .into_iter()
            .flatten()
            .find(|node| node["given_name"] == name || node["name"] == name)
            .cloned()
    }

    /// Delete the named node from the tailnet.
    ///
    /// The control server then drops the node from the network map of
    /// every other node.
    fn delete_node(&self, name: &str) {
        let cfg = self.cfg.to_str().expect("the path must be text");
        let listed = Command::new(&self.bin)
            .args(["--config", cfg, "nodes", "list", "--output", "json"])
            .output()
            .expect("the node list must come from the control server");
        let nodes: serde_json::Value =
            serde_json::from_slice(&listed.stdout).expect("the node list is JSON");
        let id = nodes
            .as_array()
            .into_iter()
            .flatten()
            .find(|node| node["given_name"] == name || node["name"] == name)
            .and_then(|node| match &node["id"] {
                serde_json::Value::Number(id) => id.as_u64(),
                serde_json::Value::String(id) => id.parse().ok(),
                _ => None,
            })
            .unwrap_or_else(|| panic!("the control server lists the node {name}: {nodes}"));
        let deleted = Command::new(&self.bin)
            .args([
                "--config",
                cfg,
                "nodes",
                "delete",
                "--identifier",
                &id.to_string(),
                "--force",
            ])
            .output()
            .expect("the delete must run");
        assert!(
            deleted.status.success(),
            "the control server deletes the node {name}: {}",
            String::from_utf8_lossy(&deleted.stderr)
        );
    }
}

impl Drop for ControlFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        self.tracked.log_stop(End::of_wait(self.child.wait()));
    }
}

/// Run `command` to its end, or until `deadline`, and give its output.
///
/// The child writes to two pipes. One thread per pipe reads it, so a full
/// pipe never holds the child. A child past the deadline gets a kill and
/// a wait, so it leaves no zombie. Its readers then end at the close of
/// the pipes. The answer is then an error.
fn output_until(mut command: Command, deadline: Instant) -> Result<std::process::Output, String> {
    use std::io::Read;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("the spawn failed: {e}"))?;
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut bytes);
            }
            bytes
        })
    };
    let stdout = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let stderr = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break Err("the call ran past its deadline".to_string());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(format!("the wait failed: {e}"));
            }
        }
    };
    let stdout = stdout.join().unwrap_or_default();
    let stderr = stderr.join().unwrap_or_default();
    status.map(|status| std::process::Output {
        status,
        stdout,
        stderr,
    })
}

/// A child past its deadline ends with an error at the deadline. A
/// child that ends in time gives its output.
///
/// The test needs no control server. `sleep 30` stands for a list call
/// that hangs.
///
/// Falsification: drop the deadline branch of `output_until`. The call
/// then waits 30 s for the child, and the time assertion goes RED.
#[test]
fn a_list_call_past_its_deadline_ends_at_the_deadline() {
    let started = Instant::now();
    let mut hung = Command::new("sleep");
    hung.arg("30");
    let late = output_until(hung, started + Duration::from_millis(300));
    assert!(late.is_err(), "the hung call fails: {late:?}");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the call ends near its deadline: {:?}",
        started.elapsed()
    );
    let mut quick = Command::new("echo");
    quick.arg("row");
    let output = output_until(quick, Instant::now() + Duration::from_secs(10))
        .expect("the quick call ends in time");
    assert!(output.status.success());
    assert_eq!(output.stdout, b"row\n");
}

/// Make one reusable pre-authentication key.
///
/// It gives the failure text back when the control server printed no
/// key. The caller then starts a new attempt.
fn create_key(bin: &std::path::Path, cfg: &str) -> Result<String, String> {
    let out = Command::new(bin)
        .args([
            "--config",
            cfg,
            "preauthkeys",
            "create",
            "--user",
            "1",
            "--reusable",
            "--expiration",
            "1h",
        ])
        .output()
        .expect("the key must come from the control server");
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .map(|l| l.trim())
        .find(|l| l.len() > 20 && !l.contains(' '))
        .map(|key| key.to_string())
        .ok_or_else(|| format!("the control server printed no key: {text}"))
}

/// Read the last lines of the error output of one control server.
///
/// The failure message of the fixture carries the text. A long file
/// gives its last lines alone: those lines name the failure.
fn error_output(path: &std::path::Path) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return "(no error output)".to_string();
    }
    lines[lines.len().saturating_sub(ERROR_OUTPUT_LINES)..].join("\n")
}

/// Wait until `ready` answers true, or until the bound passes.
fn wait_until(bound: Duration, ready: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if ready() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    ready()
}

/// Return the first IPv4 address of the node.
fn node_address(node: &TailscaleNode) -> String {
    node.get_ips()
        .into_iter()
        .find(|ip| ip.parse::<std::net::Ipv4Addr>().is_ok())
        .unwrap_or_else(|| panic!("the node must carry one tailnet address"))
}

/// Build one runtime for a test of the live paths.
///
/// The accept call, the dial call, and the close of a node each take
/// one worker.
fn test_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("the runtime must start")
}

/// Close one descriptor.
fn close_fd(fd: i32) {
    // SAFETY: the descriptor is open, and this test owns it.
    unsafe { libc::close(fd) };
}

/// A live dial and a live accept each take one record of the overlay.
///
/// Two nodes join one control server. One node listens, and the other
/// one dials it. The dial runs through `TsnetDialTimeout`, and the
/// accept runs through `TsnetListenTracked` and its accept loop. Each
/// side must put its connection under the record table of the
/// overlay, so the table count rises by two.
///
/// The test then forces a number reuse on the live listener record.
/// The accept closes the copy of the overlay after it reads the record
/// of a connection. A later connection can then take that number. Two
/// connections of the test stand back to back on that record. Each
/// one must keep its own record. The live connection must still carry
/// bytes after the step.
///
/// The accept must also name the peer. The record of the overlay
/// holds the connection of the tailnet. The address of that
/// connection names the node that dialed.
///
/// The close of the two nodes must drain what is left. The stack close
/// of a node aborts every endpoint of that node. Both copy goroutines
/// of each connection then end, and each record leaves the table.
///
/// Neither node holds a dial at the close, so each close takes the
/// immediate path. That path closes the log file of its node inside
/// the call. The counter of the overlay therefore rises by one when a
/// close returns.
///
/// Falsification (the immediate log file close): drop the
/// `noteLogFileClosed` call of `closeNode` in `go/looptier_node.go`.
/// The counter then stays at its value, and both file assertions
/// fail.
///
/// Falsification (the dial entry): call the upstream `newConn` from
/// `TsnetDialTimeout` in `go/looptier_dial.go`, in the place of
/// `trackDialedConn`. The dialed connection then takes the upstream
/// record, and the table count rises by one alone.
///
/// Falsification (the accept entry): send the connection directly
/// from `forwardAccepts` in `go/looptier_listener.go`, in the place of
/// the `forwardOne` call. The accepted connection then takes no record
/// of the overlay, and the table count rises by one alone.
///
/// Falsification (the peer of the accept): drop the
/// `accepted_peer_address` call of `listen` in `src/tailscale.rs`. The
/// accept then names no address, and the address assertion fails.
#[test]
fn lan_a_live_dial_and_a_live_accept_take_the_records_of_the_overlay() {
    let control = ControlFixture::start();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let listen_node = std::sync::Arc::new(
        TailscaleNode::join(
            dir.path().join("listen-node"),
            &control.url,
            &control.key1,
            "listen-node",
        )
        .expect("the listening node must join the fixture tailnet"),
    );
    let dial_node = TailscaleNode::join(
        dir.path().join("dial-node"),
        &control.url,
        &control.key2,
        "dial-node",
    )
    .expect("the dialing node must join the fixture tailnet");

    let target = node_address(&listen_node);
    assert!(
        wait_until(PEER_WAIT, || dial_node
            .peers_sync()
            .iter()
            .any(|p| p.address == target)),
        "the dialing node must see the listening node"
    );

    let records = tracked_conns();
    let cleanups = conn_cleanup_total();
    let exits = conn_copy_exit_total();
    let runtime = test_runtime();

    // The accept side runs on its own task. The listen call parks in
    // the accept of the overlay until the dial arrives.
    let accept_node = std::sync::Arc::clone(&listen_node);
    let accept = runtime.spawn(async move { accept_node.listen(PORT).await });
    assert!(
        wait_until(LISTEN_WAIT, || listen_node.listener_fd().is_some()),
        "the listen call must build the listener of the node"
    );
    let ld = listen_node
        .listener_fd()
        .expect("the node must hold its listener");

    let dial_target = target.clone();
    let dialed = runtime.block_on(async {
        let deadline = Instant::now() + CONNECT_WAIT;
        loop {
            match dial_node.dial(&dial_target, PORT).await {
                Ok(conn) => return conn,
                Err(e) => {
                    assert!(
                        Instant::now() < deadline,
                        "the dial must reach the peer: {e}"
                    );
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    });
    let accepted = runtime
        .block_on(async { tokio::time::timeout(CONNECT_WAIT, accept).await })
        .expect("the accept must return inside the bound")
        .expect("the accept task must not panic")
        .expect("the accept must give one connection");
    assert_eq!(
        accepted.peer_address.as_deref(),
        Some(node_address(&dial_node).as_str()),
        "the accept must name the tailnet address of the dialing node"
    );
    let accepted = accepted.conn;

    assert_eq!(
        tracked_conns(),
        records + 2,
        "the dial and the accept must each take one record"
    );

    // The connection must carry bytes in both directions.
    let (mut dialed, mut accepted) = (dialed, accepted);
    runtime.block_on(async {
        tokio::time::timeout(BYTES_WAIT, async {
            dialed.write_all(MARK).await.expect("the mark must write");
            dialed.flush().await.expect("the mark must leave the node");
            let mut buf = [0u8; 8];
            let n = accepted.read(&mut buf[..MARK.len()]).await;
            assert_eq!(
                n.expect("the accepted side must read the mark"),
                MARK.len(),
                "the accepted side must read the whole mark"
            );
            assert_eq!(&buf[..MARK.len()], MARK, "the mark must arrive unchanged");
        })
        .await
        .expect("the bytes must arrive inside the bound");
    });

    // The accept of a record frees the descriptor number of its
    // connection. A later connection can then take that number. The
    // two connections below force that case on the live listener
    // record. They stand back to back with the accept, so no
    // descriptor of the node takes the free number between them.
    //
    // The number of the inbound connection above is out of reach. The
    // node opens and closes its own descriptors between the accept
    // and any later step. One of them takes that number.
    let first = open_test_conn(ld).expect("the first connection must take the live listener");
    let first_fd = accept_test_conn(ld).expect("the accept must deliver the first connection");
    let reused = reuse_test_conn_number(ld)
        .expect("a second connection must take the number that the accept freed");
    assert_ne!(
        first.id, reused.id,
        "the two connections must carry two records"
    );
    assert_eq!(
        tracked_conns(),
        records + 4,
        "each connection of the live listener must take its own record"
    );

    let second_fd = accept_test_conn(ld).expect("the accept must deliver the second connection");
    close_fd(first_fd);
    assert!(
        wait_until(DRAIN_WAIT, || test_conn_cleanups(first.id) == 1),
        "the first connection must clean its own record up"
    );
    assert_eq!(
        test_conn_cleanups(reused.id),
        0,
        "the cleanup of the first connection must leave the second record alone"
    );

    // The live connection of the tailnet must carry bytes through the
    // whole step.
    runtime.block_on(async {
        tokio::time::timeout(BYTES_WAIT, async {
            dialed.write_all(MARK).await.expect("the mark must write");
            dialed.flush().await.expect("the mark must leave the node");
            let mut buf = [0u8; 8];
            let n = accepted.read(&mut buf[..MARK.len()]).await;
            assert_eq!(
                n.expect("the live connection must keep its record"),
                MARK.len(),
                "the live connection must still carry the whole mark"
            );
        })
        .await
        .expect("the live connection must still carry bytes");
    });

    close_fd(second_fd);
    close_fd(first.peer_fd);
    close_fd(reused.peer_fd);
    assert!(
        wait_until(DRAIN_WAIT, || tracked_conns() == records + 2),
        "both connections of the live listener must clean their records up"
    );

    // The two live connections stay open. The close of each node must
    // end them, so both records leave the table.
    //
    // Neither node holds a dial at this point. Each close therefore
    // takes the immediate path, and that path closes the log file of
    // its node inside the call. The counter of the overlay must rise
    // by one when a close returns.
    let files = log_file_closes();
    let (files_after_dial_node, files_after_listen_node) = runtime.block_on(async {
        tokio::time::timeout(CLOSE_WAIT, dial_node.close())
            .await
            .expect("the close of the dialing node must return inside the bound");
        let after_dial_node = log_file_closes();
        tokio::time::timeout(CLOSE_WAIT, listen_node.close())
            .await
            .expect("the close of the listening node must return inside the bound");
        (after_dial_node, log_file_closes())
    });
    let drained = wait_until(DRAIN_WAIT, || tracked_conns() == records);
    let final_exits = conn_copy_exit_total();
    let final_cleanups = conn_cleanup_total();
    runtime.shutdown_timeout(SHUTDOWN_BOUND);

    assert!(
        drained,
        "the close of a node must drain the records of its connections"
    );
    assert_eq!(
        files_after_dial_node,
        files + 1,
        "the close of the dialing node must close the log file of that node"
    );
    assert_eq!(
        files_after_listen_node,
        files + 2,
        "the close of the listening node must close the log file of that node"
    );
    assert_eq!(
        final_cleanups,
        cleanups + 4,
        "each of the four connections must clean up one time"
    );
    assert_eq!(
        final_exits,
        exits + 8,
        "each of the four connections must end both copy goroutines"
    );
}

/// A dial in flight holds the close of its node.
///
/// The upstream `Server.Dial` calls `Server.Start` (`tsnet.go:214`),
/// and the upstream forbids a start before or with a close
/// (`tsnet.go:434`). The endpoint of a late dial can also escape the
/// stack close of the node (`gvisor stack.go:1903`).
///
/// The gate of the overlay therefore admits a dial of a started node
/// alone, and it counts that dial. The close cancels the dial context
/// of the node first. It then waits for the count, and it closes the
/// server last. The dial reports the close of its node.
///
/// The hold puts the dial inside the gate. A wait on a timer would
/// pick that point by luck.
///
/// The mark of the overlay names a close of the server that began. It
/// must stand at its own value while the dial holds the close. The
/// close counter alone leaves that rule open. It rises after the call,
/// so a close in flight leaves it as it is.
///
/// Falsification (the gate): take the gate out of `TsnetDialTimeout`
/// in `go/looptier_dial.go`. Drop the `beginDial` call, the `endDial`
/// call, and the node context. The dial then carries
/// `context.Background()`, the close waits for nothing, and the dial
/// runs against the closed node.
///
/// Falsification (the wait): drop the `waitForDials` call from
/// `closeNode` in `go/looptier_node.go`. The close of the server then
/// begins while the dial stands in its gate, and the mark rises.
#[test]
fn lan_a_dial_in_flight_holds_the_close_of_its_node() {
    let control = ControlFixture::start();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let node = std::sync::Arc::new(
        TailscaleNode::join(
            dir.path().join("gate-node"),
            &control.url,
            &control.key1,
            "gate-node",
        )
        .expect("the node must join the fixture tailnet"),
    );

    let runtime = test_runtime();
    let starts = server_close_starts();
    let (held, close_waited, starts_held, dial_result, closed) = runtime.block_on(async {
        arm_dial_hold();
        let dial_node = std::sync::Arc::clone(&node);
        let dial = tokio::spawn(async move { dial_node.dial(UNROUTED_ADDRESS, PORT).await });
        let held = tokio::task::spawn_blocking(|| wait_for_held_dial(DIAL_WAIT))
            .await
            .unwrap_or(false);

        let close_node = std::sync::Arc::clone(&node);
        let close = tokio::spawn(async move { close_node.close().await });
        tokio::time::sleep(SETTLE).await;
        let close_waited = !close.is_finished();
        // The dial still stands in its gate here.
        let starts_held = server_close_starts();

        release_held_dial();
        let dial_result = tokio::time::timeout(DIAL_WAIT, dial).await;
        let closed = tokio::time::timeout(CLOSE_WAIT, close).await.is_ok();
        (held, close_waited, starts_held, dial_result, closed)
    });
    runtime.shutdown_timeout(SHUTDOWN_BOUND);

    assert!(held, "the dial must reach the window of its gate");
    assert_eq!(
        starts_held, starts,
        "the close of the server must not begin beside the dial of the gate"
    );
    assert!(
        close_waited,
        "the close of the node must wait for the dial in flight"
    );
    let outcome = dial_result
        .expect("the dial must return inside the bound")
        .expect("the dial task must not panic");
    let Err(error) = outcome else {
        panic!("a dial against the close of its node must fail");
    };
    assert!(
        error.to_string().contains("the node closed"),
        "the dial must report the close of its node, not a node failure: {error}"
    );
    assert!(closed, "the close must return inside its bound");
    assert_eq!(
        server_close_starts(),
        starts + 1,
        "the close of the node must close the server after the dial"
    );
}

/// A dial past the drain bound takes the close of the server.
///
/// The close of a node cancels the dial context. It then waits for the
/// dials of that node, and the wait carries `dialDrainBound`. A dial
/// can stand past that bound. The rule of the stack close still holds.
/// gVisor states that an endpoint of a call beside the stack close can
/// escape it (`stack.go:1901-1903`).
///
/// The close therefore leaves its wait without the close of the
/// server. It gives that close to the last dial of the node. The call
/// of the host program stays bounded. `Server.Close` then runs one
/// time, right after the dial.
///
/// That close runs on its own goroutine, so the dial itself returns at
/// once. A second hold keeps that goroutine before the close of the
/// server. The dial must report its result while that hold stands.
///
/// The hold keeps the dial in its gate for the whole drain bound. The
/// mark of the overlay names a close of the server that began. The
/// test therefore tells a close in flight from a close that never
/// ran.
///
/// Falsification (the drain bound): close the server after the drain
/// bound in `closeNode` of `go/looptier_node.go`, whatever
/// `waitForDials` reports. The mark then rises while the dial stands
/// in its gate.
///
/// Falsification (the goroutine): call `finishDeferredClose` directly
/// in `endDial` of `go/looptier_node.go`, in the place of the `go`
/// statement. The dial then stands in the hold of that close, and it
/// reports nothing inside `DEFERRED_REPORT_WAIT`.
#[test]
fn lan_a_dial_past_the_drain_bound_takes_the_close_of_the_server() {
    let control = ControlFixture::start();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let node = std::sync::Arc::new(
        TailscaleNode::join(
            dir.path().join("drain-node"),
            &control.url,
            &control.key1,
            "drain-node",
        )
        .expect("the node must join the fixture tailnet"),
    );

    let runtime = test_runtime();
    let starts = server_close_starts();
    let closes = server_closes();
    let (held, closed, starts_held, closes_held, at_deferred, dial_result) =
        runtime.block_on(async {
            arm_dial_hold();
            let dial_node = std::sync::Arc::clone(&node);
            let dial = tokio::spawn(async move { dial_node.dial(UNROUTED_ADDRESS, PORT).await });
            let held = tokio::task::spawn_blocking(|| wait_for_held_dial(DIAL_WAIT))
                .await
                .unwrap_or(false);

            // The dial keeps its place in the gate. The close of the
            // node therefore reaches the drain bound of the overlay.
            let close_node = std::sync::Arc::clone(&node);
            let close = tokio::spawn(async move { close_node.close().await });
            let closed = tokio::time::timeout(DRAIN_CLOSE_WAIT, close).await.is_ok();

            // The dial still stands in its gate here.
            let starts_held = server_close_starts();
            let closes_held = server_closes();

            // The second hold keeps the deferred close before the
            // close of the server. The arm stands before the release
            // of the dial, so no close can pass the hold point first.
            arm_deferred_close_hold();
            release_held_dial();
            let at_deferred =
                tokio::task::spawn_blocking(|| wait_for_held_deferred_close(DRAIN_CLOSE_WAIT))
                    .await
                    .unwrap_or(false);
            // The deferred close stands in its hold. The dial must
            // report its result all the same: that close belongs to a
            // goroutine of its own.
            let dial_result = tokio::time::timeout(DEFERRED_REPORT_WAIT, dial).await;
            release_held_deferred_close();
            (
                held,
                closed,
                starts_held,
                closes_held,
                at_deferred,
                dial_result,
            )
        });
    runtime.shutdown_timeout(SHUTDOWN_BOUND);

    assert!(held, "the dial must reach the window of its gate");
    assert!(
        closed,
        "the close of the node must return inside the drain bound"
    );
    assert!(
        at_deferred,
        "the deferred close of the node must reach its own window"
    );
    assert_eq!(
        starts_held, starts,
        "the close of the server must not begin beside the dial of the gate"
    );
    assert_eq!(
        closes_held, closes,
        "the close of the server must not return beside the dial of the gate"
    );

    let outcome = dial_result
        .expect("the dial must return inside the bound")
        .expect("the dial task must not panic");
    let Err(error) = outcome else {
        panic!("a dial against the close of its node must fail");
    };
    assert!(
        error.to_string().contains("the node closed"),
        "the dial must report the close of its node, not a node failure: {error}"
    );
    assert!(
        wait_until(DRAIN_WAIT, || server_closes() == closes + 1),
        "the last dial of the node must close the server one time"
    );
    assert_eq!(
        server_close_starts(),
        starts + 1,
        "the close of the server must begin one time"
    );
}

/// A dial that returns at the recheck leaves the close in the call.
///
/// The close of a node reaches the drain bound with a dial in flight.
/// It then rechecks the dial count of that node. A dial can return
/// between those two steps. The count is then zero, and the gate
/// admits no new dial. Nothing holds the close of the server, so that
/// close runs in the call of the host program.
///
/// The window between the drain bound and the recheck is short. No
/// timer of a test can reach it. A hold of the overlay puts the close
/// at that exact point, and the test releases the dial there.
///
/// The overlay counts each close of a server that it gives to the last
/// dial of a node. That count must stand here. The record of the node
/// leaves the record table with the close. No observer can therefore
/// read the pending close of that record.
///
/// Falsification: drop the zero-count branch of `deferServerClose` in
/// `go/looptier_node.go`. The function then gives the close away
/// whatever the dial count says. No dial comes after that point, so
/// the server never closes.
#[test]
fn lan_a_dial_that_returns_at_the_recheck_leaves_the_close_in_the_call() {
    let control = ControlFixture::start();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let node = std::sync::Arc::new(
        TailscaleNode::join(
            dir.path().join("recheck-node"),
            &control.url,
            &control.key1,
            "recheck-node",
        )
        .expect("the node must join the fixture tailnet"),
    );

    let runtime = test_runtime();
    let starts = server_close_starts();
    let closes = server_closes();
    let deferred = deferred_server_closes();
    let (held, at_recheck, dial_result, closed) = runtime.block_on(async {
        arm_dial_hold();
        let dial_node = std::sync::Arc::clone(&node);
        let dial = tokio::spawn(async move { dial_node.dial(UNROUTED_ADDRESS, PORT).await });
        let held = tokio::task::spawn_blocking(|| wait_for_held_dial(DIAL_WAIT))
            .await
            .unwrap_or(false);

        // The dial keeps its place in the gate, so the close of the
        // node reaches the drain bound. The second hold then keeps
        // that close before the recheck of the dial count.
        arm_drain_recheck_hold();
        let close_node = std::sync::Arc::clone(&node);
        let close = tokio::spawn(async move { close_node.close().await });
        let at_recheck =
            tokio::task::spawn_blocking(|| wait_for_held_drain_recheck(DRAIN_CLOSE_WAIT))
                .await
                .unwrap_or(false);

        // The dial returns inside the window of the recheck. Its own
        // return finds no pending close of the server.
        release_held_dial();
        let dial_result = tokio::time::timeout(DIAL_WAIT, dial).await;

        release_held_drain_recheck();
        let closed = tokio::time::timeout(CLOSE_WAIT, close).await.is_ok();
        (held, at_recheck, dial_result, closed)
    });
    runtime.shutdown_timeout(SHUTDOWN_BOUND);

    assert!(held, "the dial must reach the window of its gate");
    assert!(
        at_recheck,
        "the close of the node must reach the window of the recheck"
    );
    let outcome = dial_result
        .expect("the dial must return inside the bound")
        .expect("the dial task must not panic");
    let Err(error) = outcome else {
        panic!("a dial against the close of its node must fail");
    };
    assert!(
        error.to_string().contains("the node closed"),
        "the dial must report the close of its node, not a node failure: {error}"
    );
    assert!(closed, "the close must return inside its bound");
    assert_eq!(
        deferred_server_closes(),
        deferred,
        "the close of the server must stay in the call of the host program"
    );
    assert_eq!(
        server_close_starts(),
        starts + 1,
        "the close of the server must begin one time"
    );
    assert_eq!(
        server_closes(),
        closes + 1,
        "the close of the server must run one time and return"
    );
}

/// The last dial of two closes the server of the node.
///
/// A node carries several dials at one time. The close of that node
/// cancels the dial context, and it then waits for every dial. A dial
/// that stands past the drain bound takes the close of the server.
///
/// That close belongs to the last dial of the node alone. An earlier
/// return still leaves a dial inside the tsnet server. gVisor states
/// that an endpoint of a call beside the stack close can escape it
/// (`stack.go:1901-1903`).
///
/// The hold keeps two dials in the gate. The close of the node then
/// reaches the drain bound, and it gives the close of the server away.
/// The test releases one dial, and the close of the server must not
/// begin. It then releases the last dial, and the server must close.
///
/// That close runs on its own goroutine, so the last dial returns at
/// once. The test therefore waits for the count of the overlay.
///
/// `endDial` counts each transfer of a pending close before it starts
/// that goroutine. The count stands when a dial reports its result, so
/// the test needs no timer between the two dials.
///
/// Falsification: move the pending transfer of `endDial` in
/// `go/looptier_node.go` outside its zero-count condition. The first
/// dial then takes the close of the server, and the transfer count
/// rises after its report.
#[test]
fn lan_the_last_dial_of_two_closes_the_server_of_the_node() {
    let control = ControlFixture::start();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let node = std::sync::Arc::new(
        TailscaleNode::join(
            dir.path().join("two-dial-node"),
            &control.url,
            &control.key1,
            "two-dial-node",
        )
        .expect("the node must join the fixture tailnet"),
    );

    let runtime = test_runtime();
    let starts = server_close_starts();
    let closes = server_closes();
    let transfers = pending_close_transfers();
    let (
        held,
        closed,
        starts_held,
        first,
        starts_after_first,
        transfers_after_first,
        second,
        transfers_after_second,
    ) = runtime.block_on(async {
        // One arm holds one dial. The gate of the node therefore
        // carries two dials at one time.
        arm_dial_hold();
        arm_dial_hold();
        let (sender, mut results) = tokio::sync::mpsc::channel(2);
        for _ in 0..2 {
            let dial_node = std::sync::Arc::clone(&node);
            let done = sender.clone();
            tokio::spawn(async move {
                let outcome = dial_node.dial(UNROUTED_ADDRESS, PORT).await;
                let _ = done.send(outcome).await;
            });
        }
        drop(sender);
        let held = tokio::task::spawn_blocking(|| wait_for_held_dial(DIAL_WAIT))
            .await
            .unwrap_or(false);

        // Both dials keep their place in the gate. The close of
        // the node therefore reaches the drain bound.
        let close_node = std::sync::Arc::clone(&node);
        let close = tokio::spawn(async move { close_node.close().await });
        let closed = tokio::time::timeout(DRAIN_CLOSE_WAIT, close).await.is_ok();
        let starts_held = server_close_starts();

        // The first dial returns. The second one still stands in
        // the gate, so the close of the server must wait for it.
        //
        // `endDial` counts the transfer of the pending close before it
        // starts the goroutine of that close. The count therefore
        // stands when a dial reports its result.
        release_held_dial();
        let first = tokio::time::timeout(DIAL_WAIT, results.recv()).await;
        let starts_after_first = server_close_starts();
        let transfers_after_first = pending_close_transfers();

        release_held_dial();
        let second = tokio::time::timeout(DIAL_WAIT, results.recv()).await;
        let transfers_after_second = pending_close_transfers();
        (
            held,
            closed,
            starts_held,
            first,
            starts_after_first,
            transfers_after_first,
            second,
            transfers_after_second,
        )
    });
    // The close of the server runs on its own goroutine, after the
    // last dial of the node returned.
    let ran = wait_until(DRAIN_WAIT, || server_closes() == closes + 1);
    runtime.shutdown_timeout(SHUTDOWN_BOUND);

    assert!(held, "both dials must reach the window of the gate");
    assert!(
        closed,
        "the close of the node must return inside the drain bound"
    );
    assert_eq!(
        starts_held, starts,
        "the close of the server must not begin beside the dials of the gate"
    );
    for (outcome, name) in [(first, "first"), (second, "second")] {
        let result = outcome
            .unwrap_or_else(|_| panic!("the {name} dial must return inside the bound"))
            .unwrap_or_else(|| panic!("the {name} dial must report its result"));
        let Err(error) = result else {
            panic!("a dial against the close of its node must fail");
        };
        assert!(
            error.to_string().contains("the node closed"),
            "the {name} dial must report the close of its node: {error}"
        );
    }
    assert_eq!(
        transfers_after_first, transfers,
        "the first dial of two must not take the close of the server"
    );
    assert_eq!(
        starts_after_first, starts,
        "the first dial of two must not close the server"
    );
    assert_eq!(
        transfers_after_second,
        transfers + 1,
        "the last dial of the node must take the close of the server"
    );
    assert!(ran, "the last dial of the node must close the server");
    assert_eq!(
        server_close_starts(),
        starts + 1,
        "the close of the server must begin one time"
    );
}

/// The deferred close of a node ends its log route last.
///
/// A dial can stand past the drain bound of the overlay. The close of
/// the node then gives the close of the server away. The last dial of
/// that node runs it, on a goroutine of its own. That goroutine owns
/// the log file of the node.
///
/// The order of the two steps is fixed. `Server.Close` writes its last
/// lines through the log route of the node. A failed close of that
/// path also writes one line: no caller reads its error. The log file
/// must therefore close after the close of the server. It closes one
/// time, and the reader thread of this side then reads its end of
/// file.
///
/// The test drives that order with two hooks of the overlay. One hook
/// makes the deferred close report a failure, so the failure line
/// exists. A real close of a live server rarely fails. The second hook
/// holds the goroutine between the close of the server and the close
/// of the log file. No timer of a test can reach that window.
///
/// Falsification (the immediate close): close the log file of
/// `closeNode` in `go/looptier_node.go` whatever `deferred` says. The
/// file then closes before the deferred close, and the failure line
/// reaches no reader.
///
/// Falsification (the deferred close): drop the log file close of
/// `finishDeferredClose` in `go/looptier_node.go`. The file then stays
/// open, and the reader thread of this side never ends.
///
/// Falsification (the failure line): drop the `Logf` call of
/// `finishDeferredClose` in `go/looptier_node.go`. The failed close
/// then reaches no log route.
#[test]
fn lan_the_deferred_close_of_a_node_ends_its_log_route_last() {
    let control = ControlFixture::start();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let readers = live_log_readers();
    let log = std::sync::Arc::new(NodeLog::with_secret(&control.url, &control.key1));
    let node = std::sync::Arc::new(
        TailscaleNode::join_with_log(
            dir.path().join("log-order-node"),
            &control.url,
            &control.key1,
            "log-order-node",
            std::sync::Arc::clone(&log),
        )
        .expect("the node must join the fixture tailnet"),
    );
    assert_eq!(
        live_log_readers(),
        readers + 1,
        "the node must hold one log reader thread"
    );

    let runtime = test_runtime();
    let closes = server_closes();
    let deferred = deferred_server_closes();
    let file_closes = log_file_closes();
    let (held, closed, dial_result, at_log_hold, closes_at_hold, files_at_hold, failure_seen) =
        runtime.block_on(async {
            arm_dial_hold();
            let dial_node = std::sync::Arc::clone(&node);
            let dial = tokio::spawn(async move { dial_node.dial(UNROUTED_ADDRESS, PORT).await });
            let held = tokio::task::spawn_blocking(|| wait_for_held_dial(DIAL_WAIT))
                .await
                .unwrap_or(false);

            // The deferred close must report a failure, so the overlay
            // writes its failure line. The hold then keeps that close
            // between the close of the server and the close of the log
            // file. Both hooks stand before the close of the node.
            fail_next_deferred_close();
            arm_deferred_log_close_hold();

            // The dial keeps its place in the gate. The close of the
            // node therefore reaches the drain bound of the overlay.
            // It then gives the close of the server away.
            let close_node = std::sync::Arc::clone(&node);
            let close = tokio::spawn(async move { close_node.close().await });
            let closed = tokio::time::timeout(DRAIN_CLOSE_WAIT, close).await.is_ok();

            release_held_dial();
            let dial_result = tokio::time::timeout(DIAL_WAIT, dial).await;

            let at_log_hold =
                tokio::task::spawn_blocking(|| wait_for_held_deferred_log_close(DRAIN_WAIT))
                    .await
                    .unwrap_or(false);
            // The close of the server returned at this point, and the
            // log file of the node is still open.
            let closes_at_hold = server_closes();
            let files_at_hold = log_file_closes();
            let poll_log = std::sync::Arc::clone(&log);
            let failure_seen = tokio::task::spawn_blocking(move || {
                wait_until(LOG_LINE_WAIT, || {
                    poll_log
                        .recent()
                        .iter()
                        .any(|line| line.contains(DEFERRED_FAILURE_MARK))
                })
            })
            .await
            .unwrap_or(false);

            release_held_deferred_log_close();
            (
                held,
                closed,
                dial_result,
                at_log_hold,
                closes_at_hold,
                files_at_hold,
                failure_seen,
            )
        });
    let file_closed = wait_until(DRAIN_WAIT, || log_file_closes() == file_closes + 1);
    let readers_ended = wait_until(DRAIN_WAIT, || live_log_readers() == readers);
    runtime.shutdown_timeout(SHUTDOWN_BOUND);

    assert!(held, "the dial must reach the window of its gate");
    assert!(
        closed,
        "the close of the node must return inside the drain bound"
    );
    assert_eq!(
        deferred_server_closes(),
        deferred + 1,
        "the close of the node must go to the last dial of that node"
    );
    let outcome = dial_result
        .expect("the dial must return inside the bound")
        .expect("the dial task must not panic");
    assert!(
        outcome.is_err(),
        "a dial against the close of its node must fail"
    );
    assert!(
        at_log_hold,
        "the deferred close must reach the window before its log file close"
    );
    assert_eq!(
        closes_at_hold,
        closes + 1,
        "the close of the server must return before the log file closes"
    );
    assert_eq!(
        files_at_hold, file_closes,
        "the log file must stay open until the close of the server returned"
    );
    assert!(
        failure_seen,
        "the failure of the deferred close must reach the log route of the node"
    );
    assert!(file_closed, "the deferred close must close the log file");
    assert_eq!(
        log_file_closes(),
        file_closes + 1,
        "the log file of the node must close one time"
    );
    assert!(
        readers_ended,
        "the log reader thread of the node must end at the end of file"
    );
}

/// The wait for the reader thread of a peer watch to end after the close
/// of its node.
const WATCH_END_WAIT: Duration = Duration::from_secs(20);

/// The margin of the close of a watched node over a plain close.
///
/// A watch that held the local API server of its node held the close.
/// The close then waited five seconds, the shutdown bound of that server.
const WATCHED_CLOSE_MARGIN: Duration = Duration::from_secs(2);

/// Start a peer watch of `node` whose updates arrive on the receiver.
///
/// Each update gives the addresses of its peers. The end of the reader
/// thread drops the sender, so the receiver then reads a disconnect.
fn watch_addresses(node: &TailscaleNode) -> std::sync::mpsc::Receiver<Vec<String>> {
    let (sender, updates) = std::sync::mpsc::channel();
    let sender = std::sync::Mutex::new(sender);
    assert!(
        node.watch_peers(PeerSink::new(move |update: PeerUpdate| {
            let addresses = update.peers.into_iter().map(|peer| peer.address).collect();
            let _ = sender.lock().expect("the sender").send(addresses);
        })),
        "the node offers a peer watch"
    );
    updates
}

/// Read updates until the reader thread ends, inside `bound`.
///
/// The answer is whether the thread ended. Updates after the close do
/// not matter.
fn watch_ends(updates: &std::sync::mpsc::Receiver<Vec<String>>, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    loop {
        match updates.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(_) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return true,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => return false,
        }
    }
}

/// The peer watch of a node holds no close. A watched node closes as
/// fast as a plain node, and the reader thread of the watch ends.
///
/// Falsification: drop the call of `endPeerWatches` in
/// `TsnetCloseAlways`. The bus watch then holds the local API server of
/// the node. The close waits five seconds, and the thread never ends.
#[test]
fn lan_a_watched_node_closes_as_fast_as_a_plain_node() {
    let control = ControlFixture::start();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let watched = TailscaleNode::join(
        dir.path().join("watched-node"),
        &control.url,
        &control.key1,
        "watched-node",
    )
    .expect("the watched node must join the fixture tailnet");
    let plain = TailscaleNode::join(
        dir.path().join("plain-node"),
        &control.url,
        &control.key2,
        "plain-node",
    )
    .expect("the plain node must join the fixture tailnet");
    let updates = watch_addresses(&watched);
    updates
        .recv_timeout(PEER_WAIT)
        .expect("the watch gives the first report");

    let runtime = test_runtime();
    let started = Instant::now();
    runtime.block_on(plain.close());
    let plain_close = started.elapsed();
    let started = Instant::now();
    runtime.block_on(watched.close());
    let watched_close = started.elapsed();
    let ended = watch_ends(&updates, WATCH_END_WAIT);
    drop(watched);
    drop(plain);
    runtime.shutdown_timeout(SHUTDOWN_BOUND);
    assert!(
        ended,
        "the reader thread of the peer watch ends with its node \
         (closes: plain {plain_close:?}, watched {watched_close:?})"
    );
    assert!(
        watched_close < plain_close + WATCHED_CLOSE_MARGIN,
        "the peer watch holds no close: watched {watched_close:?}, plain {plain_close:?}"
    );
}

/// Wait for an update of the watch that `found` accepts, inside
/// [`PEER_WAIT`]. Every update so far reaches the panic message.
fn wait_for_update(
    updates: &std::sync::mpsc::Receiver<Vec<String>>,
    what: &str,
    found: impl Fn(&[String]) -> bool,
) {
    let deadline = Instant::now() + PEER_WAIT;
    let mut seen = Vec::new();
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let addresses = updates
            .recv_timeout(left)
            .unwrap_or_else(|error| panic!("the watch reports {what} ({error}); seen {seen:?}"));
        let done = found(&addresses);
        seen.push(addresses);
        if done {
            return;
        }
    }
}

/// The peer watch of a node follows the tailnet through the IPN bus of
/// the node. A peer that joins appears in an update. A peer that the
/// control server deletes leaves the next one. The close of the node
/// ends the reader thread.
///
/// Falsification: let the goroutine of `TsnetWatchPeers` skip the write
/// of each frame. The watch then reports nothing, and the case goes RED.
#[test]
fn lan_the_peer_watch_follows_a_join_a_removal_and_the_close() {
    let control = ControlFixture::start();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let watched = TailscaleNode::join(
        dir.path().join("watching-node"),
        &control.url,
        &control.key1,
        "watching-node",
    )
    .expect("the watching node must join the fixture tailnet");
    let updates = watch_addresses(&watched);
    let peer = TailscaleNode::join(
        dir.path().join("peer-node"),
        &control.url,
        &control.key2,
        "peer-node",
    )
    .expect("the peer node must join the fixture tailnet");
    let address = node_address(&peer);
    wait_for_update(&updates, "the added peer", |addresses| {
        addresses.contains(&address)
    });

    control.delete_node("peer-node");
    wait_for_update(&updates, "the removed peer", |addresses| {
        !addresses.contains(&address)
    });

    let runtime = test_runtime();
    runtime.block_on(watched.close());
    let ended = watch_ends(&updates, WATCH_END_WAIT);
    runtime.block_on(peer.close());
    drop(watched);
    drop(peer);
    runtime.shutdown_timeout(SHUTDOWN_BOUND);
    assert!(ended, "the reader thread of the watch ends with its node");
}

/// The wait for a node to join the tailnet of the fixture.
const JOIN_WAIT: Duration = Duration::from_secs(60);

/// The wait for the requests of a new control client.
const CLIENT_WAIT: Duration = Duration::from_secs(20);

/// The bound of one login call or one end call of a test.
const CALL_BOUND: Duration = Duration::from_secs(20);

/// The text that starts the login error of a node.
const LOGIN_ERROR_PREFIX: &str = "You are logged out. The last login error was:";

/// A recording proxy in front of the control server of the fixture.
///
/// The proxy takes each connection of a node. It records the first
/// request line, and it then copies the bytes both ways to the control
/// server. A node with the URL of the proxy sends every control request
/// through it. A new control client first fetches the server key with
/// `GET /key`. It then opens its noise connection with `/ts2021`, and
/// its register request runs inside that connection. The relay of the
/// control server keeps its own port, so relay traffic does not pass
/// the proxy.
struct RequestRecorder {
    /// The control URL that names the proxy.
    url: String,
    /// The first request line of each connection, in order.
    lines: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    /// The address of the proxy, for the stop.
    addr: std::net::SocketAddr,
    /// The accept loop ends at its next connection.
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The thread of the accept loop.
    accept: Option<std::thread::JoinHandle<()>>,
}

impl RequestRecorder {
    /// Start a proxy for the control server at `upstream_url`.
    fn start(upstream_url: &str) -> Self {
        let upstream = upstream_url.trim_start_matches("http://").to_string();
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("the proxy socket must bind");
        let addr = listener.local_addr().expect("the proxy carries an address");
        let lines = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let accept = {
            let lines = std::sync::Arc::clone(&lines);
            let stop = std::sync::Arc::clone(&stop);
            std::thread::spawn(move || {
                for conn in listener.incoming() {
                    if stop.load(std::sync::atomic::Ordering::SeqCst) {
                        break;
                    }
                    let Ok(conn) = conn else { continue };
                    let lines = std::sync::Arc::clone(&lines);
                    let upstream = upstream.clone();
                    std::thread::spawn(move || relay(conn, &upstream, &lines));
                }
            })
        };
        Self {
            url: format!("http://{addr}"),
            lines,
            addr,
            stop,
            accept: Some(accept),
        }
    }

    /// The first request lines so far.
    fn lines(&self) -> Vec<String> {
        self.lines
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The count of first request lines that contain `needle`.
    fn count(&self, needle: &str) -> usize {
        self.lines()
            .iter()
            .filter(|line| line.contains(needle))
            .count()
    }
}

impl Drop for RequestRecorder {
    /// Stop the accept loop, and wait for it within [`RELAY_JOIN_WAIT`].
    ///
    /// A loop that does not end in time stays detached.
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        // One connection wakes the accept loop, and the loop then ends.
        let _ = std::net::TcpStream::connect_timeout(&self.addr, RELAY_JOIN_WAIT);
        if let Some(accept) = self.accept.take() {
            join_within(accept, RELAY_JOIN_WAIT);
        }
    }
}

/// The longest idle time of one relayed connection.
///
/// A read or a write that waits longer ends the copy of the relay. The
/// value stands above the keep-alive step of the control server.
const RELAY_IDLE: Duration = Duration::from_secs(120);

/// The wait for one thread of the proxy to end.
const RELAY_JOIN_WAIT: Duration = Duration::from_secs(5);

/// Join `thread` within `bound`, or leave it detached.
fn join_within(thread: std::thread::JoinHandle<()>, bound: Duration) {
    let deadline = Instant::now() + bound;
    while !thread.is_finished() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    if thread.is_finished() {
        let _ = thread.join();
    }
}

/// Relay one connection of a node to the control server.
///
/// The relay reads the first line, records it, and sends it on. It
/// then copies the bytes both ways until each side ends.
fn relay(mut client: std::net::TcpStream, upstream: &str, lines: &std::sync::Mutex<Vec<String>>) {
    use std::io::{Read, Write};
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    let _ = client.set_read_timeout(Some(Duration::from_secs(10)));
    while head.len() < 4096 {
        match client.read(&mut byte) {
            Ok(1) => {
                head.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            _ => return,
        }
    }
    let _ = client.set_read_timeout(None);
    lines
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(String::from_utf8_lossy(&head).trim_end().to_string());
    let Ok(mut server) = std::net::TcpStream::connect(upstream) else {
        return;
    };
    for socket in [&client, &server] {
        let _ = socket.set_read_timeout(Some(RELAY_IDLE));
        let _ = socket.set_write_timeout(Some(RELAY_IDLE));
    }
    if server.write_all(&head).is_err() {
        return;
    }
    let (Ok(mut client_in), Ok(mut server_out)) = (client.try_clone(), server.try_clone()) else {
        return;
    };
    let upward = std::thread::spawn(move || {
        let _ = std::io::copy(&mut client_in, &mut server_out);
        let _ = server_out.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut server, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Write);
    join_within(upward, RELAY_JOIN_WAIT);
}

/// The wait for a change of the node row at the control server.
const REGISTER_WAIT: Duration = Duration::from_secs(20);

/// The time of a node row field as seconds since the epoch.
fn row_secs(value: &serde_json::Value) -> f64 {
    let seconds = value["seconds"]
        .as_f64()
        .or_else(|| value["seconds"].as_str().and_then(|s| s.parse().ok()))
        .unwrap_or(0.0);
    seconds + value["nanos"].as_f64().unwrap_or(0.0) / 1e9
}

/// The last-seen time of a node row, as seconds since the epoch.
fn last_seen_of(row: &serde_json::Value) -> f64 {
    row_secs(&row["last_seen"])
}

/// A wall clock time as seconds since the epoch.
fn epoch_secs(time: std::time::SystemTime) -> f64 {
    time.duration_since(std::time::UNIX_EPOCH)
        .expect("the clock stands past the epoch")
        .as_secs_f64()
}

/// Wait until the row of `host` meets `ready`, and return it.
///
/// Each list call runs under what is left of the bound. The loop checks
/// the bound before it takes a row and before it sleeps again. The call
/// panics with the last row when the bound passes.
fn wait_for_row(
    control: &ControlFixture,
    host: &str,
    bound: Duration,
    ready: impl Fn(&serde_json::Value) -> bool,
) -> serde_json::Value {
    let deadline = Instant::now() + bound;
    loop {
        let row = control
            .node_row(host, deadline)
            .expect("the control server holds the node");
        assert!(
            Instant::now() < deadline,
            "the row of {host} must change within {bound:?}: {row}"
        );
        if ready(&row) {
            return row;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Wait until the last-seen time of `host` stands still, and return it.
///
/// The control server moves the time at each session event. A join
/// can bring a late event, so the test waits until two reads one second
/// apart agree. The wait ends at [`REGISTER_WAIT`]. Each list call runs
/// under what is left of it. The loop checks it before it takes a time
/// and before it sleeps again.
fn quiet_last_seen(control: &ControlFixture, host: &str) -> f64 {
    let deadline = Instant::now() + REGISTER_WAIT;
    let read = || {
        let seen = last_seen_of(
            &control
                .node_row(host, deadline)
                .expect("the control server holds the node"),
        );
        assert!(
            Instant::now() < deadline,
            "the last-seen time of {host} must stand still within {REGISTER_WAIT:?}"
        );
        seen
    };
    let mut before = read();
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let now = read();
        if now == before {
            return now;
        }
        before = now;
    }
}

/// The end of a key login builds a new control client without the key.
///
/// A node logs in with a key through the recording proxy, and it joins.
/// The end of the login must then start a new control client. The
/// proxy thus sees one more key fetch and one more noise connection.
/// That connection carries the register request of the new client. The
/// node then reads joined again with its node key. The old client keeps
/// the key in each of its later register requests, so only the new
/// client drops it.
///
/// The control server must see the login of the new client. The body
/// of a register request is encrypted, and the control server logs no
/// line for a known node key. The test therefore reads the node row.
/// The last-seen time moves at each session event of the node. The test
/// waits until it stands still, and then starts the end. After the end
/// the row must show a session event past that start. The node must be
/// online with the same node key.
///
/// The end keeps the exact scrub of the login secret. The shape scrub
/// already covers the key of the fixture. The test therefore puts a
/// secret of no known shape in the slot. A line with that secret loses
/// it until the wipe of the caller.
///
/// Falsification (the end): let `TsnetEndKeyLogin` in
/// `go/looptier_login.go` answer 0 with no start. No new control client
/// comes, and the client assertion goes RED.
///
/// Falsification (the login): let `TsnetEndKeyLogin` fetch the server
/// key and open a `/ts2021` connection itself, with no start. The proxy
/// then sees both requests, but the control server sees no login. The
/// row assertion goes RED.
///
/// Falsification (the scrub): let `end_login_with_key` in
/// `src/tailscale.rs` wipe the secret after a good end. The scrub
/// assertion goes RED.
#[test]
fn lan_the_end_of_a_key_login_starts_a_new_control_client() {
    use lptr_transport::stack::{LoginTarget, StackState};
    let control = ControlFixture::start();
    let proxy = RequestRecorder::start(&control.url);
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let host = "key-end-node";
    let log = std::sync::Arc::new(NodeLog::new(&proxy.url));
    let node = TailscaleNode::start_with_log(
        dir.path().join(host),
        &proxy.url,
        host,
        std::sync::Arc::clone(&log),
    )
    .expect("the node must start against the proxy");
    let target = LoginTarget {
        control_url: &proxy.url,
        hostname: host,
    };
    node.login_with_key(&control.key1, target, CALL_BOUND)
        .expect("the node takes the key");
    assert!(
        wait_until(JOIN_WAIT, || node.state_sync() == StackState::Joined),
        "the node joins with the key: {:?}",
        node.state_sync()
    );
    let key_row = control
        .node_row(host, Instant::now() + REGISTER_WAIT)
        .expect("the control server holds the node");
    let fetches = proxy.count("GET /key");
    let noise = proxy.count(" /ts2021");
    assert!(
        fetches >= 1 && noise >= 1,
        "the proxy saw the clients of the login: {:?}",
        proxy.lines()
    );

    let odd = "odd-key-7788";
    log.set_login_secret(odd);
    let quiet = quiet_last_seen(&control, host);
    let end_started = epoch_secs(std::time::SystemTime::now());
    assert!(
        quiet < end_started,
        "the row was quiet before the end: {quiet} {end_started}"
    );
    node.end_login_with_key(None, CALL_BOUND)
        .expect("the node ends the login");
    assert!(
        wait_until(CLIENT_WAIT, || proxy.count("GET /key") > fetches
            && proxy.count(" /ts2021") > noise),
        "the end starts a new control client: {:?}",
        proxy.lines()
    );
    assert!(
        wait_until(JOIN_WAIT, || node.state_sync() == StackState::Joined),
        "the node joins again with its node key: {:?}",
        node.state_sync()
    );
    // The control server saw the new client log in. The row of the node
    // shows a session event after the start of the end. The node is
    // online, and its node key stays.
    let row = wait_for_row(&control, host, REGISTER_WAIT, |row| {
        last_seen_of(row) >= end_started && row["online"] == true
    });
    assert_eq!(
        row["node_key"], key_row["node_key"],
        "the new client logs in with the node key"
    );

    log.record(&format!("control: echo {odd}"));
    assert!(
        log.recent().iter().all(|line| !line.contains(odd)),
        "the scrub stays after the end: {:?}",
        log.recent()
    );
    node.clear_login_secret();
    log.record(&format!("control: echo {odd}"));
    assert!(
        log.recent().iter().any(|line| line.contains(odd)),
        "the wipe of the caller ends the scrub"
    );

    let runtime = test_runtime();
    runtime
        .block_on(async { tokio::time::timeout(CLOSE_WAIT, node.close()).await })
        .expect("the node closes within CLOSE_WAIT");
    drop(node);
    runtime.shutdown_timeout(SHUTDOWN_BOUND);
}

/// A status read of a node keeps the error of a refused key, without
/// the key.
///
/// The node runs against the fixture and waits for a login. The test
/// puts a key of no known shape in its record, as a login with a key
/// does. The end of a refused login then hands the node a login error
/// that echoes the key. The public status read and the state read
/// carry that error, and neither carries the key.
///
/// Falsification: drop the `StatusFilter::apply` call of
/// `TailscaleNode::status_json`. The read then carries no kept error,
/// and the error assertion goes RED.
#[test]
fn lan_a_status_read_keeps_the_refusal_without_the_key() {
    use lptr_transport::stack::StackState;
    let control = ControlFixture::start();
    let dir = tempfile::TempDir::new().expect("the temporary directory must open");
    let host = "refused-node";
    let key = "odd-key-0123";
    let log = std::sync::Arc::new(NodeLog::new(&control.url));
    let node = TailscaleNode::start_with_log(
        dir.path().join(host),
        &control.url,
        host,
        std::sync::Arc::clone(&log),
    )
    .expect("the node must start against the fixture");
    log.set_login_secret(key);
    let refusal = format!("{LOGIN_ERROR_PREFIX} invalid key {key}");
    node.end_login_with_key(Some(&refusal), CALL_BOUND)
        .expect("the node ends the login");

    let status = node.status_json().expect("the node gives a status");
    assert!(
        !status.to_string().contains(key),
        "the status holds no key: {status}"
    );
    let health: Vec<String> = status["Health"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| item.as_str().map(str::to_string))
        .collect();
    assert!(
        health
            .iter()
            .any(|text| text.starts_with(LOGIN_ERROR_PREFIX) && text.contains("invalid key ***")),
        "the read keeps the refusal: {health:?}"
    );
    match node.state_sync() {
        StackState::Error(text) => {
            assert!(text.starts_with(LOGIN_ERROR_PREFIX), "{text}");
            assert!(!text.contains(key), "the state word holds no key: {text}");
        }
        other => panic!("the kept refusal reads error: {other:?}"),
    }

    let runtime = test_runtime();
    runtime
        .block_on(async { tokio::time::timeout(CLOSE_WAIT, node.close()).await })
        .expect("the node closes within CLOSE_WAIT");
    drop(node);
    runtime.shutdown_timeout(SHUTDOWN_BOUND);
}
