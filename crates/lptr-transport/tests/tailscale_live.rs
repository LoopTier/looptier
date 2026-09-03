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
use lptr_transport::stack::NetworkStack;
use lptr_transport::tailscale::{
    TailscaleNode, accept_test_conn, arm_dial_hold, arm_drain_recheck_hold, conn_cleanup_total,
    conn_copy_exit_total, deferred_server_closes, open_test_conn, release_held_dial,
    release_held_drain_recheck, reuse_test_conn_number, server_close_starts, server_closes,
    test_conn_cleanups, tracked_conns, wait_for_held_dial, wait_for_held_drain_recheck,
};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The port of the listen calls and the dial calls of the tests.
const PORT: u16 = DEFAULT_PORT;

/// The wait for the control server to answer on its port.
const CONTROL_WAIT: Duration = Duration::from_secs(15);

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
    _dir: tempfile::TempDir,
}

impl ControlFixture {
    /// Start the control server and make two keys.
    fn start() -> Self {
        let bin = headscale_bin();
        let dir = tempfile::TempDir::new().expect("the temporary directory must open");
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("the probe socket must bind");
        let port = listener
            .local_addr()
            .expect("the probe socket must carry an address")
            .port();
        drop(listener);
        let url = format!("http://127.0.0.1:{port}");
        let cfg_path = dir.path().join("config.yaml");
        let config = format!(
            "server_url: {url}\nlisten_addr: 127.0.0.1:{port}\n\
             metrics_listen_addr: 127.0.0.1:0\ngrpc_listen_addr: 127.0.0.1:0\n\
             noise:\n  private_key_path: {n}\nprivate_key_path: {p}\n\
             database:\n  type: sqlite3\n  sqlite:\n    path: {d}\n\
             unix_socket: {s}\nprefixes:\n  v4: 100.64.0.0/10\n  v6: fd7a:115c:a1e0::/48\n\
             ip_allocation:\n  type: sequential\nlog:\n  level: warn\n\
             dns:\n  base_domain: test.local\n  magic_dns: false\n  override_local_dns: false\n\
             \x20 nameservers:\n    global: []\n\
             derp:\n  server:\n    enabled: true\n    region_id: 999\n    region_code: test\n\
             \x20   region_name: Test\n    stun_listen_addr: 0.0.0.0:0\n\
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

        let mut child = Command::new(&bin)
            .args([
                "serve",
                "--config",
                cfg_path.to_str().expect("the path must be text"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the control server must start");

        let deadline = Instant::now() + CONTROL_WAIT;
        loop {
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the control server did not answer on its port");
            }
            if std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }

        let cfg = cfg_path.to_str().expect("the path must be text");
        let _ = Command::new(&bin)
            .args(["--config", cfg, "users", "create", "live-test"])
            .output()
            .expect("the user must enter the control server");
        let key1 = create_key(&bin, cfg);
        let key2 = create_key(&bin, cfg);

        Self {
            child,
            url,
            key1,
            key2,
            _dir: dir,
        }
    }
}

impl Drop for ControlFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Make one reusable pre-authentication key.
fn create_key(bin: &std::path::Path, cfg: &str) -> String {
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
        .unwrap_or_else(|| panic!("the control server printed no key: {text}"))
        .to_string()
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
/// The forwarding step closes its own copy of the descriptor number
/// of each connection. A later connection can then take that number.
/// Two connections of the test stand back to back on that record.
/// Each one must keep its own record. The live connection must still
/// carry bytes after the step.
///
/// The close of the two nodes must drain what is left. The stack close
/// of a node aborts every endpoint of that node. Both copy goroutines
/// of each connection then end, and each record leaves the table.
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
#[test]
fn a_live_dial_and_a_live_accept_take_the_records_of_the_overlay() {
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

    // The forwarding step of a listener frees the descriptor number
    // of each connection. A later connection can then take that
    // number. The two connections below force that case on the live
    // listener record. They stand back to back, so no descriptor of
    // the node takes the free number between them.
    //
    // The number of the inbound connection above is out of reach. The
    // node opens and closes its own descriptors between the accept
    // and any later step. One of them takes that number.
    let first = open_test_conn(ld).expect("the first connection must take the live listener");
    let reused = reuse_test_conn_number(ld).expect("a second connection must take the free number");
    assert_ne!(
        first.id, reused.id,
        "the two connections must carry two records"
    );
    assert_eq!(
        tracked_conns(),
        records + 4,
        "each connection of the live listener must take its own record"
    );

    let first_fd = accept_test_conn(ld).expect("the accept must deliver the first connection");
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
    runtime.block_on(async {
        tokio::time::timeout(CLOSE_WAIT, dial_node.close())
            .await
            .expect("the close of the dialing node must return inside the bound");
        tokio::time::timeout(CLOSE_WAIT, listen_node.close())
            .await
            .expect("the close of the listening node must return inside the bound");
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
fn a_dial_in_flight_holds_the_close_of_its_node() {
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
/// once. The test therefore waits for the count of the overlay.
///
/// The hold keeps the dial in its gate for the whole drain bound. The
/// mark of the overlay names a close of the server that began. The
/// test therefore tells a close in flight from a close that never
/// ran.
///
/// Falsification: close the server after the drain bound in `closeNode`
/// of `go/looptier_node.go`, whatever `waitForDials` reports. The mark
/// then rises while the dial stands in its gate.
#[test]
fn a_dial_past_the_drain_bound_takes_the_close_of_the_server() {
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
    let (held, closed, starts_held, closes_held, dial_result) = runtime.block_on(async {
        arm_dial_hold();
        let dial_node = std::sync::Arc::clone(&node);
        let dial = tokio::spawn(async move { dial_node.dial(UNROUTED_ADDRESS, PORT).await });
        let held = tokio::task::spawn_blocking(|| wait_for_held_dial(DIAL_WAIT))
            .await
            .unwrap_or(false);

        // The dial keeps its place in the gate. The close of the node
        // therefore reaches the drain bound of the overlay.
        let close_node = std::sync::Arc::clone(&node);
        let close = tokio::spawn(async move { close_node.close().await });
        let closed = tokio::time::timeout(DRAIN_CLOSE_WAIT, close).await.is_ok();

        // The dial still stands in its gate here.
        let starts_held = server_close_starts();
        let closes_held = server_closes();

        release_held_dial();
        let dial_result = tokio::time::timeout(DIAL_WAIT, dial).await;
        (held, closed, starts_held, closes_held, dial_result)
    });
    runtime.shutdown_timeout(SHUTDOWN_BOUND);

    assert!(held, "the dial must reach the window of its gate");
    assert!(
        closed,
        "the close of the node must return inside the drain bound"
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
fn a_dial_that_returns_at_the_recheck_leaves_the_close_in_the_call() {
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
/// Falsification: move the pending transfer of `endDial` in
/// `go/looptier_node.go` outside its zero-count condition. The first
/// dial then closes the server, and the second dial still stands in
/// its gate.
#[test]
fn the_last_dial_of_two_closes_the_server_of_the_node() {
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
    let (held, closed, starts_held, first, starts_after_first, second) = runtime.block_on(async {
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
        release_held_dial();
        let first = tokio::time::timeout(DIAL_WAIT, results.recv()).await;
        tokio::time::sleep(SETTLE).await;
        let starts_after_first = server_close_starts();

        release_held_dial();
        let second = tokio::time::timeout(DIAL_WAIT, results.recv()).await;
        (held, closed, starts_held, first, starts_after_first, second)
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
        starts_after_first, starts,
        "the first dial of two must not close the server"
    );
    assert!(ran, "the last dial of the node must close the server");
    assert_eq!(
        server_close_starts(),
        starts + 1,
        "the close of the server must begin one time"
    );
}
