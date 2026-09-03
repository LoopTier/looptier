#![allow(missing_docs)]
#![cfg(feature = "net-easytier")]
//! CLI tests for the embedded EasyTier stack.

mod common;

use common::{ServiceProcess, lptr_cmd};

/// The virtual address of the seed profile.
const SEED_ADDR: &str = "198.51.100.1";
/// The virtual address of the joiner profile.
const JOIN_ADDR: &str = "198.51.100.2";
/// The overlay port of a seed profile.
///
/// The value matches the listener port of the embedded stack. It is
/// not the EasyTier default port 11010, which a local EasyTier tool
/// can already own on a validation host.
const SEED_PORT: u16 = 21010;

/// Wait until the seed listener accepts a connection.
///
/// The stack binds the listener after the add command returns, so the
/// check polls.
fn wait_for_listener(secs: u64) -> bool {
    for _ in 0..secs {
        if std::net::TcpStream::connect(("127.0.0.1", SEED_PORT)).is_ok() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    false
}

/// Run `network show` for one profile and return its output.
fn show_output(dir: &std::path::Path, name: &str) -> String {
    let show = lptr_cmd(dir)
        .env("LC_ALL", "C")
        .args(["network", "show", name])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("show must run");
    String::from_utf8_lossy(&show.stdout).into_owned()
}

/// Read the virtual address from `network show` output.
///
/// Returns an empty string when the output holds no address line. The
/// command prints the line only for a nonempty address.
fn virtual_address(show_out: &str) -> String {
    show_out
        .lines()
        .find_map(|line| line.strip_prefix("Virtual IP:"))
        .map(|value| value.trim().to_string())
        .unwrap_or_default()
}

/// Poll `network show` until the profile reports the joined state.
///
/// Returns the last output.
fn wait_for_joined(dir: &std::path::Path, name: &str, secs: u64) -> String {
    let mut last = String::new();
    for _ in 0..secs {
        last = show_output(dir, name);
        if last.contains("joined") {
            return last;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    last
}

/// Poll `network show` until the profile reports a virtual address.
///
/// Returns an empty string when no address appears in time.
fn wait_for_address(dir: &std::path::Path, name: &str, secs: u64) -> String {
    for _ in 0..secs {
        let address = virtual_address(&show_output(dir, name));
        if !address.is_empty() {
            return address;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    String::new()
}

/// Poll `network peers` until the given address appears in the list.
///
/// Returns false when the address does not appear in time.
fn wait_for_peer_address(dir: &std::path::Path, name: &str, address: &str, secs: u64) -> bool {
    for _ in 0..secs {
        let peers = lptr_cmd(dir)
            .env("LC_ALL", "C")
            .args(["network", "peers", name])
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("peers must run");
        if String::from_utf8_lossy(&peers.stdout).contains(address) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    false
}

/// Two services with EasyTier profiles joined over localhost with a
/// peer address: the seed listens on the overlay port; both nodes reach
/// the joined state and report their virtual addresses; the secret file
/// mode is exactly 0600; the registry content is correct; both profiles
/// survive a service restart.
///
/// Falsification: remove the EasyTier join path -> the first add
/// command fails.
#[test]
fn two_profiles() {
    let tmp1 = tempfile::TempDir::new().unwrap();
    let tmp2 = tempfile::TempDir::new().unwrap();

    let _svc1 = ServiceProcess::start(tmp1.path());
    let _svc2 = ServiceProcess::start(tmp2.path());

    let add1 = lptr_cmd(tmp1.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-node-1",
            "--network-id",
            "test-et-net",
            "--secret-stdin",
            "--address",
            SEED_ADDR,
        ])
        .write_stdin("test-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add1 must run");
    assert!(
        add1.status.success(),
        "add1 must succeed: {}",
        String::from_utf8_lossy(&add1.stderr)
    );

    let stdout1 = String::from_utf8_lossy(&add1.stdout);
    assert!(
        stdout1.contains("et-node-1"),
        "add1 output must contain the profile name: {stdout1}"
    );

    // The seed profile has no peer to dial, so it must listen. The
    // check reads the real OS listener, not the reported state.
    //
    // Falsification: drop the listeners key from the seed config ->
    // no process binds the overlay port and this assertion fails.
    assert!(
        wait_for_listener(15),
        "the seed profile must open a listener on port {SEED_PORT}"
    );

    // Add service 2 WITH --peer pointing at service 1. A joiner binds
    // no listener, so the two profiles coexist on one host.
    let peer_url = format!("tcp://127.0.0.1:{SEED_PORT}");
    let add2 = lptr_cmd(tmp2.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-node-2",
            "--network-id",
            "test-et-net",
            "--secret-stdin",
            "--peer",
            &peer_url,
            "--address",
            JOIN_ADDR,
        ])
        .write_stdin("test-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add2 must run");
    assert!(
        add2.status.success(),
        "add2 must succeed: {}",
        String::from_utf8_lossy(&add2.stderr)
    );

    // Both nodes must reach the joined state and report the virtual
    // address of their own side.
    //
    // Falsification: emit the network name and the secret as top-level
    // keys again -> the two nodes join different networks, no route
    // appears, and the state stays connecting.
    let show1_out = wait_for_joined(tmp1.path(), "et-node-1", 30);
    assert!(
        show1_out.contains("joined"),
        "node-1 must report joined: {show1_out}"
    );
    assert!(
        show1_out.contains(SEED_ADDR),
        "node-1 must show the virtual address {SEED_ADDR}: {show1_out}"
    );

    let show2_out = wait_for_joined(tmp2.path(), "et-node-2", 30);
    assert!(
        show2_out.contains("joined"),
        "node-2 must report joined: {show2_out}"
    );
    assert!(
        show2_out.contains(JOIN_ADDR),
        "node-2 must show the virtual address {JOIN_ADDR}: {show2_out}"
    );

    // The secret file mode must be exactly 0600. The check must
    // visit at least one file; fail if zero files were checked.
    let mut secret_files_checked = 0usize;
    for dir in [tmp1.path(), tmp2.path()] {
        let net_dir = dir.join("net");
        if let Ok(entries) = std::fs::read_dir(&net_dir) {
            for entry in entries.flatten() {
                let secret_path = entry.path().join("secret");
                if secret_path.exists() {
                    secret_files_checked += 1;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let mode = std::fs::metadata(&secret_path)
                            .unwrap()
                            .permissions()
                            .mode()
                            & 0o777;
                        assert_eq!(
                            mode,
                            0o600,
                            "secret file must be mode 0600: {}",
                            secret_path.display()
                        );
                    }
                }
            }
        }
    }
    assert!(
        secret_files_checked >= 2,
        "must check at least 2 secret files; checked {secret_files_checked}"
    );

    // The registry must contain both profiles. The secret must not
    // appear in the registry file.
    for (dir, name) in [(tmp1.path(), "et-node-1"), (tmp2.path(), "et-node-2")] {
        let content = std::fs::read_to_string(dir.join("networks.json")).unwrap_or_default();
        assert!(
            content.contains(name),
            "the registry must contain {name}: {content}"
        );
        assert!(
            !content.contains("test-secret"),
            "the secret must not appear in networks.json for {name}"
        );
    }

    // Both profiles must survive a service restart. After the restart
    // the profiles must rejoin: each one reports the joined state with
    // its virtual address, and the seed answers the joiner again.
    //
    // Falsification: remove the rejoin_saved_profiles call -> the
    // profiles show error or vanish after restart and the list assertion
    // fails.
    drop(_svc1);
    drop(_svc2);
    {
        let _svc1b = ServiceProcess::start(tmp1.path());
        let _svc2b = ServiceProcess::start(tmp2.path());

        for (dir, name) in [(tmp1.path(), "et-node-1"), (tmp2.path(), "et-node-2")] {
            let list = lptr_cmd(dir)
                .env("LC_ALL", "C")
                .args(["network", "list"])
                .output()
                .unwrap();
            let list_out = String::from_utf8_lossy(&list.stdout);
            assert!(
                list_out.contains("easytier"),
                "{name} profile must survive a restart: {list_out}"
            );
        }

        // Re-assert joined plus the address after restart on node-1.
        let after_out = wait_for_joined(tmp1.path(), "et-node-1", 40);
        assert!(
            after_out.contains("joined"),
            "node-1 must report joined after a restart: {after_out}"
        );
        assert!(
            after_out.contains(SEED_ADDR),
            "node-1 must show the virtual address after a restart: {after_out}"
        );

        // Node 2 must rejoin too. A listed profile proves nothing on
        // its own: the node must reach the joined state again and must
        // report the same virtual address.
        let after2_out = wait_for_joined(tmp2.path(), "et-node-2", 40);
        assert!(
            after2_out.contains("joined"),
            "node-2 must report joined after a restart: {after2_out}"
        );
        assert_eq!(
            virtual_address(&after2_out),
            JOIN_ADDR,
            "node-2 must show its virtual address after a restart: {after2_out}"
        );

        // The rejoin must reach the overlay, not only the local state:
        // the address of node 2 must answer on node 1 again.
        assert!(
            wait_for_peer_address(tmp1.path(), "et-node-1", JOIN_ADDR, 40),
            "the seed must list the rejoined virtual address {JOIN_ADDR} again"
        );
    }
}

/// A failed EasyTier add must report the real reason from the stack,
/// and the reason must not carry the network secret.
///
/// Falsification: return the generic "the instance failed to start"
/// text for every failure -> the error carries no reason and the first
/// assertion fails.
#[test]
fn add_failure_reports_the_stack_reason() {
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    // A peer value that is not a URL fails inside the config parser.
    let add = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-bad-peer",
            "--network-id",
            "bad-net",
            "--secret-stdin",
            "--peer",
            "not-a-url",
        ])
        .write_stdin("bad-net-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add must run");
    assert!(
        !add.status.success(),
        "an invalid peer URL must fail the add command"
    );
    let stderr = String::from_utf8_lossy(&add.stderr);
    assert!(
        stderr.contains("parse config"),
        "the error must carry the reason from the stack: {stderr}"
    );
    assert!(
        !stderr.contains("bad-net-secret"),
        "the error must not carry the network secret: {stderr}"
    );
}

/// A seed profile whose listener port is already taken must fail the
/// add command with the reason from the stack.
///
/// The start call only spawns the startup task, so the bind failure
/// arrives later. The join must read it and report it.
///
/// Falsification: drop the error_msg branch from the start check in the
/// EasyTier join -> the add reports success and the first assertion
/// fails.
#[test]
fn occupied_listener_port_fails_the_add() {
    let tmp = tempfile::TempDir::new().unwrap();
    // Hold the overlay port before the service starts, so the seed
    // listener cannot bind it.
    let blocker = std::net::TcpListener::bind(("0.0.0.0", SEED_PORT))
        .expect("the test must hold the overlay port");

    let _svc = ServiceProcess::start(tmp.path());

    let add = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-busy-port",
            "--network-id",
            "busy-net",
            "--secret-stdin",
            "--address",
            SEED_ADDR,
        ])
        .write_stdin("busy-port-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add must run");

    assert!(
        !add.status.success(),
        "an occupied listener port must fail the add command: {}",
        String::from_utf8_lossy(&add.stdout)
    );
    let stderr = String::from_utf8_lossy(&add.stderr);
    assert!(
        stderr.to_lowercase().contains("address")
            || stderr.contains(&SEED_PORT.to_string())
            || stderr.to_lowercase().contains("listener"),
        "the error must carry the bind reason from the stack: {stderr}"
    );
    assert!(
        !stderr.contains("busy-port-secret"),
        "the error must not carry the network secret: {stderr}"
    );

    // The failed add must roll the profile back, so the list stays empty
    // of the EasyTier row.
    let list = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("list must run");
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(
        !list_out.contains("et-busy-port"),
        "a failed add must leave no profile behind: {list_out}"
    );

    drop(blocker);
}

/// One isolation identity for a seed or a joiner profile.
struct Identity<'a> {
    /// The profile name.
    name: &'a str,
    /// The network ID.
    network_id: &'a str,
    /// The network secret.
    secret: &'a str,
}

/// Run one isolation case: a seed and a joiner that must not meet.
///
/// The joiner reaches the seed port. When the two identities differ,
/// the handshake fails, so no route and no peer appear on either side.
fn assert_profiles_stay_isolated(seed: Identity<'_>, joiner: Identity<'_>) {
    let tmp1 = tempfile::TempDir::new().unwrap();
    let tmp2 = tempfile::TempDir::new().unwrap();
    let _svc1 = ServiceProcess::start(tmp1.path());
    let _svc2 = ServiceProcess::start(tmp2.path());

    let add1 = lptr_cmd(tmp1.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            seed.name,
            "--network-id",
            seed.network_id,
            "--secret-stdin",
            "--address",
            SEED_ADDR,
        ])
        .write_stdin(format!("{}\n", seed.secret))
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add1 must run");
    assert!(
        add1.status.success(),
        "add1 must succeed: {}",
        String::from_utf8_lossy(&add1.stderr)
    );
    assert!(
        wait_for_listener(15),
        "the seed profile must open a listener on port {SEED_PORT}"
    );

    // The joiner dials the seed port with its own identity.
    let peer_url = format!("tcp://127.0.0.1:{SEED_PORT}");
    let add2 = lptr_cmd(tmp2.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            joiner.name,
            "--network-id",
            joiner.network_id,
            "--secret-stdin",
            "--peer",
            &peer_url,
            "--address",
            JOIN_ADDR,
        ])
        .write_stdin(format!("{}\n", joiner.secret))
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add2 must run");
    assert!(
        add2.status.success(),
        "add2 must succeed: {}",
        String::from_utf8_lossy(&add2.stderr)
    );

    // Give the stack more time than a matching pair needs.
    std::thread::sleep(std::time::Duration::from_secs(10));

    // The seed keeps the joiner out of its network, so it gets no
    // route and no peer.
    let show1_out = show_output(tmp1.path(), seed.name);
    assert!(
        show1_out.contains("connecting"),
        "the seed must stay connecting: {show1_out}"
    );
    let peers1 = lptr_cmd(tmp1.path())
        .env("LC_ALL", "C")
        .args(["network", "peers", seed.name])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .unwrap();
    let peers1_out = String::from_utf8_lossy(&peers1.stdout);
    assert!(
        peers1_out.contains("no network peers") || peers1_out.lines().count() <= 1,
        "the seed must list no peer: {peers1_out}"
    );

    // The joiner reaches the seed port, and the stack can use the
    // remote node as a public relay for its own network. A relay holds
    // no address in this network, so it is no overlay peer: the peer
    // list must stay empty and must not carry the relay row.
    //
    // Falsification: keep the public server route in peers_sync -> the
    // relay row appears and the last two assertions fail.
    let peers2 = lptr_cmd(tmp2.path())
        .env("LC_ALL", "C")
        .args(["network", "peers", joiner.name])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .unwrap();
    let peers2_out = String::from_utf8_lossy(&peers2.stdout);
    assert!(
        !peers2_out.contains(SEED_ADDR),
        "the joiner must not list the seed address: {peers2_out}"
    );
    assert!(
        !peers2_out.contains("PublicServer"),
        "the joiner must not list the relay as a peer: {peers2_out}"
    );
    assert!(
        peers2_out.contains("no network peers") || peers2_out.lines().count() <= 1,
        "the joiner must list no peer: {peers2_out}"
    );
}

/// Two profiles with a different network ID and a different secret must
/// stay isolated.
///
/// Falsification: emit the network name and the secret as top-level
/// keys -> the parser ignores both, the two profiles land in the same
/// default network with an empty secret, the route appears, and the
/// state assertions fail.
#[test]
fn different_networks_stay_isolated() {
    assert_profiles_stay_isolated(
        Identity {
            name: "et-iso-1",
            network_id: "iso-net-one",
            secret: "iso-secret-one",
        },
        Identity {
            name: "et-iso-2",
            network_id: "iso-net-two",
            secret: "iso-secret-two",
        },
    );
}

/// Two profiles that share the network ID but hold a different secret
/// must stay isolated. This case gives the emitted network secret its
/// own falsification.
///
/// Falsification: drop the network_secret key from the emitted config
/// -> both nodes hold the empty secret, the identities match, a route
/// appears, and the connecting assertion fails.
#[test]
fn same_network_id_with_different_secrets_stays_isolated() {
    assert_profiles_stay_isolated(
        Identity {
            name: "et-sec-1",
            network_id: "shared-id-net",
            secret: "secret-side-one",
        },
        Identity {
            name: "et-sec-2",
            network_id: "shared-id-net",
            secret: "secret-side-two",
        },
    );
}

/// Two profiles that share the secret but hold a different network ID
/// must stay isolated. This case gives the emitted network name its own
/// falsification.
///
/// Falsification: emit a constant network name in place of the profile
/// network ID -> both nodes hold one name, the identities match, a
/// route appears, and the connecting assertion fails.
#[test]
fn different_network_ids_with_one_secret_stays_isolated() {
    assert_profiles_stay_isolated(
        Identity {
            name: "et-id-1",
            network_id: "id-net-one",
            secret: "shared-net-secret",
        },
        Identity {
            name: "et-id-2",
            network_id: "id-net-two",
            secret: "shared-net-secret",
        },
    );
}

/// A profile added with the automatic address gets a virtual address
/// from the stack. Both sides join without an address flag, so the
/// command uses its `auto` default.
///
/// Falsification: drop the dhcp key for the auto value -> the stack
/// assigns no address, `network show` prints no virtual address line,
/// and the address assertions fail.
#[test]
fn auto_address_assigns_a_virtual_address() {
    let tmp1 = tempfile::TempDir::new().unwrap();
    let tmp2 = tempfile::TempDir::new().unwrap();
    let _svc1 = ServiceProcess::start(tmp1.path());
    let _svc2 = ServiceProcess::start(tmp2.path());

    let add1 = lptr_cmd(tmp1.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-auto-1",
            "--network-id",
            "auto-net",
            "--secret-stdin",
        ])
        .write_stdin("auto-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add1 must run");
    assert!(
        add1.status.success(),
        "add1 must succeed: {}",
        String::from_utf8_lossy(&add1.stderr)
    );
    assert!(
        wait_for_listener(15),
        "the seed profile must open a listener on port {SEED_PORT}"
    );

    let peer_url = format!("tcp://127.0.0.1:{SEED_PORT}");
    let add2 = lptr_cmd(tmp2.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-auto-2",
            "--network-id",
            "auto-net",
            "--secret-stdin",
            "--peer",
            &peer_url,
        ])
        .write_stdin("auto-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("add2 must run");
    assert!(
        add2.status.success(),
        "add2 must succeed: {}",
        String::from_utf8_lossy(&add2.stderr)
    );

    // Each side must report an address that the stack assigned. The
    // two addresses must differ.
    let mut assigned = Vec::new();
    for (dir, name) in [(tmp1.path(), "et-auto-1"), (tmp2.path(), "et-auto-2")] {
        let joined = wait_for_joined(dir, name, 40);
        assert!(
            joined.contains("joined"),
            "{name} must report joined: {joined}"
        );
        let address = wait_for_address(dir, name, 40);
        assert!(
            !address.is_empty(),
            "{name} must report a virtual address with the auto default"
        );
        let parsed = address.parse::<std::net::Ipv4Addr>();
        assert!(
            parsed.is_ok_and(|ip| !ip.is_unspecified()),
            "{name} must report a real IPv4 address, got {address}"
        );
        assigned.push(address);
    }
    assert_ne!(
        assigned[0], assigned[1],
        "the two profiles must get different addresses: {assigned:?}"
    );
}

/// The service stops inside the close bound with one joined EasyTier
/// profile.
///
/// The close of an embedded EasyTier node ends the data-plane session
/// and then deletes the network instance. The instance delete runs a
/// blocking FFI call, so the service runs the whole close on a
/// blocking thread. It waits for each stack under
/// [`lptr_daemon::NETWORK_CLOSE_DEADLINE`]. A stop after SIGTERM must
/// stay inside that bound and a margin.
///
/// This case measures the ordinary stop. The close of a live node ends
/// well inside the bound, so the pass proves the healthy path only. It
/// does not prove the bound for a close that overruns the deadline.
/// [`stop_bound_with_a_slow_close`] holds that positive control.
///
/// Falsification: give the service the slow-close hook
/// (`LPTR_TEST_SLOW_CLOSE_SECS=30`) and take the per-stack timeout out
/// of `shutdown_overlays`. The stop then waits for the whole close,
/// and the time assertion fails. The hook alone leaves this case
/// green: the service abandons the close at the deadline.
#[test]
fn stop_bound_with_one_joined_profile() {
    let tmp = tempfile::TempDir::new().unwrap();
    let mut svc = ServiceProcess::start(tmp.path());

    let add = lptr_cmd(tmp.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-stop",
            "--network-id",
            "stop-net",
            "--secret-stdin",
            "--address",
            SEED_ADDR,
        ])
        .write_stdin("stop-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("the add must run");
    assert!(
        add.status.success(),
        "the add must succeed: {}",
        String::from_utf8_lossy(&add.stderr)
    );

    // The node must run a live instance, so the close has real work.
    // The listener proves the instance and its data plane are up.
    assert!(
        wait_for_listener(15),
        "the profile must open a listener on port {SEED_PORT} before the stop"
    );

    // The margin covers the fixed tail of the stop. That tail holds
    // the join of the accept tasks, the discovery unregister, and the
    // shutdown of the runtime. Each one carries its own bound.
    let margin = std::time::Duration::from_secs(3);
    let bound = lptr_daemon::NETWORK_CLOSE_DEADLINE + margin;
    let start = std::time::Instant::now();
    // SAFETY: the process is alive, and the service handle reaps it.
    unsafe { libc::kill(svc.pid(), libc::SIGTERM) };
    let status = svc.wait(bound + std::time::Duration::from_secs(30));
    let elapsed = start.elapsed();
    println!("the stop with one joined EasyTier profile took {elapsed:?}");
    let status =
        status.unwrap_or_else(|| panic!("the service must exit after SIGTERM, waited {elapsed:?}"));
    assert!(
        status.success(),
        "the service must exit without an error: {status}"
    );
    assert!(
        elapsed <= bound,
        "the stop must stay inside {bound:?}, it took {elapsed:?}"
    );
}

/// The seconds that the slow-close hook holds one node close.
///
/// The value is far past [`lptr_daemon::NETWORK_CLOSE_DEADLINE`], so
/// the service must abandon the close.
const SLOW_CLOSE_SECS: &str = "30";

/// The service stops inside the close bound when a close overruns it.
///
/// This case is the positive control of the bound. The service runs
/// with the slow-close hook of the transport crate. The close of the
/// node then holds its blocking thread for 30 seconds. The service
/// must abandon that close at
/// [`lptr_daemon::NETWORK_CLOSE_DEADLINE`]. It must name the profile
/// in a warning, and it must exit inside the bound and the margin. No
/// later step may wait for the abandoned close. The drop of the stack
/// must leave it, and the runtime shutdown must leave its thread.
///
/// The warning assertion is the control of the hook. A build without
/// the hook closes the node in well under a second, and it prints no
/// such warning.
///
/// Falsification: take the `close_started` check out of
/// `impl Drop for EasytierNode`. The drop of the abandoned stack then
/// runs the close a second time, on the thread of the drop. The
/// shutdown waits for that thread, and the time assertion fails.
#[test]
fn stop_bound_with_a_slow_close() {
    let tmp = tempfile::TempDir::new().unwrap();
    let mut svc = ServiceProcess::builder(tmp.path())
        .env("LPTR_TEST_SLOW_CLOSE_SECS", SLOW_CLOSE_SECS)
        .start();

    let add = lptr_cmd(tmp.path())
        .args([
            "network",
            "add",
            "easytier",
            "--name",
            "et-slow-stop",
            "--network-id",
            "slow-stop-net",
            "--secret-stdin",
            "--address",
            SEED_ADDR,
        ])
        .write_stdin("stop-secret\n")
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("the add must run");
    assert!(
        add.status.success(),
        "the add must succeed: {}",
        String::from_utf8_lossy(&add.stderr)
    );

    // The node must run a live instance, so the close has real work.
    // The listener proves the instance and its data plane are up.
    assert!(
        wait_for_listener(15),
        "the profile must open a listener on port {SEED_PORT} before the stop"
    );

    // The margin covers the tail of the stop after the deadline. That
    // tail holds the join of the accept tasks and the shutdown of the
    // runtime. Each one carries its own bound. The discovery teardown
    // runs beside the close, so it adds no time here.
    let margin = std::time::Duration::from_secs(3);
    let bound = lptr_daemon::NETWORK_CLOSE_DEADLINE + margin;
    // The wait covers the whole hook time, so a failed run reports the
    // time that the stop took.
    let wait = bound + std::time::Duration::from_secs(60);
    let start = std::time::Instant::now();
    // SAFETY: the process is alive, and the service handle reaps it.
    unsafe { libc::kill(svc.pid(), libc::SIGTERM) };
    let status = svc.wait(wait);
    let elapsed = start.elapsed();
    println!("the stop with a slow EasyTier close took {elapsed:?}");
    let status =
        status.unwrap_or_else(|| panic!("the service must exit after SIGTERM, waited {elapsed:?}"));
    assert!(
        status.success(),
        "the service must exit without an error: {status}"
    );
    assert!(
        elapsed <= bound,
        "the stop must stay inside {bound:?}, it took {elapsed:?}"
    );

    // The control of the hook: the service abandoned a close that ran
    // past the deadline, and it named the profile.
    let warning = svc.wait_for_log_line("did not close within the deadline", margin);
    assert!(
        warning.is_some(),
        "the service must warn about the abandoned close: {}",
        svc.captured_stdout().join("\n")
    );
}
