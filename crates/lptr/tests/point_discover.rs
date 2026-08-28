//! CLI tests for `lptr point discover`.

mod common;

use common::{ServiceProcess, lptr_cmd};
use lptr::i18n;
use std::time::Instant;
use tempfile::TempDir;

/// Create an identity by starting the service briefly and then stopping it.
fn create_identity(data_dir: &std::path::Path) {
    let _svc = ServiceProcess::start(data_dir);
    // Drop stops the service. The identity file persists.
}

/// An empty LAN gives an empty list with exit code 0.
///
/// This test runs a single instance with no peers. The discover command must
/// return an empty list and exit 0 within about 3 seconds.
#[test]
fn empty_list_exit_zero() {
    let tmp = TempDir::new().unwrap();
    create_identity(tmp.path());

    let start = Instant::now();
    let output = lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success();
    let elapsed = start.elapsed();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    // The output is either the "no points found" message (empty LAN) or a
    // table with headers (when real peers are present on the network). Both
    // are exit code 0.
    let valid =
        stdout.contains(i18n::msg_no_points_found()) || stdout.contains(i18n::header_point());
    assert!(
        valid,
        "output must be the empty-list message or a table, got: {stdout}"
    );

    // The command must return in about 3 seconds (between 3 and 10 seconds
    // end-to-end, allowing for startup overhead).
    assert!(
        elapsed >= std::time::Duration::from_secs(3),
        "discover must browse for at least 3 seconds, took {:?}",
        elapsed
    );
    assert!(
        elapsed < std::time::Duration::from_secs(15),
        "discover must return in bounded time, took {:?}",
        elapsed
    );
}

/// Unknown network name fails with a clear error.
#[test]
fn network_flag_validation() {
    let tmp = TempDir::new().unwrap();
    create_identity(tmp.path());

    // "local" must succeed (empty result is fine).
    let output = lptr_cmd(tmp.path())
        .args(["point", "discover", "--network", "local"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    // Either points or the "no points found" message.
    assert!(
        stdout.contains(i18n::msg_no_points_found()) || stdout.contains(i18n::header_point()),
        "local network must succeed, got: {stdout}"
    );

    // "tailscale" must fail with a clear error.
    let output = lptr_cmd(tmp.path())
        .args(["point", "discover", "--network", "tailscale"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("tailscale"),
        "error must name the unsupported network, got: {stderr}"
    );
    assert!(
        stderr.contains("local"),
        "error must name the available network, got: {stderr}"
    );
}

/// Output labels come from the message catalog.
#[test]
fn localized_output() {
    let tmp = TempDir::new().unwrap();
    create_identity(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);

    // The output must use catalog text: either the "no points found" message
    // or the column headers.
    let uses_catalog = stdout.contains(i18n::msg_no_points_found())
        || (stdout.contains(i18n::header_point())
            && stdout.contains(i18n::header_address())
            && stdout.contains(i18n::header_port()));
    assert!(
        uses_catalog,
        "output must use the message catalog, got: {stdout}"
    );
}

/// Discover window timing: the command returns within 5 seconds of the
/// 3-second browse window (at most 5 seconds total end-to-end).
#[test]
fn window_timing() {
    let tmp = TempDir::new().unwrap();
    create_identity(tmp.path());

    let start = Instant::now();
    lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success();
    let elapsed = start.elapsed();

    assert!(
        elapsed >= std::time::Duration::from_secs(3),
        "discover must browse for at least 3 seconds, took {:?}",
        elapsed
    );
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "discover must return within 5 seconds, took {:?}",
        elapsed
    );
}

/// A spoofed advertisement creates no trust artifact.
///
/// Register a fake advertisement with a forged Device ID via the transport
/// register API, run discover, verify the forged ID appears in output, and
/// assert that no trust artifact is created anywhere in the data directory.
#[test]
fn spoofed_advert_no_trust() {
    let tmp = TempDir::new().unwrap();
    create_identity(tmp.path());

    // Build a forged Device ID from a known key.
    let forged_id = lptr_identity::DeviceId::from_public_key(&[0xAA; 32]);

    // Register a fake advertisement with the forged ID. Use an ephemeral port
    // since no real service is listening. The registration must succeed with
    // no initial error.
    let (_fake_reg, init_err) = lptr_transport::dnssd::register(&forged_id, 19999, true)
        .expect("forged registration must succeed");
    assert!(
        init_err.is_none(),
        "forged registration must succeed: {init_err:?}"
    );

    // Run discover.
    let output = lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);

    // The forged advert must appear in the discover output.
    let forged_short = forged_id.short();
    assert!(
        stdout.contains(&forged_short),
        "the forged short ID ({forged_short}) must appear in the discover output, got: {stdout}"
    );

    // Assert: the entire data directory must contain no trust artifact.
    // Walk every file and verify that no trust-related file exists.
    let data_contents: Vec<_> = walkdir(tmp.path());
    for entry in &data_contents {
        let name = entry
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        assert!(
            name != "trust.json" && !name.starts_with("trust_"),
            "no trust artifact must exist after discover, found: {}",
            entry.display()
        );
    }
}

/// Recursively list all files in a directory.
fn walkdir(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut result = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                result.extend(walkdir(&path));
            } else {
                result.push(path);
            }
        }
    }
    result
}

/// `point discover` without an identity fails and tells the user to create
/// one.
#[test]
fn fails_without_identity() {
    let tmp = TempDir::new().unwrap();

    let output = lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains(i18n::error_no_identity()),
        "error must tell the user how to create an identity, got: {stderr}"
    );
}

/// Two instances on one host discover each other within the browse window.
///
/// This test needs a running DNS-SD daemon (avahi-daemon on Linux,
/// mDNSResponder on macOS). It is marked `#[ignore]` because it requires
/// the daemon. The acceptance run on the VM includes ignored tests
/// (`--run-ignored`).
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn peer_appears_within_window() {
    let tmp_a = TempDir::new().unwrap();
    let tmp_b = TempDir::new().unwrap();

    // Start instance B as a long-running service with DNS-SD registration.
    let _svc_b = ServiceProcess::start(tmp_b.path());

    // Create identity for instance A (start + stop immediately).
    create_identity(tmp_a.path());

    // Read instance B's device ID for verification.
    let daemon_b = lptr_daemon::Daemon::load(tmp_b.path().to_path_buf())
        .expect("load B must succeed")
        .expect("identity B must exist");
    let short_b = daemon_b.identity().device_id().short();

    // Browse from instance A.
    let output = lptr_cmd(tmp_a.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(15))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    assert!(
        stdout.contains(&short_b),
        "instance B ({short_b}) must appear in the discover output, got: {stdout}"
    );
}

/// When the DNS-SD daemon is unreachable, the service stays alive, logs the
/// error naming avahi-daemon, and `point discover` fails naming avahi-daemon.
///
/// Uses a nonexistent D-Bus address to simulate an absent daemon. The test
/// does not stop the host daemon and does not need root privileges.
#[cfg(target_os = "linux")]
#[test]
fn names_missing_daemon() {
    let tmp = TempDir::new().unwrap();
    // Create the identity with the real D-Bus address.
    create_identity(tmp.path());

    let fake_bus = format!("unix:path=/nonexistent-{}", std::process::id());

    // Start the service with a nonexistent D-Bus address.
    let mut svc = ServiceProcess::builder(tmp.path())
        .env("DBUS_SYSTEM_BUS_ADDRESS", &fake_bus)
        .start();

    // Give the service a moment to log the registration failure.
    std::thread::sleep(std::time::Duration::from_secs(2));

    // The service must still be alive (listener bound, accept loop running).
    assert!(
        svc.is_alive(),
        "the service must stay alive when the daemon is unreachable"
    );

    // The service stderr must contain the error naming avahi-daemon.
    let stderr_lines = svc.captured_stderr();
    let stderr_text = stderr_lines.join("\n");
    assert!(
        stderr_text.contains("avahi-daemon"),
        "service stderr must name avahi-daemon, got: {stderr_text}"
    );

    // `point discover` with the same nonexistent D-Bus must fail and name
    // avahi-daemon in the error output.
    let output = lptr_cmd(tmp.path())
        .env("DBUS_SYSTEM_BUS_ADDRESS", &fake_bus)
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .failure();

    let stderr_discover = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr_discover.contains("avahi-daemon"),
        "discover error must name avahi-daemon, got: {stderr_discover}"
    );

    // The service must still be alive after the discover call.
    assert!(
        svc.is_alive(),
        "the service must remain alive after discover completes"
    );
}

/// Unresolvable ghost peers do not block discovery of a real peer.
///
/// Publishes several DNS-SD records with host names that have no address
/// record (ghosts) alongside one real peer service. Runs discover three
/// times and asserts the real peer appears every time within the browse
/// window. This validates that timed-out resolves release their
/// `seen_names` entry and do not starve the concurrent-resolve set.
///
/// Requires a running Avahi daemon. Marked `#[ignore]` for the acceptance
/// run.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a running Avahi daemon; included in the VM acceptance run"]
fn ghost_peers_do_not_block_real_peer() {
    use zbus::proxy;
    use zbus::zvariant::OwnedObjectPath;

    // ---- D-Bus proxy definitions for the test ----
    #[proxy(
        interface = "org.freedesktop.Avahi.Server",
        default_service = "org.freedesktop.Avahi",
        default_path = "/"
    )]
    trait AvahiServer {
        #[zbus(name = "EntryGroupNew")]
        fn entry_group_new(&self) -> zbus::Result<OwnedObjectPath>;
    }

    #[proxy(
        interface = "org.freedesktop.Avahi.EntryGroup",
        default_service = "org.freedesktop.Avahi"
    )]
    trait AvahiEntryGroup {
        #[zbus(name = "AddService")]
        #[allow(clippy::too_many_arguments)]
        fn add_service(
            &self,
            interface: i32,
            protocol: i32,
            flags: u32,
            name: &str,
            r#type: &str,
            domain: &str,
            host: &str,
            port: u16,
            txt: &[&[u8]],
        ) -> zbus::Result<()>;

        #[zbus(name = "Commit")]
        fn commit(&self) -> zbus::Result<()>;

        #[zbus(name = "Free")]
        fn free(&self) -> zbus::Result<()>;
    }

    // ---- Test body ----

    let rt = tokio::runtime::Runtime::new().expect("runtime");

    let tmp_a = TempDir::new().unwrap();
    let tmp_b = TempDir::new().unwrap();

    // Start the real peer (instance B).
    let _svc_b = ServiceProcess::start(tmp_b.path());

    // Create identity for the browser (instance A).
    create_identity(tmp_a.path());

    // Read instance B's short ID.
    let daemon_b = lptr_daemon::Daemon::load(tmp_b.path().to_path_buf())
        .expect("load B")
        .expect("identity B");
    let short_b = daemon_b.identity().device_id().short();

    // Publish ghost services via D-Bus. The connection must outlive the
    // entry group proxies, so it is created first and held in scope.
    let ghost_conn = rt
        .block_on(zbus::Connection::system())
        .expect("D-Bus connection for ghosts");

    // The entry group object paths are committed on the daemon side. Holding
    // the paths lets us free them later without lifetime issues from the
    // proxy borrowing the connection.
    let ghost_paths: Vec<zbus::zvariant::OwnedObjectPath> = rt.block_on(async {
        let server = AvahiServerProxy::new(&ghost_conn)
            .await
            .expect("Avahi server proxy");

        let mut paths = Vec::new();
        for i in 0u8..4 {
            let mut key = [0u8; 32];
            key[0] = 0xBB;
            key[1] = i;
            let ghost_id = lptr_identity::DeviceId::from_public_key(&key);
            let ghost_name = format!("ghost-{i}");

            let group_path = server.entry_group_new().await.expect("EntryGroupNew");
            let group = AvahiEntryGroupProxy::builder(&ghost_conn)
                .path(&group_path)
                .expect("group proxy path")
                .build()
                .await
                .expect("group proxy build");

            let id_entry = format!("id={}", ghost_id.full());
            let txt: Vec<&[u8]> = vec![b"v=1", id_entry.as_bytes(), b"tgt=1"];

            group
                .add_service(
                    -1, // AVAHI_IF_UNSPEC
                    -1, // AVAHI_PROTO_UNSPEC
                    0,  // no flags
                    &ghost_name,
                    "_looptier._tcp",
                    "",
                    // Host name that has no address record. The resolve
                    // will time out.
                    "ghost-host-that-does-not-exist.local",
                    19999,
                    &txt,
                )
                .await
                .expect("AddService for ghost");

            group.commit().await.expect("Commit ghost");
            paths.push(group_path);
        }
        paths
    });

    // Run discover three times. The real peer must appear every time.
    for run in 1..=3 {
        let output = lptr_cmd(tmp_a.path())
            .args(["point", "discover"])
            .timeout(std::time::Duration::from_secs(30))
            .assert()
            .success();

        let stdout = String::from_utf8_lossy(&output.get_output().stdout);
        assert!(
            stdout.contains(&short_b),
            "run {run}: real peer ({short_b}) must appear despite ghosts, got: {stdout}"
        );
    }

    // Clean up ghost entry groups.
    rt.block_on(async {
        for path in &ghost_paths {
            if let Ok(group) = AvahiEntryGroupProxy::builder(&ghost_conn)
                .path(path)
                .expect("group proxy path")
                .build()
                .await
            {
                let _ = group.free().await;
            }
        }
    });
}
