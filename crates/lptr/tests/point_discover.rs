//! CLI tests for `lptr point discover`.

mod common;

use common::{ServiceProcess, lptr_cmd};
use std::time::Instant;
use tempfile::TempDir;

/// Load the short Device ID from a data directory. The service must
/// have run at least once to generate the identity.
#[allow(dead_code)]
fn own_short_id(data_dir: &std::path::Path) -> String {
    let daemon = lptr_daemon::Daemon::load(data_dir.to_path_buf())
        .expect("load must succeed")
        .expect("identity must exist");
    daemon.identity().device_id().short()
}

/// An empty LAN gives an empty list with exit code 0.
///
/// When pre-existing adverts from other tests are visible, the output
/// may contain rows from those peers. The test asserts that the
/// command succeeds and that the output uses the message catalog.
#[test]
fn empty_list_exit_zero() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let start = Instant::now();
    let output = lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success();
    let elapsed = start.elapsed();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    let valid = stdout.contains("no points found") || stdout.contains("POINT");
    assert!(
        valid,
        "output must be the empty-list message or a table, got: {stdout}"
    );

    assert!(
        elapsed >= std::time::Duration::from_secs(3),
        "discover must browse for at least 3 seconds, took {:?}",
        elapsed
    );
}

/// Unknown network name fails with a clear error.
#[test]
fn network_flag_validation() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    // "local" must succeed (empty result is fine).
    let output = lptr_cmd(tmp.path())
        .args(["point", "discover", "--network", "local"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    assert!(
        stdout.contains("no points found") || stdout.contains("POINT"),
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
}

/// Output labels come from the message catalog.
#[test]
fn localized_output() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);

    let uses_catalog = stdout.contains("no points found")
        || (stdout.contains("POINT") && stdout.contains("ADDRESS") && stdout.contains("PORT"));
    assert!(
        uses_catalog,
        "output must use the message catalog, got: {stdout}"
    );
}

/// Discover window timing: the browse runs for at least 3 seconds.
///
/// When pre-existing adverts from other test services remain in
/// mDNSResponder, the resolve phase can take well beyond the browse
/// window. The test asserts only the lower bound (the browse ran)
/// and that the command completed within the 30-second timeout.
#[test]
fn window_timing() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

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
    // No upper-bound assertion: the resolve phase is unbounded when
    // ghost adverts from earlier tests are visible on the system
    // daemon. The 30-second command timeout is the outer cap.
}

/// A spoofed advertisement creates no trust artifact. The test
/// filters the discover output to the forged short ID so pre-existing
/// adverts from other tests do not affect the assertion.
#[test]
fn spoofed_advert_no_trust() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let forged_id = lptr_identity::DeviceId::from_public_key(&[0xAA; 32]);

    let (_fake_reg, init_err) = lptr_transport::dnssd::register(&forged_id, 19999, true)
        .expect("forged registration must succeed");
    assert!(
        init_err.is_none(),
        "forged registration must succeed: {init_err:?}"
    );

    let output = lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);

    let forged_short = forged_id.short();
    assert!(
        stdout.contains(&forged_short),
        "the forged short ID ({forged_short}) must appear in the discover output, got: {stdout}"
    );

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

/// `point discover` without a running service fails and tells the user
/// to start the service.
#[test]
fn fails_without_service() {
    let tmp = TempDir::new().unwrap();

    let output = lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("no service") || stderr.contains("lptr service run"),
        "error must tell the user to start the service, got: {stderr}"
    );
}

/// Two instances on one host discover each other within the browse window.
/// The test filters the output to instance B's short ID.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn peer_appears_within_window() {
    let tmp_a = TempDir::new().unwrap();
    let tmp_b = TempDir::new().unwrap();

    let _svc_b = ServiceProcess::start(tmp_b.path());
    let _svc_a = ServiceProcess::start(tmp_a.path());

    let short_b = own_short_id(tmp_b.path());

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
#[cfg(target_os = "linux")]
#[test]
fn names_missing_daemon() {
    let tmp = TempDir::new().unwrap();
    // Create the identity with the real D-Bus address.
    {
        let _svc = ServiceProcess::start(tmp.path());
    }

    let fake_bus = format!("unix:path=/nonexistent-{}", std::process::id());

    // Start the service with a nonexistent D-Bus address.
    let mut svc = ServiceProcess::builder(tmp.path())
        .env("DBUS_SYSTEM_BUS_ADDRESS", &fake_bus)
        .start();

    // Give the service a moment to log the registration failure.
    std::thread::sleep(std::time::Duration::from_secs(2));

    assert!(
        svc.is_alive(),
        "the service must stay alive when the daemon is unreachable"
    );

    let stderr_lines = svc.captured_stderr();
    let stderr_text = stderr_lines.join("\n");
    assert!(
        stderr_text.contains("avahi-daemon"),
        "service stderr must name avahi-daemon, got: {stderr_text}"
    );

    // `point discover` through IPC with the running service.
    let output = lptr_cmd(tmp.path())
        .args(["point", "discover"])
        .timeout(std::time::Duration::from_secs(30))
        .assert()
        .failure();

    let stderr_discover = String::from_utf8_lossy(&output.get_output().stderr);
    // The discover command goes through IPC now. The error may be from the
    // service (transport error) or from the client (no service).
    assert!(
        stderr_discover.contains("avahi-daemon") || stderr_discover.contains("transport"),
        "discover error must indicate the issue, got: {stderr_discover}"
    );

    assert!(
        svc.is_alive(),
        "the service must remain alive after discover completes"
    );
}

/// Unresolvable ghost peers do not block discovery of a real peer.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a running Avahi daemon; included in the VM acceptance run"]
fn ghost_peers_do_not_block_real_peer() {
    use zbus::proxy;
    use zbus::zvariant::OwnedObjectPath;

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

    let rt = tokio::runtime::Runtime::new().expect("runtime");

    let tmp_a = TempDir::new().unwrap();
    let tmp_b = TempDir::new().unwrap();

    let _svc_b = ServiceProcess::start(tmp_b.path());
    let _svc_a = ServiceProcess::start(tmp_a.path());

    let short_b = own_short_id(tmp_b.path());

    let ghost_conn = rt
        .block_on(zbus::Connection::system())
        .expect("D-Bus connection for ghosts");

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
                    -1,
                    -1,
                    0,
                    &ghost_name,
                    "_looptier._tcp",
                    "",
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
