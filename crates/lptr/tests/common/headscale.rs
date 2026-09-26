//! A headscale server and a tailnet for two services.
//!
//! The fixture starts one headscale server on the loopback address and
//! creates two pre-auth keys. `join_tailnet` then joins two services to that
//! tailnet through `lptr network add tailscale`.
//!
//! The fixture needs the headscale binary of the test host. `headscale_bin`
//! finds it and panics when the host carries none.

use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use super::fixture_log::{End, Tracked};

/// How long the fixture waits for the headscale server to listen.
const START_BUDGET: Duration = Duration::from_secs(15);

/// How long the tailnet settles after both services joined.
const SETTLE: Duration = Duration::from_secs(5);

/// The bound of one administrative call of a headscale fixture.
///
/// A call of headscale ends in about one second. The bound holds a
/// loaded host, and it ends a call that never answers.
const ADMIN_CALL_BOUND: Duration = Duration::from_secs(60);

/// Run one administrative call of a headscale fixture inside a bound.
///
/// The call reads both streams of the command in the background. It
/// kills and reaps a command that passes the bound. It then fails with
/// the label, the elapsed time, and the captured output. The fixture of
/// this module and the fixture of the Tailscale tests both use it.
pub fn admin_call(bin: &std::path::Path, args: &[&str], label: &str) -> Output {
    let started = Instant::now();
    let output = assert_cmd::Command::new(bin)
        .args(args)
        .timeout(ADMIN_CALL_BOUND)
        .output()
        .unwrap_or_else(|e| panic!("the {label} call of the fixture must run: {e}"));
    assert!(
        output.status.success(),
        "the {label} call must succeed inside {ADMIN_CALL_BOUND:?}; it took {:?}: {} {}",
        started.elapsed(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

/// A running headscale server with two pre-auth keys.
///
/// The drop of the value ends the server.
#[allow(dead_code)]
pub struct HeadscaleFixture {
    /// The server process.
    child: Child,
    /// The control server address of the tailnet.
    pub url: String,
    /// The pre-auth key of the first service.
    pub key1: String,
    /// The pre-auth key of the second service.
    pub key2: String,
    /// The state directory of the server.
    _dir: tempfile::TempDir,
    /// The facts of the server for the fixture log.
    tracked: Tracked,
}

#[allow(dead_code)]
impl HeadscaleFixture {
    /// Start a headscale server and create two pre-auth keys.
    ///
    /// The call panics when the headscale binary is absent. See
    /// [`super::headscale_bin`] for the lookup rule.
    pub fn start() -> Self {
        let hs_bin = super::headscale_bin();

        let dir = tempfile::TempDir::new().expect("the fixture directory must exist");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("the free port must bind");
        let port = listener
            .local_addr()
            .expect("the free port must report itself")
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
        std::fs::write(&cfg_path, &config).expect("the fixture configuration must be written");

        let mut command = Command::new(&hs_bin);
        command
            .args([
                "serve",
                "--config",
                cfg_path.to_str().expect("the path must be text"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = command.spawn().expect("the headscale server must start");
        let tracked = Tracked::child(&command, &child)
            .listen(format!("127.0.0.1:{port}"))
            .config(&cfg_path);
        tracked.log_start();

        let deadline = Instant::now() + START_BUDGET;
        loop {
            if Instant::now() > deadline {
                let _ = child.kill();
                tracked.log_stop(End::of_wait(child.wait()));
                panic!("the headscale server did not listen inside {START_BUDGET:?}");
            }
            if std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }

        let cfg = cfg_path.to_str().expect("the path must be text");

        // The value owns the server from here on. A failed call below
        // therefore ends the server through the drop of the value.
        let mut fixture = HeadscaleFixture {
            child,
            url,
            key1: String::new(),
            key2: String::new(),
            _dir: dir,
            tracked,
        };

        // The state directory is new, so the user cannot exist. Every
        // error of this call is therefore a broken fixture.
        admin_call(
            &hs_bin,
            &["--config", cfg, "users", "create", "lptr-test"],
            "user create",
        );

        fixture.key1 = create_key(&hs_bin, cfg);
        fixture.key2 = create_key(&hs_bin, cfg);
        fixture
    }
}

impl Drop for HeadscaleFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        self.tracked.log_stop(End::of_wait(self.child.wait()));
    }
}

/// Create one reusable pre-auth key of the fixture tailnet.
fn create_key(bin: &std::path::Path, cfg: &str) -> String {
    let output = admin_call(
        bin,
        &[
            "--config",
            cfg,
            "preauthkeys",
            "create",
            "-u",
            "1",
            "--reusable",
            "--expiration",
            "1h",
        ],
        "key create",
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .last()
        .unwrap_or("")
        .trim()
        .to_string()
}

/// Join one service to the fixture tailnet.
///
/// The service must already run against `dir`. `name` is the profile name
/// and `host` is the host name inside the tailnet.
#[allow(dead_code)]
pub fn join_one(dir: &std::path::Path, name: &str, host: &str, url: &str, key: &str) {
    let added = super::lptr_cmd(dir)
        .args([
            "network",
            "add",
            "tailscale",
            "--name",
            name,
            "--auth-key-stdin",
            "--control-server",
            url,
            "--hostname",
            host,
        ])
        .write_stdin(format!("{key}\n"))
        .timeout(Duration::from_secs(120))
        .output()
        .expect("the join command must run");
    assert!(
        added.status.success(),
        "the join of {name} must succeed: {}",
        String::from_utf8_lossy(&added.stderr)
    );
}

/// Join both services to the fixture tailnet.
///
/// The first service takes the profile name `ts-a` and the host name
/// `node-a`. The second one takes `ts-b` and `node-b`.
#[allow(dead_code)]
pub fn join_tailnet(
    tmp1: &std::path::Path,
    tmp2: &std::path::Path,
    url: &str,
    key1: &str,
    key2: &str,
) {
    join_one(tmp1, "ts-a", "node-a", url, key1);
    join_one(tmp2, "ts-b", "node-b", url, key2);

    // Let the tailnet settle.
    std::thread::sleep(SETTLE);
}
