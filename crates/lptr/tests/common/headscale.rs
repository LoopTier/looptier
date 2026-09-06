//! A headscale server and a tailnet for two services.
//!
//! The fixture starts one headscale server on the loopback address and
//! creates two pre-auth keys. `join_tailnet` then joins two services to that
//! tailnet through `lptr network add tailscale`.
//!
//! The fixture needs the headscale binary of the test host. `headscale_bin`
//! finds it and panics when the host carries none.

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// How long the fixture waits for the headscale server to listen.
const START_BUDGET: Duration = Duration::from_secs(15);

/// How long the tailnet settles after both services joined.
const SETTLE: Duration = Duration::from_secs(5);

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

        let mut child = Command::new(&hs_bin)
            .args([
                "serve",
                "--config",
                cfg_path.to_str().expect("the path must be text"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the headscale server must start");

        let deadline = Instant::now() + START_BUDGET;
        loop {
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the headscale server did not listen inside {START_BUDGET:?}");
            }
            if std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }

        let cfg = cfg_path.to_str().expect("the path must be text");
        let _ = Command::new(&hs_bin)
            .args(["--config", cfg, "users", "create", "pair-test"])
            .output()
            .expect("the user must be created");

        let key1 = create_key(&hs_bin, cfg);
        let key2 = create_key(&hs_bin, cfg);

        HeadscaleFixture {
            child,
            url,
            key1,
            key2,
            _dir: dir,
        }
    }
}

impl Drop for HeadscaleFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Create one reusable pre-auth key of the fixture tailnet.
fn create_key(bin: &std::path::Path, cfg: &str) -> String {
    let output = Command::new(bin)
        .args([
            "--config",
            cfg,
            "preauthkeys",
            "create",
            "-u",
            "1",
            "--reusable",
            "--expiration",
            "1h",
        ])
        .output()
        .expect("the key command must run");
    assert!(output.status.success(), "the key must be created");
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
