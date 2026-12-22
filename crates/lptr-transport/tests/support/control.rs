//! The control server of the tests of this crate: one headscale server
//! on a loopback port with two pre-authentication keys.
//!
//! A test file includes this module with a `#[path]` attribute. It also
//! includes the fixture log of the CLI tests as `fixture_log`, at its
//! root.

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::fixture_log::{End, Tracked};

/// The wait for the control server to answer on its port.
///
/// The control server makes its keys and its database at the start.
/// The bound covers that work on a loaded host.
const CONTROL_WAIT: Duration = Duration::from_secs(30);

/// The count of error output lines that a failure message carries.
const ERROR_OUTPUT_LINES: usize = 20;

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
        "the headscale test fixture is absent. The tests need headscale \
         v0.29.3. Set HEADSCALE_PATH to the binary, or install it at \
         $HOME/.cache/looptier-test/net-env/headscale. Checked: {}",
        checked.join(", ")
    );
}

/// A running control server with two pre-authentication keys.
///
/// The server listens on a loopback port. It carries its own embedded
/// relay, so two nodes of one host reach each other.
///
/// Each test file reads a part of the fields, so a field can stay
/// unread in one of them.
#[allow(dead_code)]
pub struct ControlFixture {
    child: Child,
    /// The address of the control server.
    pub url: String,
    /// The first pre-authentication key.
    pub key1: String,
    /// The second pre-authentication key.
    pub key2: String,
    /// The binary of the control server.
    pub bin: std::path::PathBuf,
    /// The configuration file of the control server.
    pub cfg: std::path::PathBuf,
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
    pub fn start() -> Self {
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

impl Drop for ControlFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        self.tracked.log_stop(End::of_wait(self.child.wait()));
    }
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
