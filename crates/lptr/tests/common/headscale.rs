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

/// The number of lines of the error output that a failed start names.
const ERROR_OUTPUT_LINES: usize = 20;

/// How long the tailnet settles after both services joined.
const SETTLE: Duration = Duration::from_secs(5);

/// The bound of one administrative call of a headscale fixture.
///
/// The configuration of the fixture turns the release check off, so a
/// call sends no request off the host. A call then ends in a fraction of
/// a second. The bound holds a loaded host, and it ends a call that
/// never answers.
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
    /// The headscale binary of the server.
    bin: std::path::PathBuf,
    /// The path of the configuration file of the server.
    cfg: String,
    /// The file of the error output of the server.
    errors: std::path::PathBuf,
}

#[allow(dead_code)]
impl HeadscaleFixture {
    /// Start a headscale server and create two pre-auth keys.
    ///
    /// The call panics when the headscale binary is absent. See
    /// [`super::headscale_bin`] for the lookup rule.
    ///
    /// A test of the fixture can join a node in its own process. The
    /// call therefore first prepares the signal handlers of the process
    /// ([`super::cover_signal_handlers`]).
    pub fn start() -> Self {
        super::cover_signal_handlers();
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
        // The server asks a public release list for a newer version before
        // each command. It waits for the answer before it listens. The
        // key `disable_check_updates` turns that check off. No call of the
        // fixture then leaves the host, and a slow network cannot hold the
        // start.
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
        std::fs::write(&cfg_path, &config).expect("the fixture configuration must be written");
        let cfg = cfg_path
            .to_str()
            .expect("the path must be text")
            .to_string();
        // The directory of the fixture sits under the temporary folder of
        // the test run. The error output thus stays in the scratch folder.
        let errors = dir.path().join("headscale.err");
        let (child, tracked) = serve(&hs_bin, &cfg, &errors, port);

        // The value owns the server from here on. A failed call below
        // therefore ends the server through the drop of the value.
        let mut fixture = HeadscaleFixture {
            child,
            url,
            key1: String::new(),
            key2: String::new(),
            _dir: dir,
            tracked,
            bin: hs_bin.clone(),
            cfg: cfg.clone(),
            errors,
        };
        let cfg = cfg.as_str();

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

/// The last path segment of a login URL of the fixture: the auth ID.
///
/// The fixture gives a login URL of the form
/// `<server_url>/register/<auth-id>`. A query or a fragment is no part
/// of the ID.
#[allow(dead_code)]
pub fn auth_id_of(url: &str) -> Option<&str> {
    let path = url.split(['?', '#']).next()?;
    let (head, id) = path.trim_end_matches('/').rsplit_once('/')?;
    (head.ends_with("/register") && !id.is_empty()).then_some(id)
}

#[allow(dead_code)]
impl HeadscaleFixture {
    /// Run one administrative call against the server and return its
    /// standard output.
    pub fn admin(&self, args: &[&str], label: &str) -> String {
        let mut all = vec!["--config", self.cfg.as_str()];
        all.extend_from_slice(args);
        let output = admin_call(&self.bin, &all, label);
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// End the server, as a lost control server does.
    ///
    /// The state directory stays, so [`HeadscaleFixture::restart`]
    /// brings the same tailnet back. The embedded DERP server ends with
    /// the server.
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        self.tracked.log_stop(End::of_wait(self.child.wait()));
    }

    /// Start the server again on the same port and state directory.
    pub fn restart(&mut self) {
        let port = self
            .url
            .rsplit(':')
            .next()
            .and_then(|port| port.parse::<u16>().ok())
            .expect("the URL of the fixture ends with its port");
        let (child, tracked) = serve(&self.bin, &self.cfg, &self.errors, port);
        self.child = child;
        self.tracked = tracked;
    }

    /// The process ID of the server.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Create one more reusable pre-auth key of the fixture tailnet.
    pub fn new_key(&self) -> String {
        create_key(&self.bin, &self.cfg)
    }

    /// Complete the login of one login URL, as a person in a browser
    /// does.
    ///
    /// The call runs `auth register --auth-id <id> --user lptr-test`.
    /// The ID is the last path segment of the URL.
    pub fn register_auth_url(&self, url: &str) {
        let id = auth_id_of(url)
            .unwrap_or_else(|| panic!("the login URL must end in /register/<id>: {url}"));
        self.admin(
            &["auth", "register", "--auth-id", id, "--user", "lptr-test"],
            "auth register",
        );
    }

    /// Every node of the server, as `nodes list --output json` gives
    /// them.
    pub fn nodes(&self) -> Vec<serde_json::Value> {
        let text = self.admin(&["nodes", "list", "--output", "json"], "nodes list");
        let value: serde_json::Value = serde_json::from_str(text.trim())
            .unwrap_or_else(|e| panic!("the node list must be JSON: {e}: {text}"));
        match value {
            serde_json::Value::Array(nodes) => nodes,
            serde_json::Value::Null => Vec::new(),
            other => panic!("the node list must be an array: {other}"),
        }
    }

    /// The node object of one hostname, or `None` when the server
    /// holds no such node.
    ///
    /// A node matches by its given name or by its name.
    pub fn node_json(&self, hostname: &str) -> Option<serde_json::Value> {
        self.nodes().into_iter().find(|node| {
            ["given_name", "name"]
                .iter()
                .any(|key| node.get(*key).and_then(|v| v.as_str()) == Some(hostname))
        })
    }

    /// Expire the node key of one hostname, as an admin does.
    ///
    /// The call runs `nodes expire --identifier <id>`. The node stays
    /// in the database and must log in again.
    pub fn expire_node(&self, hostname: &str) {
        let node = self
            .node_json(hostname)
            .unwrap_or_else(|| panic!("the server must hold the node {hostname}"));
        let id = node_id(&node);
        self.admin(
            &["nodes", "expire", "--identifier", &id, "--force"],
            "nodes expire",
        );
    }
}

/// The ID of one node object as text.
///
/// The JSON form gives the ID as a number or as a text.
#[allow(dead_code)]
pub fn node_id(node: &serde_json::Value) -> String {
    match node.get("id") {
        Some(serde_json::Value::Number(n)) => n.to_string(),
        Some(serde_json::Value::String(s)) => s.clone(),
        other => panic!("the node must carry an id: {other:?}"),
    }
}

/// The expiry time of one node object, as seconds since the epoch.
///
/// `None` names a node without an expiry.
#[allow(dead_code)]
pub fn node_expiry_secs(node: &serde_json::Value) -> Option<i64> {
    let expiry = node.get(NODE_EXPIRY_FIELD)?;
    if let Some(secs) = expiry.get("seconds") {
        return secs
            .as_i64()
            .or_else(|| secs.as_str().and_then(|s| s.parse().ok()));
    }
    None
}

/// The field of a node object that holds the expiry of its node key.
///
/// The first live read of an expired node pinned the name.
#[allow(dead_code)]
pub const NODE_EXPIRY_FIELD: &str = "expiry";

impl Drop for HeadscaleFixture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        self.tracked.log_stop(End::of_wait(self.child.wait()));
    }
}

/// Start `headscale serve` on `port`, and wait until it listens.
///
/// The error output of the server goes to the file `errors`. A file
/// takes it, because a pipe without a reader would hold the server at a
/// full buffer. The wait watches the child too. An exit of the child ends
/// the wait at once, and the panic names the exit status. A wait past
/// [`START_BUDGET`] kills the child. Both panics name the last lines of
/// the error output.
#[allow(dead_code)]
pub fn serve(
    bin: &std::path::Path,
    cfg: &str,
    errors: &std::path::Path,
    port: u16,
) -> (Child, Tracked) {
    let error_file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(errors)
        .expect("the error file of the fixture must open");
    let mut command = Command::new(bin);
    command
        .args(["serve", "--config", cfg])
        .stdout(Stdio::null())
        .stderr(Stdio::from(error_file));
    let mut child = command.spawn().expect("the headscale server must start");
    let tracked = Tracked::child(&command, &child)
        .listen(format!("127.0.0.1:{port}"))
        .config(std::path::Path::new(cfg));
    tracked.log_start();
    let start = Instant::now();
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            tracked.log_stop(End::of(status));
            panic!(
                "the headscale server of port {port} left with {status} after {:?}. \
                 The error output holds:\n{}",
                start.elapsed(),
                error_output(errors)
            );
        }
        if std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_ok() {
            return (child, tracked);
        }
        if start.elapsed() > START_BUDGET {
            let _ = child.kill();
            tracked.log_stop(End::of_wait(child.wait()));
            panic!(
                "the headscale server of port {port} did not listen inside {START_BUDGET:?}. \
                 The error output holds:\n{}",
                error_output(errors)
            );
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// The last lines of the error output of the server.
fn error_output(path: &std::path::Path) -> String {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return "(no error output)".to_string();
    }
    lines[lines.len().saturating_sub(ERROR_OUTPUT_LINES)..].join("\n")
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

/// Two Services on one fixture tailnet, linked over it.
///
/// Neither Service reaches the discovery daemon of the platform, so the
/// tailnet is the only path. The Target offers control of itself over
/// the tailnet, and the person at the Controller picks the card. Both
/// profiles carry the name `t`. The Controller node is `node-a`, and
/// the Target node is `node-b`.
///
/// The field order ends the holder, then both Services, then the
/// headscale server.
#[allow(dead_code)]
pub struct LinkedNodes {
    /// The guard of the session holder of the Target.
    _holder: super::holders::HolderGuard,
    /// The Service of the Target.
    pub target_service: super::ServiceProcess,
    /// The Service of the Controller.
    pub controller_service: super::ServiceProcess,
    /// The headscale server of the tailnet.
    pub fixture: HeadscaleFixture,
    /// The data directory of the Target.
    pub target_dir: tempfile::TempDir,
    /// The data directory of the Controller.
    pub controller_dir: tempfile::TempDir,
    /// The short identifier of the Target.
    pub target_short: String,
    /// The tailnet address of the Target.
    pub target_address: String,
    /// The tailnet address of the Controller.
    pub controller_address: String,
}

/// Start one Service of two linked Services.
///
/// The Service writes its debug records, and it never reaches the
/// discovery daemon of the platform.
#[allow(dead_code)]
pub fn linked_service(dir: &std::path::Path) -> super::ServiceProcess {
    super::ServiceProcess::builder(dir)
        .env("RUST_LOG", "debug")
        .without_local_discovery()
        .start()
}

/// The bound of the join of one node of two linked Services.
const LINKED_JOIN_BUDGET: Duration = Duration::from_secs(60);

/// Poll `network show <name> --json` until the node reads joined, and
/// return its first tailnet address.
#[allow(dead_code)]
pub fn joined_address(dir: &std::path::Path, name: &str, bound: Duration) -> String {
    let deadline = Instant::now() + bound;
    loop {
        let out = super::lptr_cmd(dir)
            .env("LC_ALL", "C")
            .args(["network", "show", name, "--json"])
            .timeout(Duration::from_secs(10))
            .output()
            .expect("show must run");
        let show: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_default();
        let address = show["ips"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|ip| ip.as_str())
            .find(|ip| ip.starts_with("100.64."))
            .map(str::to_string);
        if show["state"] == "joined"
            && let Some(address) = address
        {
            return address;
        }
        assert!(
            Instant::now() < deadline,
            "the node of {name} must join inside {bound:?}: {show}"
        );
        std::thread::sleep(Duration::from_millis(500));
    }
}

#[allow(dead_code)]
impl LinkedNodes {
    /// Start both Services, join both to the fixture, and link them.
    pub fn start() -> Self {
        Self::start_with(linked_service)
    }

    /// Start both Services with `service`, join both to the fixture, and
    /// link them. `service` starts the Service of one data directory.
    pub fn start_with(service: impl Fn(&std::path::Path) -> super::ServiceProcess) -> Self {
        let fixture = HeadscaleFixture::start();
        let controller_dir = tempfile::TempDir::new().expect("the data directory must exist");
        let target_dir = tempfile::TempDir::new().expect("the data directory must exist");
        let controller_service = service(controller_dir.path());
        let target_service = service(target_dir.path());
        join_one(
            controller_dir.path(),
            "t",
            "node-a",
            &fixture.url,
            &fixture.key1,
        );
        join_one(
            target_dir.path(),
            "t",
            "node-b",
            &fixture.url,
            &fixture.key2,
        );
        let controller_address = joined_address(controller_dir.path(), "t", LINKED_JOIN_BUDGET);
        let target_address = joined_address(target_dir.path(), "t", LINKED_JOIN_BUDGET);
        assert!(
            super::wait_for_overlay_peer(target_dir.path(), "t", &controller_address),
            "the Target must list the Controller"
        );
        assert!(
            super::wait_for_overlay_peer(controller_dir.path(), "t", &target_address),
            "the Controller must list the Target"
        );
        let run = super::link::drive_grant_add_network(
            target_dir.path(),
            controller_dir.path(),
            &controller_address,
            "t",
            super::link::Pick::True,
        );
        assert!(
            run.request.success(),
            "the offer must complete: {} {}",
            run.request.stdout_text(),
            run.request.stderr_text()
        );
        let target_id = super::link::self_device_id(target_dir.path());
        let target_short = lptr_identity::DeviceId::parse(&target_id)
            .expect("the Device ID of the Target must parse")
            .short();
        Self {
            _holder: super::holders::HolderGuard {
                data_dir: target_dir.path().to_path_buf(),
            },
            target_service,
            controller_service,
            fixture,
            target_dir,
            controller_dir,
            target_short,
            target_address,
            controller_address,
        }
    }

    /// Stop the Service of the Target and start it again on the same
    /// data directory.
    pub fn restart_target(&mut self) {
        self.target_service.stop_and_collect();
        self.target_service = linked_service(self.target_dir.path());
    }

    /// The data directory of the Target.
    pub fn target(&self) -> &std::path::Path {
        self.target_dir.path()
    }

    /// The data directory of the Controller.
    pub fn controller(&self) -> &std::path::Path {
        self.controller_dir.path()
    }

    /// Start one exec of the Controller on the Target over the tailnet.
    ///
    /// The command prints `started` first, so a case knows that the
    /// Session runs. It then sleeps for `secs` seconds.
    pub fn start_exec(&self, secs: u32) -> super::watch::WatchChild {
        let command = format!("echo started; sleep {secs}");
        super::watch::WatchChild::spawn(
            self.controller(),
            &[
                "terminal",
                "exec",
                &self.target_short,
                "--network",
                "t",
                "--",
                &command,
            ],
            "C",
        )
    }
}
