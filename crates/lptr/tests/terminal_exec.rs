//! Command-line tests of one command on a Point.
//!
//! Each case starts two services inside the test process. One is the
//! Controller: it binds the standard IPC socket, so the real `lptr`
//! binary talks to it. The other is the Target: it listens on the
//! loopback address and runs the command.
//!
//! The trust store and the discovery cache of each service are seeded
//! directly. No DNS-SD daemon takes part, so these cases run in the
//! normal suite.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use lptr::i18n::Catalog;
use lptr_daemon::{Daemon, TrustLinkGate, TrustPeerLookup, ipc_server};
use lptr_identity::{DeviceId, SpkiDer};
use lptr_secure::session::Session;
use lptr_secure::{LinkGate, ServerConfigs, SessionMode, TrustLookup};
use lptr_transport::DiscoveredPoint;
use lptr_trust::store::{ControlGrant, ControlLink, PeerRecord};
use tokio::net::TcpListener;

/// The bound on one command-line call of these cases.
const CLI_BOUND: Duration = Duration::from_secs(60);

/// The bound of the first byte of a command on this host.
///
/// The case measures from the entry of the process registry of the
/// Target. The measured path is the spawn, the pipe, the wire, and the
/// local socket of the client.
const FIRST_BYTE_BOUND: Duration = Duration::from_millis(200);

// ---------------------------------------------------------------------------
// Two services inside the test process
// ---------------------------------------------------------------------------

/// One running service with its data directory.
struct Service {
    /// The daemon state of the service.
    daemon: Arc<Daemon>,
    /// The loopback port of the channel listener, when it listens.
    port: u16,
    /// The accept task of the channel listener.
    accept: Option<tokio::task::JoinHandle<()>>,
    /// The accept task of the IPC socket.
    ipc: Option<tokio::task::JoinHandle<()>>,
    /// The data directory. The service ends when it drops.
    dir: tempfile::TempDir,
}

impl Service {
    /// Start a service with a fresh identity in a fresh directory.
    fn start() -> Self {
        let dir = tempfile::TempDir::new().expect("the data directory must exist");
        ipc_server::ensure_dir_permissions(dir.path())
            .expect("the data directory permissions must apply");
        let daemon =
            Arc::new(Daemon::start(dir.path().to_path_buf()).expect("the service must start"));
        Self {
            daemon,
            port: 0,
            accept: None,
            ipc: None,
            dir,
        }
    }

    /// The data directory of the service.
    fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// The Device of the service.
    fn device_id(&self) -> DeviceId {
        self.daemon.identity().device_id().clone()
    }

    /// The public key of the service.
    fn spki(&self) -> SpkiDer {
        self.daemon.identity().public_key().clone()
    }

    /// The listener configurations of the service.
    fn configs(&self) -> Arc<ServerConfigs> {
        let gate: Arc<dyn LinkGate> =
            Arc::new(TrustLinkGate::new(Arc::clone(self.daemon.link_manager())));
        let trust: Arc<dyn TrustLookup> =
            Arc::new(TrustPeerLookup::new(Arc::clone(self.daemon.trust_store())));
        Arc::new(
            ServerConfigs::new(self.daemon.identity().signer(), trust, gate)
                .expect("the listener configurations must build"),
        )
    }

    /// Start the channel listener of the Target.
    async fn listen(&mut self) {
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("the loopback listener must bind");
        self.port = listener
            .local_addr()
            .expect("the listener must report its address")
            .port();
        let configs = self.configs();
        self.daemon
            .set_handshake_materials(self.port, Arc::clone(&configs));
        let daemon = Arc::clone(&self.daemon);
        self.accept = Some(tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                let _ = stream.set_nodelay(true);
                let configs = Arc::clone(&configs);
                let daemon = Arc::clone(&daemon);
                tokio::spawn(async move {
                    let (stream, outcome) =
                        match lptr_secure::accept(stream, configs.as_ref()).await {
                            Ok(admitted) => admitted,
                            Err(error) => {
                                lptr_daemon::log_handshake_refusal(&error);
                                return;
                            }
                        };
                    if outcome.mode() != SessionMode::Linked {
                        return;
                    }
                    let session =
                        Session::new(outcome.peer_device_id().clone(), outcome.mode(), false);
                    let _ = daemon.admit_session(stream, outcome, session).await;
                });
            }
        }));
    }

    /// Start the IPC socket of the Controller.
    fn serve_ipc(&mut self) {
        let listener = ipc_server::bind_ipc_socket(self.dir()).expect("the IPC socket must bind");
        // SAFETY: `getuid` reads the real user of this process. It takes
        // no argument and touches no memory.
        let uid = unsafe { libc::getuid() };
        let server = ipc_server::IpcServer::new(Arc::clone(&self.daemon), uid);
        self.ipc = Some(tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                server.handle_connection(stream).await;
            }
        }));
    }

    /// Write one record of a peer into the trust store.
    fn seed_record(&self, peer: &Service, grant: bool, link: bool) {
        let record = PeerRecord {
            device_id: peer.device_id(),
            public_key_spki: peer.spki(),
            display_name: "peer".to_string(),
            linked_at: 1000,
            last_seen: 1000,
            control_grant: grant.then(|| ControlGrant {
                controller_id: peer.device_id(),
                granted_at: 1000,
                capabilities: Vec::new(),
            }),
            control_link: link.then_some(ControlLink { since: 1000 }),
        };
        self.daemon
            .trust_store()
            .lock()
            .expect("the trust store lock must hold")
            .insert(record)
            .expect("the record must be written");
    }

    /// Write the loopback address of a peer into the discovery cache.
    fn seed_discovery(&self, peer: &Service) {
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
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(task) = self.accept.take() {
            task.abort();
        }
        if let Some(task) = self.ipc.take() {
            task.abort();
        }
        ipc_server::remove_socket(self.dir.path());
    }
}

/// One Controller and the Target that it controls.
struct Linked {
    /// The Point that runs the command line.
    controller: Service,
    /// The Point that runs the command.
    target: Service,
}

impl Linked {
    /// Start both services and link them in one direction.
    async fn start() -> Self {
        let mut controller = Service::start();
        let mut target = Service::start();
        target.listen().await;
        // The Controller controls the Target, and the Target holds the
        // grant of the Controller.
        controller.seed_record(&target, false, true);
        target.seed_record(&controller, true, false);
        controller.seed_discovery(&target);
        controller.serve_ipc();
        Self { controller, target }
    }

    /// The prefix of the Target for the command line.
    fn target_prefix(&self) -> String {
        self.target.device_id().full()[..12].to_string()
    }

    /// Build one `lptr` command against the Controller.
    fn command(&self, locale: &str) -> std::process::Command {
        let mut command = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"));
        command
            .env("LPTR_DATA_DIR", self.controller.dir())
            .env("LC_ALL", locale)
            .env("LANG", locale)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        command
    }

    /// Run one command on the Target and collect the output.
    async fn exec(&self, args: &[&str]) -> Output {
        self.exec_in_locale("C", args).await
    }

    /// Run one command on the Target under one locale.
    async fn exec_in_locale(&self, locale: &str, args: &[&str]) -> Output {
        let mut command = self.command(locale);
        command
            .arg("terminal")
            .arg("exec")
            .arg(self.target_prefix());
        command.args(args);
        let child = Guard::new(command.spawn().expect("the lptr binary must start"));
        wait_for_output(child).await
    }
}

/// The output of one finished command.
struct Output {
    /// The exit code of the command line.
    code: i32,
    /// Every byte of the standard output.
    stdout: Vec<u8>,
    /// The error output as text.
    stderr: String,
}

impl Output {
    /// The standard output as text.
    fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
}

/// A command process that ends when the guard drops.
struct Guard(Option<std::process::Child>);

impl Guard {
    /// Take a spawned command under the guard.
    fn new(child: std::process::Child) -> Self {
        Self(Some(child))
    }

    /// Collect the output of the finished command.
    fn output(&mut self) -> std::process::Output {
        self.0
            .take()
            .expect("the command must still stand under the guard")
            .wait_with_output()
            .expect("the output of the command must arrive")
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Wait for one command to end and take its output.
async fn wait_for_output(mut child: Guard) -> Output {
    let collected = tokio::time::timeout(
        CLI_BOUND,
        tokio::task::spawn_blocking(move || child.output()),
    )
    .await
    .expect("the command must end inside the bound")
    .expect("the reader task must not panic");
    Output {
        code: collected.status.code().unwrap_or(-1),
        stdout: collected.stdout,
        stderr: String::from_utf8_lossy(&collected.stderr).into_owned(),
    }
}

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

/// The two outputs and the exit code of one command cross the wire.
///
/// The command writes to both descriptors in an interleaved way and
/// ends with the code three. Each stream keeps its own order, and the
/// command line exits with that code.
///
/// Falsification: write every block on the standard output in
/// `write_output` (`src/commands/terminal.rs`). The error output of the
/// case then holds no line of the command and it goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_stdout_stderr_and_exit_code() {
    let linked = Linked::start().await;
    let output = linked
        .exec(&[
            "--",
            "echo one; echo first 1>&2; echo two; echo second 1>&2; exit 3",
        ])
        .await;

    assert_eq!(
        output.stdout_text(),
        "one\ntwo\n",
        "the output keeps its order"
    );
    assert!(
        output.stderr.contains("first\nsecond\n"),
        "the error output keeps its order: {}",
        output.stderr
    );
    assert_eq!(output.code, 3, "the command line exits with the code");
}

/// A command that no path holds gives the code of the shell.
///
/// Falsification: answer the error code of the command line in
/// `final_code` (`src/commands/terminal.rs`). The exit code then reads
/// one and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_missing_command_exits_127() {
    let linked = Linked::start().await;
    let output = linked.exec(&["--", "no-such-command-xyz"]).await;

    assert_eq!(output.code, 127, "the code of the shell passes through");
    assert!(
        !output.stderr.is_empty(),
        "the message of the shell reaches the error output"
    );
    assert!(
        !output.stderr.contains("error:"),
        "the command line adds no line of its own: {}",
        output.stderr
    );
}

/// A signal gives 128 plus its number and one catalog line.
///
/// Falsification: drop the signal arm of `final_code`
/// (`src/commands/terminal.rs`). The exit code then reads the error
/// code and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_signal_exits_143_with_message() {
    let linked = Linked::start().await;
    let cat = Catalog::load(&["en".parse().expect("a valid language tag")]);

    let output = linked.exec(&["--", "kill -TERM $$"]).await;
    assert_eq!(output.code, 143, "the code is 128 plus the number");
    assert!(
        output
            .stderr
            .contains(&cat.msg_exec_ended_by_signal(15, "SIGTERM")),
        "the line names the number and the name: {}",
        output.stderr
    );

    let output = linked.exec(&["--", "kill -KILL $$"]).await;
    assert_eq!(output.code, 137, "the code is 128 plus the number");
    assert!(
        output
            .stderr
            .contains(&cat.msg_exec_ended_by_signal(9, "SIGKILL")),
        "the line names the number and the name: {}",
        output.stderr
    );
}

/// A named working directory carries the command.
///
/// Falsification: drop the working directory from the parameters of
/// the request in `run_exec` (`src/commands/terminal.rs`). The command
/// then runs in the home of the user and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_cwd_runs_there() {
    let linked = Linked::start().await;
    let output = linked.exec(&["--cwd", "/tmp", "--", "pwd"]).await;

    assert_eq!(output.code, 0, "the command must end with zero");
    assert_eq!(
        output.stdout_text().trim_end(),
        "/tmp",
        "the command runs in the named directory"
    );
}

/// A working directory that does not exist stops the command.
///
/// The Target answers before any process starts. The command line
/// prints the catalog line and exits with the error code.
///
/// Falsification: let `SpawnRequest::prepare`
/// (`lptr-cap-terminal/src/spawn.rs`) keep a path that no directory
/// holds. The command then starts and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_cwd_missing_exits_one() {
    let linked = Linked::start().await;
    let cat = Catalog::load(&["en".parse().expect("a valid language tag")]);
    let output = linked
        .exec(&["--cwd", "/no-such-directory-of-a-case", "--", "pwd"])
        .await;

    assert_eq!(output.code, 1, "a refused command exits with one");
    assert!(
        output.stderr.contains(&cat.get("error-cwd-missing")),
        "the line comes from the catalog: {}",
        output.stderr
    );
    assert!(
        output.stdout.is_empty(),
        "no process wrote one byte: {:?}",
        output.stdout_text()
    );
    assert_eq!(
        linked.target.daemon.processes().len(),
        0,
        "the Target keeps no entry of a refused command"
    );
}

/// A command without a word is a usage error.
///
/// The command line sends no request at all, so the exit code is the
/// usage code. The help output holds no terminal group.
///
/// Falsification: drop the empty check of `Command::Terminal` in
/// `src/main.rs`. The command line then sends a request and the exit
/// code goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_command_usage_exit_two() {
    let dir = tempfile::TempDir::new().expect("the data directory must exist");
    let cat = Catalog::load(&["en".parse().expect("a valid language tag")]);

    for arguments in [
        vec!["terminal", "exec", "abcdefabcdef", "--"],
        vec!["terminal", "exec", "abcdefabcdef"],
    ] {
        let output = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
            .env("LPTR_DATA_DIR", dir.path())
            .env("LC_ALL", "C")
            .args(&arguments)
            .output()
            .expect("the lptr binary must start");
        assert_eq!(
            output.status.code(),
            Some(2),
            "a command without a word is a usage error: {arguments:?}"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(&cat.error_exec_no_words()),
            "the line comes from the catalog: {stderr}"
        );
    }

    // The hidden group adds no line to the help output.
    let help = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env("LPTR_DATA_DIR", dir.path())
        .env("LC_ALL", "C")
        .arg("--help")
        .output()
        .expect("the lptr binary must start");
    let text = String::from_utf8_lossy(&help.stdout);
    assert!(
        !text.contains("terminal"),
        "the help output must hide the group: {text}"
    );
}

/// Every byte of a binary output reaches the standard output.
///
/// The command writes one block of random bytes. The case compares the
/// bytes with the reference, under a locale that is not English.
///
/// Falsification: write the output as text in `write_output`
/// (`src/commands/terminal.rs`). The byte comparison then goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_binary_output_unchanged() {
    let linked = Linked::start().await;
    let reference = tempfile::NamedTempFile::new().expect("the reference file must exist");
    let path = reference.path().to_string_lossy().into_owned();
    let output = linked
        .exec_in_locale(
            "zh_CN.UTF-8",
            &["--", &format!("head -c 1048576 /dev/urandom | tee {path}")],
        )
        .await;

    assert_eq!(output.code, 0, "the command must end with zero");
    let bytes = std::fs::read(reference.path()).expect("the reference must read");
    assert_eq!(bytes.len(), 1_048_576, "the command wrote one block");
    assert_eq!(
        output.stdout, bytes,
        "every byte of the command must reach the standard output"
    );
}

/// The first byte of a command arrives at once.
///
/// The case reads the entry of the process registry of the Target. It
/// then reads the first byte of the command line. The time between the
/// two covers the spawn, the pipe, the wire, and the local socket.
///
/// Falsification: hold every block until the exit in `relay`
/// (`lptr-cap-terminal/src/provider.rs`). The first byte then arrives
/// after the command ends and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_first_byte_within_200ms_on_lan() {
    use std::io::Read;

    let linked = Linked::start().await;
    let mut command = linked.command("C");
    command
        .arg("terminal")
        .arg("exec")
        .arg(linked.target_prefix())
        .arg("--")
        .arg("echo first; sleep 5");
    let mut child = Guard::new(command.spawn().expect("the lptr binary must start"));
    let mut stdout = child
        .0
        .as_mut()
        .expect("the command must stand")
        .stdout
        .take()
        .expect("the command must carry its output");

    // The entry of the registry stands just before the spawn of the
    // command.
    let deadline = Instant::now() + Duration::from_secs(20);
    while linked.target.daemon.processes().is_empty() {
        assert!(Instant::now() < deadline, "the command must start");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let started = Instant::now();

    let first = tokio::task::spawn_blocking(move || {
        let mut buffer = [0u8; 6];
        stdout.read_exact(&mut buffer).map(|()| buffer)
    });
    let first = tokio::time::timeout(Duration::from_secs(10), first)
        .await
        .expect("the first byte must arrive inside the bound")
        .expect("the reader task must not panic")
        .expect("the first bytes must read");
    let waited = started.elapsed();

    assert_eq!(&first, b"first\n", "the first line of the command arrives");
    assert!(
        waited < FIRST_BYTE_BOUND,
        "the first byte must arrive inside the bound: {waited:?}"
    );
    drop(child);
}

/// Two commands of one Controller run at the same time.
///
/// The quick command answers first, and each command keeps its own
/// exit code. The registry of the Target holds one entry per command
/// while both run.
///
/// Falsification: let the Service open one stream per Session in
/// `handle_terminal_exec_flow` (`lptr-daemon/src/ipc_server.rs`). The
/// two commands then meet on one stream and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_two_execs_at_once() {
    let linked = Linked::start().await;
    let slow = linked.exec(&["--", "sleep 3; echo a; exit 1"]);
    let quick = linked.exec(&["--", "sleep 1; echo b; exit 2"]);
    let counted = async {
        // Both entries stand while the two commands run.
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut seen = 0;
        while Instant::now() < deadline {
            seen = seen.max(linked.target.daemon.processes().len());
            if seen >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        seen
    };
    let (slow, quick, seen) = tokio::join!(slow, quick, counted);

    assert_eq!(seen, 2, "the registry holds one entry per command");
    assert_eq!(quick.stdout_text(), "b\n", "each command keeps its output");
    assert_eq!(quick.code, 2, "each command keeps its code");
    assert_eq!(slow.stdout_text(), "a\n", "each command keeps its output");
    assert_eq!(slow.code, 1, "each command keeps its code");
    assert_eq!(
        linked.target.daemon.processes().len(),
        0,
        "both entries leave the registry"
    );
}

/// The lines of the command line come from the catalog.
///
/// The output of the command never changes with the locale. The lines
/// of the command line follow the locale of the person.
///
/// Falsification: write the signal line as English text in
/// `final_code` (`src/commands/terminal.rs`). The line then leaves the
/// catalog and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_localized_lines_command_output_untouched() {
    let linked = Linked::start().await;
    let german = Catalog::load(&["de".parse().expect("a valid language tag")]);

    let output = linked
        .exec_in_locale("de_DE.UTF-8", &["--", "echo hello"])
        .await;
    assert_eq!(
        output.stdout_text(),
        "hello\n",
        "the output of the command never changes with the locale"
    );
    assert_eq!(output.code, 0, "the command must end with zero");

    let output = linked
        .exec_in_locale("de_DE.UTF-8", &["--", "kill -TERM $$"])
        .await;
    assert_eq!(output.code, 143, "the code is 128 plus the number");
    assert!(
        output
            .stderr
            .contains(&german.msg_exec_ended_by_signal(15, "SIGTERM")),
        "the signal line comes from the German catalog: {}",
        output.stderr
    );

    let output = linked
        .exec_in_locale("de_DE.UTF-8", &["--cwd", "/no-such-directory", "--", "pwd"])
        .await;
    assert_eq!(output.code, 1, "a refused command exits with one");
    assert!(
        output.stderr.contains(&german.get("error-cwd-missing")),
        "the directory line comes from the German catalog: {}",
        output.stderr
    );
}
