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
    /// The runtime that carries the IPC socket of the service.
    ///
    /// The service of the Controller runs on its own runtime. The stop
    /// of that service ends the runtime, so every task and every
    /// socket of the service ends with it. The exit of a service
    /// process ends them the same way.
    ipc: Option<tokio::runtime::Runtime>,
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
    ///
    /// The socket stands when this call returns, so a command line of
    /// the case finds it at once.
    fn serve_ipc(&mut self) {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the runtime of the service must build");
        let listener = {
            let _guard = runtime.enter();
            ipc_server::bind_ipc_socket(self.dir()).expect("the IPC socket must bind")
        };
        // SAFETY: `getuid` reads the real user of this process. It takes
        // no argument and touches no memory.
        let uid = unsafe { libc::getuid() };
        let server = ipc_server::IpcServer::new(Arc::clone(&self.daemon), uid);
        runtime.spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                server.handle_connection(stream).await;
            }
        });
        self.ipc = Some(runtime);
    }

    /// Stop the service of this Point.
    ///
    /// The runtime of the service ends. Every task of the service, and
    /// every socket that a task holds, ends with it. A client of the
    /// socket therefore reads the end of its connection.
    fn stop_service(&mut self) {
        if let Some(runtime) = self.ipc.take() {
            runtime.shutdown_background();
        }
        ipc_server::remove_socket(self.dir.path());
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
        self.stop_service();
    }
}

/// What the Target knows about the Controller.
#[derive(Clone, Copy)]
enum TargetTrust {
    /// The Target holds the grant of the Controller.
    Granted,
    /// The Target holds a record of the Controller without a grant.
    ///
    /// The Target controls the Controller, and the Controller controls
    /// nothing on the Target.
    LinkOnly,
    /// The Target holds no record of the Controller.
    Stranger,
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
        Self::start_with(TargetTrust::Granted).await
    }

    /// Start both services with one trust state on the Target.
    async fn start_with(trust: TargetTrust) -> Self {
        let mut controller = Service::start();
        let mut target = Service::start();
        target.listen().await;
        // The Controller controls the Target in every case. The record
        // of the Target carries the state of the case.
        controller.seed_record(&target, false, true);
        match trust {
            TargetTrust::Granted => target.seed_record(&controller, true, false),
            TargetTrust::LinkOnly => target.seed_record(&controller, false, true),
            TargetTrust::Stranger => {}
        }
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
        let child = self.spawn_exec(locale, args);
        wait_for_output(child, CLI_BOUND).await
    }

    /// Run one command on the Target inside a bound.
    ///
    /// A command that runs for minutes needs a bound above the one of
    /// a quick case.
    async fn exec_within(&self, bound: Duration, args: &[&str]) -> Output {
        let child = self.spawn_exec("C", args);
        wait_for_output(child, bound).await
    }

    /// Start one command on the Target and keep its process.
    fn spawn_exec(&self, locale: &str, args: &[&str]) -> Guard {
        let mut command = self.command(locale);
        command
            .arg("terminal")
            .arg("exec")
            .arg(self.target_prefix());
        command.args(args);
        Guard::new(command.spawn().expect("the lptr binary must start"))
    }

    /// Run one command through the local socket and record the stream.
    ///
    /// The call drives the client of this crate. The case therefore
    /// reads every update of the Service, its kind, and its arrival.
    async fn record(&self, args: RecordArgs<'_>) -> Recorded {
        let params = lptr_ipc::encode_body(&lptr_ipc::TerminalExecParams {
            point: self.target_prefix(),
            words: vec![args.command.to_string()],
            cwd: args.cwd.map(str::to_string),
        })
        .expect("the parameters must encode");
        let mut updates: Vec<Update> = Vec::new();
        let end = lptr::client::call_stream(
            self.controller.dir(),
            lptr_ipc::CMD_TERMINAL_EXEC,
            &params,
            |body| {
                updates.push(Update {
                    at: Instant::now(),
                    body: body.to_vec(),
                });
                Ok(())
            },
            None,
        )
        .await;
        match end {
            Ok(lptr::client::StreamEnd::Final(result)) => Recorded {
                updates,
                result,
                error: None,
            },
            Ok(lptr::client::StreamEnd::Stopped) => panic!("the case asks for no stop"),
            Err(lptr::client::ClientError::IpcError(error)) => Recorded {
                updates,
                result: None,
                error: Some(error),
            },
            Err(error) => panic!("the command must reach its end: {error}"),
        }
    }
}

/// What one recorded command runs.
struct RecordArgs<'a> {
    /// The working directory of the command.
    cwd: Option<&'a str>,
    /// The command text.
    command: &'a str,
}

/// One update of a recorded reply stream.
struct Update {
    /// The arrival of the update.
    at: Instant,
    /// The body of the update, as the wire carried it.
    body: Vec<u8>,
}

/// The reply stream of one command, as the client read it.
struct Recorded {
    /// The updates in order.
    updates: Vec<Update>,
    /// The result body of the final message.
    result: Option<Vec<u8>>,
    /// The error of the final message.
    error: Option<lptr_ipc::IpcError>,
}

impl Recorded {
    /// The decoded updates in order.
    fn decoded(&self) -> Vec<lptr_ipc::TerminalExecUpdate> {
        self.updates
            .iter()
            .map(|update| {
                lptr_ipc::decode_body::<lptr_ipc::TerminalExecUpdate>(&update.body)
                    .expect("every update must decode")
            })
            .collect()
    }

    /// The exit status of the command.
    fn exit(&self) -> lptr_ipc::TerminalExecResult {
        let body = self
            .result
            .as_ref()
            .expect("the final message must carry a result");
        lptr_ipc::decode_body(body).expect("the result must decode")
    }

    /// Every byte that the stream carried, updates and final together.
    fn bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for update in &self.updates {
            bytes.extend_from_slice(&update.body);
        }
        if let Some(result) = &self.result {
            bytes.extend_from_slice(result);
        }
        bytes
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

/// The bound on the end of one command of a case.
///
/// The Target signals the group and waits the grace of five seconds
/// before it sends the last signal. The bound covers that work.
const END_BOUND: Duration = Duration::from_secs(10);

/// Wait until the Target holds no process.
///
/// Every case that starts a long command ends that command before it
/// returns. A command that stays would run on this host after the
/// case.
async fn target_holds_no_process(target: &Service, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if target.daemon.processes().is_empty() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    target.daemon.processes().is_empty()
}

/// Wait for one command to end and take its output.
async fn wait_for_output(mut child: Guard, bound: Duration) -> Output {
    let collected =
        tokio::time::timeout(bound, tokio::task::spawn_blocking(move || child.output()))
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

    // The command line ends here, so the Target ends the command.
    drop(child);
    assert!(
        target_holds_no_process(&linked.target, END_BOUND).await,
        "the end of the command line must end the command"
    );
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

// ---------------------------------------------------------------------------
// The reply stream of the local socket
// ---------------------------------------------------------------------------

/// The lines that the streaming case reads.
const STREAM_LINES: usize = 120;

/// The bound of one line, from its write to its arrival.
const LINE_BOUND: Duration = Duration::from_secs(1);

/// The cost of one turn of the remote loop above its own sleep.
///
/// The command runs `sleep 1` once per line, and each turn starts that
/// program. The write of line `n` therefore comes a little after the
/// start plus `n - 1` seconds. The measured cost on this host is about
/// 2 milliseconds per turn. The bound holds double that.
const LOOP_COST_PER_LINE: Duration = Duration::from_millis(4);

/// Wait until the Target holds the entry of a command.
///
/// The entry stands just before the spawn, so the answer names the
/// start of the command.
async fn wait_for_the_spawn(target: &Service) -> Instant {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if !target.daemon.processes().is_empty() {
            return Instant::now();
        }
        assert!(Instant::now() < deadline, "the command must start");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A command that writes one line per second streams line by line.
///
/// The command runs for two minutes. The client reads one started
/// update, one update per line, and one final. Each line arrives
/// inside one second of its write on the Target. No part of this path
/// therefore holds the output back. No deadline ends the stream over
/// the two minutes.
///
/// Falsification: hold every block until the exit in `relay`
/// (`lptr-cap-terminal/src/provider.rs`). The first line then arrives
/// after two minutes and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_line_per_second_arrives_within_one_second() {
    let linked = Linked::start().await;
    let command = format!("for i in $(seq {STREAM_LINES}); do echo $i; sleep 1; done");
    let run = linked.record(RecordArgs {
        cwd: None,
        command: &command,
    });
    let (recorded, started) = tokio::join!(run, wait_for_the_spawn(&linked.target));

    // One started update, one update per line, and one final.
    let decoded = recorded.decoded();
    let mut lines = 0usize;
    let mut starts = 0usize;
    for (index, update) in decoded.iter().enumerate() {
        match update {
            lptr_ipc::TerminalExecUpdate::Started { .. } => {
                assert_eq!(index, 0, "the started update comes first");
                starts += 1;
            }
            lptr_ipc::TerminalExecUpdate::Output { fd, data } => {
                assert_eq!(
                    *fd,
                    lptr_ipc::FD_STDOUT,
                    "the command writes one descriptor"
                );
                lines += 1;
                let text = String::from_utf8_lossy(data);
                assert_eq!(
                    text.trim_end(),
                    lines.to_string(),
                    "each update carries the next line alone"
                );
                // The write of this line comes after the start plus the
                // turns of the loop before it.
                let waited = recorded.updates[index].at.duration_since(started);
                let written = LINE_BOUND * u32::try_from(lines - 1).unwrap_or(0)
                    + LOOP_COST_PER_LINE * u32::try_from(lines).unwrap_or(0);
                assert!(
                    waited <= written + LINE_BOUND,
                    "line {lines} must arrive inside one second of its write: {waited:?}"
                );
            }
        }
    }
    assert_eq!(starts, 1, "the Service sends one started update");
    assert_eq!(
        lines, STREAM_LINES,
        "the Service sends one update per line of the command"
    );
    let exit = recorded.exit();
    assert_eq!(
        exit.code,
        Some(0),
        "the final message carries the exit code"
    );
    assert_eq!(exit.signal, None, "no signal ended the command");
    assert!(
        recorded.error.is_none(),
        "the final message carries no error"
    );

    // The stream stood for two minutes. The deadline of a simple call
    // is 90 seconds, so no deadline touched this stream.
    let last = recorded
        .updates
        .last()
        .expect("the stream must carry updates")
        .at;
    let total = last.duration_since(started);
    assert!(
        total > Duration::from_secs(lptr::client::CLIENT_REPLY_TIMEOUT_SECS),
        "the stream must live past the deadline of a simple call: {total:?}"
    );
}

/// A silent command of 100 seconds ends with its own code.
///
/// The command writes nothing and runs past the deadline of a simple
/// call. The command line waits for it and reports its code.
///
/// Falsification: apply the deadline of a simple call to every message
/// in `read_reply` (`src/client.rs`). The command line then reports no
/// reply after 90 seconds and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_silent_100_seconds_then_exit_code() {
    /// The seconds that the command sleeps.
    const QUIET_SECS: u64 = 100;

    let linked = Linked::start().await;
    let started = Instant::now();
    let output = linked
        .exec_within(
            Duration::from_secs(QUIET_SECS + 60),
            &["--", &format!("sleep {QUIET_SECS}; exit 4")],
        )
        .await;
    let waited = started.elapsed();

    assert!(
        output.stdout.is_empty(),
        "the command writes no byte: {:?}",
        output.stdout_text()
    );
    assert!(
        output.stderr.is_empty(),
        "the command line writes no line of its own: {}",
        output.stderr
    );
    assert_eq!(output.code, 4, "the command line exits with the code");
    assert!(
        waited >= Duration::from_secs(QUIET_SECS),
        "the command line waits for the whole command: {waited:?}"
    );
}

/// A Service that stops under the stream gives the code three.
///
/// The command runs for 30 seconds. The Service of the Controller
/// stops after two seconds. The command line reads the end of its
/// connection. It prints the catalog line and exits with the code of a
/// stopped Service.
///
/// Falsification: return `EXIT_CODE_ERROR` for a stopped Service in
/// `report` (`src/commands/terminal.rs`). The exit code then reads one
/// and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_service_stop_mid_stream_exits_three() {
    let mut linked = Linked::start().await;
    let cat = Catalog::load(&["en".parse().expect("a valid language tag")]);
    let child = linked.spawn_exec("C", &["--", "sleep 30"]);

    // The command runs on the Target, so the stream stands.
    wait_for_the_spawn(&linked.target).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let stopped = Instant::now();
    linked.controller.stop_service();

    let output = wait_for_output(child, CLI_BOUND).await;
    let waited = stopped.elapsed();

    assert_eq!(
        output.code,
        lptr_ipc::EXIT_CODE_STOPPED,
        "a Service that stops gives the code three: {}",
        output.stderr
    );
    assert!(
        output
            .stderr
            .contains(&cat.error_service_stopped_mid_stream()),
        "the line comes from the catalog: {}",
        output.stderr
    );
    assert!(
        waited < Duration::from_secs(20),
        "the command line ends at the stop, not at the end of the command: {waited:?}"
    );
    // The Session of the Controller ended with its Service, so the
    // Target ends the command of that Session.
    assert!(
        target_holds_no_process(&linked.target, END_BOUND).await,
        "the stop of the Service must end the command"
    );
}

/// The stream of the local socket carries data and codes only.
///
/// The Service sends the bytes of the command, the identifiers of the
/// process, and the stable codes of a refusal. No line of the message
/// catalog crosses the socket. The command line renders every line of
/// its own from the code and the key.
///
/// Falsification: write the rendered signal line into `signal_name` in
/// `relay_exec` (`lptr-daemon/src/ipc_server.rs`). The stream then
/// carries a catalog line and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_no_localized_text_on_ipc_stream() {
    let linked = Linked::start().await;
    let cat = Catalog::load(&["en".parse().expect("a valid language tag")]);
    // Every line of this flow. No one of them may cross the socket.
    let lines = [
        cat.get("error-cwd-missing"),
        cat.get("error-cwd-unreadable"),
        cat.get("error-spawn-failed"),
        cat.get("error-no-grant"),
        cat.error_service_stopped_mid_stream(),
        cat.msg_exec_ended_by_signal(15, "SIGTERM"),
        cat.msg_exec_stopped(),
    ];
    let holds_a_line = |bytes: &[u8]| {
        let text = String::from_utf8_lossy(bytes).into_owned();
        lines
            .iter()
            .find(|line| text.contains(line.as_str()))
            .cloned()
    };

    // One command that writes to both descriptors and ends with zero.
    let recorded = linked
        .record(RecordArgs {
            cwd: None,
            command: "echo out; echo err 1>&2",
        })
        .await;
    let mut out = Vec::new();
    let mut err = Vec::new();
    for (index, update) in recorded.decoded().into_iter().enumerate() {
        match update {
            lptr_ipc::TerminalExecUpdate::Started { id, peer_short_id } => {
                assert_eq!(index, 0, "the started update comes first");
                assert_eq!(id.len(), 8, "the update carries the identifier: {id}");
                assert!(
                    id.chars().all(|c| c.is_ascii_hexdigit()),
                    "the identifier holds hex digits alone: {id}"
                );
                assert_eq!(
                    peer_short_id,
                    linked.target.device_id().short(),
                    "the update names the Point"
                );
            }
            lptr_ipc::TerminalExecUpdate::Output { fd, data } => {
                if fd == lptr_ipc::FD_STDERR {
                    err.extend_from_slice(&data);
                } else {
                    out.extend_from_slice(&data);
                }
            }
        }
    }
    assert_eq!(out, b"out\n", "the update carries the bytes of the command");
    assert_eq!(err, b"err\n", "the update carries the bytes of the command");
    let exit = recorded.exit();
    assert_eq!(exit.code, Some(0), "the final message carries the code");
    assert_eq!(
        exit.signal_name, None,
        "a command without a signal names none"
    );
    assert_eq!(
        holds_a_line(&recorded.bytes()),
        None,
        "the stream must carry no line of the catalog"
    );

    // One command that a signal ends. The final carries the number and
    // the name of the signal, and no line.
    let recorded = linked
        .record(RecordArgs {
            cwd: None,
            command: "kill -TERM $$",
        })
        .await;
    let exit = recorded.exit();
    assert_eq!(exit.signal, Some(15), "the final carries the number");
    assert_eq!(
        exit.signal_name.as_deref(),
        Some("SIGTERM"),
        "the final carries the name of the signal"
    );
    assert_eq!(
        holds_a_line(&recorded.bytes()),
        None,
        "the stream must carry no line of the catalog"
    );

    // One refused command. The final carries the code and the key.
    let recorded = linked
        .record(RecordArgs {
            cwd: Some("/no-such-directory-of-a-case"),
            command: "pwd",
        })
        .await;
    assert!(
        recorded.updates.is_empty(),
        "a refused command sends no update"
    );
    let error = recorded.error.expect("the final must carry the error");
    assert_eq!(error.code, "cwd_missing", "the final carries the code");
    assert_eq!(
        error.key, "error-cwd-missing",
        "the final carries the key of the line"
    );
    assert!(
        error.args.is_empty(),
        "the line of this code takes no argument: {:?}",
        error.args
    );
    assert_eq!(
        holds_a_line(error.key.as_bytes()),
        None,
        "the key is no line of the catalog"
    );
}

// ---------------------------------------------------------------------------
// The refusal of a command without authorization
// ---------------------------------------------------------------------------

/// The bound of the refusal of the Target.
const REFUSAL_BOUND: Duration = Duration::from_secs(5);

/// A Point that holds no grant on the Target is refused.
///
/// The Target controls the Controller, and the Controller controls
/// nothing on the Target. The gate of the Target therefore refuses the
/// stream of the command. The command line names the missing grant, it
/// exits with one, and the Target starts no process.
///
/// Falsification: admit every capability stream in `StreamGate::answer`
/// (`lptr-daemon/src/lib.rs`). The Target then runs the command, the
/// exit code turns to zero, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_reverse_link_exec_exits_one_names_authorization() {
    let linked = Linked::start_with(TargetTrust::LinkOnly).await;
    let english = Catalog::load(&["en".parse().expect("a valid language tag")]);

    let start = Instant::now();
    let output = linked.exec(&["--", "id"]).await;
    let took = start.elapsed();

    assert_eq!(output.code, 1, "a refused command exits with one");
    assert!(
        took < REFUSAL_BOUND,
        "the refusal must come inside five seconds: {took:?}"
    );
    assert!(
        output.stderr.contains(&english.get("error-no-grant")),
        "the line names the missing grant: {}",
        output.stderr
    );
    assert!(
        output.stdout.is_empty(),
        "a refused command writes no output: {:?}",
        output.stdout
    );
    assert_eq!(
        linked.target.daemon.processes().len(),
        0,
        "the refusal starts no process on the Target"
    );
    assert!(
        target_holds_no_process(&linked.target, REFUSAL_BOUND).await,
        "the Target holds no entry after the refusal"
    );
}

/// A Point without a record is refused at the handshake.
///
/// The Target holds no record of the Controller, so the listener
/// refuses the connection after the handshake. The command line prints
/// the refusal line of the ping command and exits with one.
///
/// Falsification: let `seed_record` of the Stranger case write the
/// record of a granted Point. The handshake then passes, the command
/// runs, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_no_record_handshake_refused_exits_one() {
    let linked = Linked::start_with(TargetTrust::Stranger).await;
    let english = Catalog::load(&["en".parse().expect("a valid language tag")]);

    let output = linked.exec(&["--", "id"]).await;

    assert_eq!(output.code, 1, "a refused command exits with one");
    assert!(
        output.stderr.contains(&english.get("error-peer-rejected")),
        "the line is the handshake refusal of the ping command: {}",
        output.stderr
    );
    assert!(
        output.stdout.is_empty(),
        "a refused command writes no output: {:?}",
        output.stdout
    );
    assert_eq!(
        linked.target.daemon.processes().len(),
        0,
        "the refusal starts no process on the Target"
    );
}

/// The refusal lines follow the locale of the person.
///
/// The command line prints the refusal of the Target from the catalog
/// of that locale. No text of the refusal is English by hand.
///
/// Falsification: write the grant refusal as English text in
/// `render_ipc_error` (`lptr/src/i18n.rs`). The German assertion then
/// goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_refusal_lines_localized() {
    let linked = Linked::start_with(TargetTrust::LinkOnly).await;
    let german = Catalog::load(&["de".parse().expect("a valid language tag")]);
    let english = Catalog::load(&["en".parse().expect("a valid language tag")]);

    let output = linked.exec_in_locale("de_DE.UTF-8", &["--", "id"]).await;

    assert_eq!(output.code, 1, "a refused command exits with one");
    assert!(
        output.stderr.contains(&german.get("error-no-grant")),
        "the refusal line comes from the German catalog: {}",
        output.stderr
    );
    assert!(
        !output.stderr.contains(&english.get("error-no-grant")),
        "the English line must not reach a German screen: {}",
        output.stderr
    );
    assert_eq!(
        linked.target.daemon.processes().len(),
        0,
        "the refusal starts no process on the Target"
    );
}
