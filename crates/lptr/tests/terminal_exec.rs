//! Command-line tests of one command on a Point.
//!
//! Each case starts two services inside the test process. One is the
//! Controller: it binds the standard IPC socket, so the real `lptr`
//! binary talks to it. The other is the Target: it listens on the
//! loopback address. Its session holder runs the command, from the
//! `lptr` binary of this build. The command has no session, so it runs in
//! an ephemeral terminal session. A guard ends the holder of each case.
//!
//! The trust store and the discovery cache of each service are seeded
//! directly. No DNS-SD daemon takes part, so these cases run in the
//! normal suite.

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lptr::i18n::Catalog;
use lptr_daemon::{Daemon, TrustLinkGate, TrustPeerLookup, ipc_server};
use lptr_identity::{DeviceId, SpkiDer};
use lptr_secure::session::Session;
use lptr_secure::{LinkGate, ServerConfigs, SessionMode, TrustLookup};
use lptr_transport::DiscoveredPoint;
use lptr_trust::store::{ControlGrant, ControlLink, PeerRecord};
use tokio::net::TcpListener;

mod common;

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
///
/// The guard of the holder comes first, so it ends the holder before the
/// data directory of the Target goes.
struct Linked {
    /// The guard of the session holder of the Target.
    _holder: common::holders::HolderGuard,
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
        // The session holder of the Target runs from the `lptr` binary.
        target
            .daemon
            .terminal()
            .set_holder_exe(assert_cmd::cargo::cargo_bin("lptr"));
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
        Self {
            _holder: common::holders::HolderGuard {
                data_dir: target.dir().to_path_buf(),
            },
            controller,
            target,
        }
    }

    /// The prefix of the Target for the command line.
    fn target_prefix(&self) -> String {
        self.target.device_id().full()[..12].to_string()
    }

    /// Build one `lptr` command against the Controller.
    fn command(&self, locale: &str) -> std::process::Command {
        let mut command = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"));
        command.env_remove("RUST_LOG");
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

    /// Run `terminal list --json` against the Target.
    async fn exec_list(&self) -> Output {
        let mut command = self.command("C");
        command
            .arg("terminal")
            .arg("list")
            .arg(self.target_prefix())
            .arg("--json");
        wait_for_output(
            Guard::new(command.spawn().expect("the lptr binary must start")),
            CLI_BOUND,
        )
        .await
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
            session: None,
            run_async: false,
            network: None,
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
                    wall: SystemTime::now(),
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
    /// The arrival of the update on the clock of the host.
    ///
    /// A command can write the time of its own line. A case then
    /// compares that time with this one.
    wall: SystemTime,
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

    /// The process number of the command line.
    fn pid(&self) -> i32 {
        let id = self
            .0
            .as_ref()
            .expect("the command must still stand under the guard")
            .id();
        i32::try_from(id).unwrap_or(-1)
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

/// The number of rows in the process registry of the Target.
///
/// The rows hold the processes of the Service and the mirror of the
/// session holder. A command runs as a child of the holder, so its row is
/// a row of the mirror.
fn process_count(target: &Service) -> usize {
    target.daemon.processes().rows(None).len()
}

/// Wait until the Target holds no process.
///
/// Every case that starts a long command ends that command before it
/// returns. A command that stays would run on this host after the
/// case.
async fn target_holds_no_process(target: &Service, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if process_count(target) == 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    process_count(target) == 0
}

/// The room that a case gives the scheduler of the host.
///
/// A bound of this feature is a bound of the Target. A case reads it
/// from the outside, so it adds this room and no more.
const MARGIN: Duration = Duration::from_millis(300);

/// The bound of one command line that this case starts.
///
/// A revoke waits for the processes of the Controller. This bound
/// covers that work on a slow host, and it ends a command line that
/// answers nothing.
const COMMAND_BOUND: Duration = Duration::from_secs(30);

/// Run one command line and take its output, inside a bound.
///
/// The call polls the child to a deadline. It ends a child that
/// passes that deadline, so no case waits without an end.
async fn run_bounded(command: &mut std::process::Command, bound: Duration) -> std::process::Output {
    let mut child = command
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the command line must start");
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output().expect("the output must read"),
            Ok(None) => tokio::time::sleep(Duration::from_millis(20)).await,
            Err(error) => panic!("the command line must answer: {error}"),
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!("the command line must end inside {bound:?}");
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
    assert_eq!(
        stderr_lines(&output.stderr),
        1,
        "the run writes one line of the catalog: {}",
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
    assert_eq!(
        stderr_lines(&output.stderr),
        1,
        "the run writes one line of the catalog: {}",
        output.stderr
    );
}

/// The number of lines of one error output.
fn stderr_lines(text: &str) -> usize {
    text.lines().filter(|line| !line.trim().is_empty()).count()
}

/// A named working directory carries the command.
///
/// The case compares the canonical path of the directory. A host can
/// hold the named directory as a link, and macOS does. Both Services
/// run on this host, so the canonical path here is the canonical path
/// of the Target.
///
/// Falsification: drop the working directory from the parameters of
/// the request in `run_exec` (`src/commands/terminal.rs`). The command
/// then runs in the home of the user and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_cwd_runs_there() {
    let linked = Linked::start().await;
    let output = linked.exec(&["--cwd", "/tmp", "--", "pwd"]).await;

    assert_eq!(output.code, 0, "the command must end with zero");
    let named = std::fs::canonicalize("/tmp").expect("the named directory must stand");
    let reached = std::fs::canonicalize(output.stdout_text().trim_end())
        .expect("the command must print a directory");
    assert_eq!(
        reached,
        named,
        "the command runs in the named directory: {}",
        output.stdout_text()
    );
}

/// A working directory that does not exist stops the command.
///
/// The Target answers before any process starts. The command line
/// prints the catalog line and exits with the error code.
///
/// Falsification: let `Holder::start_ephemeral`
/// (`lptr-cap-terminal/src/holder/mod.rs`) skip the check of the
/// directory. The command then starts and the case goes RED.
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
        process_count(&linked.target),
        0,
        "the Target keeps no entry of a refused command"
    );
}

/// A command without a word is a usage error.
///
/// The command line sends no request at all, so the exit code is the
/// usage code.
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
            .env_remove("RUST_LOG")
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
}

/// The help rows of one help page: the first word of each command row.
fn help_rows(dir: &Path, arguments: &[&str]) -> Vec<String> {
    let help = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", dir)
        .env("LC_ALL", "C")
        .args(arguments)
        .arg("--help")
        .output()
        .expect("the lptr binary must start");
    assert!(help.status.success(), "the help must exit with zero");
    let text = String::from_utf8_lossy(&help.stdout);
    let mut rows = Vec::new();
    let mut in_commands = false;
    for line in text.lines() {
        if line.starts_with("Commands:") {
            in_commands = true;
            continue;
        }
        if in_commands && !line.starts_with("  ") {
            in_commands = false;
        }
        if in_commands && let Some(word) = line.split_whitespace().next() {
            rows.push(word.to_string());
        }
    }
    rows
}

/// The public `terminal exec` runs the cases of the earlier hidden form.
///
/// The help lists the `terminal` group, and the group lists `exec` and
/// `result`. The help of `attach` holds no `--control`: that flag stays
/// hidden. The cases of the earlier form then run through the public
/// form, with no session, and keep their observations. Two outputs keep
/// their order, and the code 3 passes. A missing command gives 127 with
/// the line of the shell alone. A signal gives 143 and one catalog line.
/// `--cwd` runs the command there, and a missing directory gives the
/// catalog line, exit code 1, and no output. Binary bytes pass unchanged.
/// A command without a word is a usage error. After every case the Target
/// holds no process and the holder no ephemeral session: `terminal list`
/// shows none.
///
/// The other cases of the earlier form are the `lan_` cases of this file.
/// They run through the same public form.
///
/// Falsification: put `hide = true` back on the `Terminal` group in
/// `src/main.rs`. The help rows then miss `terminal`, and the first
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn public_form_runs_it005_cases() {
    let dir = tempfile::TempDir::new().expect("the data directory must exist");
    assert!(
        help_rows(dir.path(), &[]).contains(&"terminal".to_string()),
        "the help lists the terminal group"
    );
    let terminal_rows = help_rows(dir.path(), &["terminal"]);
    for command in ["exec", "result", "new", "list", "show", "attach", "stop"] {
        assert!(
            terminal_rows.contains(&command.to_string()),
            "the terminal help lists {command}: {terminal_rows:?}"
        );
    }
    let attach_help = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", dir.path())
        .env("LC_ALL", "C")
        .args(["terminal", "attach", "--help"])
        .output()
        .expect("the lptr binary must start");
    assert!(
        !String::from_utf8_lossy(&attach_help.stdout).contains("--control"),
        "the control flag stays hidden"
    );

    let linked = Linked::start().await;
    let cat = Catalog::load(&["en".parse().expect("a valid language tag")]);
    let output = linked
        .exec(&[
            "--",
            "echo one; echo first 1>&2; echo two; echo second 1>&2; exit 3",
        ])
        .await;
    assert_eq!(output.stdout_text(), "one\ntwo\n", "the output order");
    assert!(
        output.stderr.contains("first\nsecond\n"),
        "the error output order: {}",
        output.stderr
    );
    assert_eq!(output.code, 3, "the code of the command");

    let missing = linked.exec(&["--", "no-such-command-xyz"]).await;
    assert_eq!(missing.code, 127, "the code of the shell");
    assert!(!missing.stderr.is_empty(), "the line of the shell");
    assert!(
        !missing.stderr.contains("error:"),
        "no line of the command line: {}",
        missing.stderr
    );

    let signalled = linked.exec(&["--", "kill -TERM $$"]).await;
    assert_eq!(signalled.code, 143, "128 plus the number");
    assert!(
        signalled
            .stderr
            .contains(&cat.msg_exec_ended_by_signal(15, "SIGTERM")),
        "{}",
        signalled.stderr
    );
    assert_eq!(stderr_lines(&signalled.stderr), 1, "one catalog line");

    let here = linked.exec(&["--cwd", "/tmp", "--", "pwd"]).await;
    assert_eq!(here.code, 0, "{}", here.stderr);
    assert_eq!(
        std::fs::canonicalize(here.stdout_text().trim_end()).expect("a directory"),
        std::fs::canonicalize("/tmp").expect("the directory must stand"),
        "the command runs in the named directory"
    );
    let nowhere = linked
        .exec(&["--cwd", "/no-such-directory-of-a-case", "--", "pwd"])
        .await;
    assert_eq!(nowhere.code, 1, "a refused command exits with one");
    assert!(
        nowhere.stderr.contains(&cat.get("error-cwd-missing")),
        "{}",
        nowhere.stderr
    );
    assert!(nowhere.stdout.is_empty(), "no output");

    let bytes: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
    let file = dir.path().join("bytes.bin");
    std::fs::write(&file, &bytes).expect("the bytes must be written");
    let binary = linked
        .exec(&["--", &format!("cat {}", file.display())])
        .await;
    assert_eq!(binary.code, 0, "{}", binary.stderr);
    assert!(binary.stdout == bytes, "every byte passes unchanged");

    let empty = linked.exec(&["--"]).await;
    assert_eq!(empty.code, 2, "a command without a word");

    assert!(
        target_holds_no_process(&linked.target, END_BOUND).await,
        "the Target holds no process after the cases"
    );
    let listed = linked.exec_list().await;
    assert_eq!(listed.code, 0, "{}", listed.stderr);
    let listed: serde_json::Value =
        serde_json::from_slice(&listed.stdout).expect("the list must be JSON");
    assert_eq!(
        listed["sessions"].as_array().map(Vec::len),
        Some(0),
        "no terminal session remains: {listed}"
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
/// Falsification: hold every block until the exit in `run`
/// (`lptr-cap-terminal/src/holder/job.rs`). The first byte then arrives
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
    while process_count(&linked.target) == 0 {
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
    let mut linked = Linked::start().await;
    // The count of the Target comes from its own status screen.
    linked.target.serve_ipc();
    let english = Catalog::load(&["en".parse().expect("a valid language tag")]);
    let start = Instant::now();
    let slow = async {
        let output = linked.exec(&["--", "sleep 3; echo a; exit 1"]).await;
        (output, start.elapsed())
    };
    let quick = async {
        let output = linked.exec(&["--", "sleep 1; echo b; exit 2"]).await;
        (output, start.elapsed())
    };
    let counted = async {
        // Both entries stand while the two commands run.
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut seen = 0;
        let mut screen = String::new();
        while Instant::now() < deadline {
            seen = seen.max(process_count(&linked.target));
            if seen >= 2 {
                // The status screen of the Target names the same count.
                let status = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
                    .env_remove("RUST_LOG")
                    .env("LPTR_DATA_DIR", linked.target.dir())
                    .env("LC_ALL", "C")
                    .env("LANG", "C")
                    .arg("status")
                    .output()
                    .expect("the status command must run");
                screen = String::from_utf8_lossy(&status.stdout).into_owned();
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (seen, screen)
    };
    let ((slow, slow_at), (quick, quick_at), (seen, screen)) = tokio::join!(slow, quick, counted);

    assert_eq!(seen, 2, "the registry holds one entry per command");
    assert!(
        screen.contains(&english.status_processes_line(2)),
        "the status screen of the Target names two processes: {screen}"
    );
    assert_eq!(quick.stdout_text(), "b\n", "each command keeps its output");
    assert_eq!(quick.code, 2, "each command keeps its code");
    assert_eq!(slow.stdout_text(), "a\n", "each command keeps its output");
    assert_eq!(slow.code, 1, "each command keeps its code");
    assert!(
        quick_at < slow_at,
        "the quick command ends first: {quick_at:?} and {slow_at:?}"
    );
    assert_eq!(
        process_count(&linked.target),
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

/// The command of the streaming case.
///
/// Each turn of the loop writes the number of the line and the clock
/// of the Target. The case reads the write time from the line itself.
/// No schedule of the loop takes part in the bound. The turns of the
/// loop drift on a slow host, and macOS drifts more than Linux.
///
/// The writer is `perl`. It stands on both hosts of this project,
/// and it reads the clock in milliseconds. The `date` program of
/// macOS holds no part below one second.
fn stream_command() -> String {
    format!(
        "for i in $(seq {STREAM_LINES}); do \
perl -MTime::HiRes=time -e 'printf \"%d %.6f\\n\", $ARGV[0], time' $i; sleep 1; done"
    )
}

/// The number and the write time of one line of the streaming case.
///
/// The write time is the clock of the Target in seconds.
fn stream_line(text: &str) -> (usize, f64) {
    let mut parts = text.split_whitespace();
    let number = parts.next().expect("the line must carry its number");
    let written = parts.next().expect("the line must carry its write time");
    (
        number.parse().expect("the number of the line must read"),
        written.parse().expect("the write time must read"),
    )
}

/// Wait until the Target holds the entry of a command.
///
/// The holder adds the entry at the spawn, so the answer names the start
/// of the command.
async fn wait_for_the_spawn(target: &Service) -> Instant {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if process_count(target) > 0 {
            return Instant::now();
        }
        assert!(Instant::now() < deadline, "the command must start");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A command that writes one line per second streams line by line.
///
/// The command runs for two minutes. The client reads one started
/// update, one update per line, and one final. Each line carries the
/// clock of its own write. Each line arrives inside one second of that
/// write. No part of this path therefore holds the output back. No
/// deadline ends the stream over the two minutes.
///
/// Falsification: hold every block until the exit in `run`
/// (`lptr-cap-terminal/src/holder/job.rs`). The first line then arrives
/// after two minutes and the case goes RED. A delay of three seconds
/// on each block gives the same answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_line_per_second_arrives_within_one_second() {
    let linked = Linked::start().await;
    let command = stream_command();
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
                    text.lines().count(),
                    1,
                    "each update carries one line alone: {text}"
                );
                let (number, written) = stream_line(&text);
                assert_eq!(number, lines, "each update carries the next line");
                // The line holds the clock of its own write. The case
                // reads the delay of the path, and no drift of the
                // remote loop adds to it.
                let arrival = recorded.updates[index]
                    .wall
                    .duration_since(UNIX_EPOCH)
                    .expect("the clock of the host must pass the epoch")
                    .as_secs_f64();
                let waited = arrival - written;
                assert!(
                    waited <= LINE_BOUND.as_secs_f64(),
                    "line {lines} must arrive inside one second of its write: {waited} s"
                );
            }
            lptr_ipc::TerminalExecUpdate::Queued { .. } => {
                panic!("a synchronous command gets no queued update")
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
            lptr_ipc::TerminalExecUpdate::Queued { .. } => {
                panic!("a synchronous command gets no queued update")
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
    let mut linked = Linked::start_with(TargetTrust::LinkOnly).await;
    // The count of the Target comes from its own status screen.
    linked.target.serve_ipc();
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
        process_count(&linked.target),
        0,
        "the refusal starts no process on the Target"
    );
    assert!(
        target_holds_no_process(&linked.target, REFUSAL_BOUND).await,
        "the Target holds no entry after the refusal"
    );
    let status = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env_remove("RUST_LOG")
        .env("LPTR_DATA_DIR", linked.target.dir())
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .arg("status")
        .output()
        .expect("the status command must run");
    let screen = String::from_utf8_lossy(&status.stdout).into_owned();
    assert!(
        screen.contains(&english.status_processes_line(0)),
        "the status screen of the Target names no process: {screen}"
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
        process_count(&linked.target),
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
        process_count(&linked.target),
        0,
        "the refusal starts no process on the Target"
    );
}

// ---------------------------------------------------------------------------
// The end of the remote command
// ---------------------------------------------------------------------------

/// Whether the operating system still holds one process.
///
/// The probe signal reaches no process. It reports the state of the
/// process only.
fn process_lives(pid: i32) -> bool {
    // SAFETY: `kill` takes two numbers and touches no memory of this
    // process. Signal zero reaches no process.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// Send one signal to one process.
///
/// SAFETY: the same rule as `process_lives` covers this call.
fn signal_process(pid: i32, signal: i32) {
    unsafe {
        libc::kill(pid, signal);
    }
}

/// Wait until one process of the operating system is gone.
async fn process_gone_within(pid: i32, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if !process_lives(pid) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    !process_lives(pid)
}

/// Read the number that one command wrote into a file.
async fn wait_for_pid(path: &Path) -> i32 {
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(path)
            && let Ok(pid) = text.trim().parse::<i32>()
        {
            return pid;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the command must write its process number to {path:?}");
}

/// The command text that writes its own number and then waits.
fn long_command(pid_file: &Path) -> String {
    format!("echo $$ > {}; exec sleep 600", pid_file.display())
}

/// Ctrl-C ends the command line and the remote command.
///
/// The person ends the command with Ctrl-C. The command line sends the
/// stop input, prints no line of its own, and exits with 130. The
/// Target ends the process group within five seconds.
///
/// Falsification: pass `None` as the stop of `call_stream` in
/// `run_exec` (`lptr/src/commands/terminal.rs`). The command line then
/// keeps running and the case goes RED at its bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_ctrl_c_exits_130_and_ends_remote_sleep() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("remote.pid");
    let linked = Linked::start().await;

    let child = linked.spawn_exec("C", &["--", &long_command(&pid_file)]);
    let remote = wait_for_pid(&pid_file).await;
    let cli = child.pid();
    assert!(process_lives(remote), "the remote command must run");

    // SIGINT stands for Ctrl-C on the command line.
    let asked = Instant::now();
    signal_process(cli, libc::SIGINT);
    let output = wait_for_output(child, Duration::from_secs(20)).await;
    let exit_took = asked.elapsed();

    let gone = process_gone_within(remote, Duration::from_secs(5)).await;
    let empty = target_holds_no_process(&linked.target, Duration::from_secs(5)).await;
    signal_process(remote, libc::SIGKILL);

    assert_eq!(output.code, 130, "Ctrl-C exits with 130");
    assert!(
        exit_took < Duration::from_secs(2),
        "the command line exits at once: {exit_took:?}"
    );
    assert!(
        output.stderr.is_empty(),
        "the command line prints no line of its own: {}",
        output.stderr
    );
    assert!(gone, "the remote command must end within five seconds");
    assert!(empty, "the Target holds no entry within five seconds");
}

/// A lost connection ends the command and names the loss.
///
/// The Session of the Controller goes. The command line prints the
/// lost-connection line and exits with one. The Target ends the process
/// group within five seconds.
///
/// Falsification: let `watch_controller` of the holder
/// (`lptr-cap-terminal/src/holder/job.rs`) ask for no end. The remote
/// command then runs on and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_network_cut_reports_lost_connection_and_ends_process() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("remote.pid");
    let linked = Linked::start().await;
    let english = Catalog::load(&["en".parse().expect("a valid language tag")]);

    let child = linked.spawn_exec("C", &["--", &long_command(&pid_file)]);
    let remote = wait_for_pid(&pid_file).await;

    // The connection between the two Points goes. The Session table of
    // the Controller drops its row, and the transport closes with it.
    {
        let mut table = linked
            .controller
            .daemon
            .sessions()
            .lock()
            .expect("the table lock must hold");
        *table = lptr_secure::session::SessionTable::new(
            linked.controller.daemon.identity().device_id().clone(),
        );
    }
    let cut = Instant::now();

    let output = wait_for_output(child, Duration::from_secs(20)).await;
    let exit_took = cut.elapsed();
    let gone = process_gone_within(remote, Duration::from_secs(5)).await;
    let empty = target_holds_no_process(&linked.target, Duration::from_secs(5)).await;
    signal_process(remote, libc::SIGKILL);

    assert_eq!(output.code, 1, "a lost connection exits with one");
    assert!(
        exit_took < Duration::from_secs(5),
        "the command line reports the loss at once: {exit_took:?}"
    );
    assert!(
        output.stderr.contains(&english.get("error-session-lost")),
        "the line names the lost connection: {}",
        output.stderr
    );
    assert!(gone, "the remote command must end within five seconds");
    assert!(empty, "the Target holds no entry within five seconds");
}

/// A command that keeps the first signal exits with 137.
///
/// The revoke ends the process group. A command that ignores the first
/// signal meets the second one after the grace of five seconds. The
/// command line then reads the signal of that end and exits with 137.
/// The whole revoke keeps the bound of six seconds.
///
/// Falsification: drop the second signal of `run`
/// (`lptr-cap-terminal/src/holder/job.rs`, the drain branch and the kill
/// branch). The command then runs on and the case goes RED at its
/// bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_revoke_with_a_trapped_command_exits_137() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("remote.pid");
    // The guard ends the trapped command on every path, a panic too.
    let _left = common::holders::PidFileGuard(vec![pid_file.clone()]);
    let mut linked = Linked::start().await;
    // The revoke runs on the Target, so that Point serves its own
    // local socket.
    linked.target.serve_ipc();
    let english = Catalog::load(&["en".parse().expect("a valid language tag")]);

    // The command keeps the first signal. The shell hands its image to
    // the sleep, and the sleep keeps that rule.
    let command = format!(
        "trap '' TERM; echo $$ > {}; exec sleep 600",
        pid_file.display()
    );
    let child = linked.spawn_exec("C", &["--", &command]);
    let remote = wait_for_pid(&pid_file).await;

    let controller_prefix = linked.controller.device_id().full()[..12].to_string();
    let asked = Instant::now();
    let mut command = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"));
    command.env_remove("RUST_LOG");
    command
        .env("LPTR_DATA_DIR", linked.target.dir())
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .args(["grant", "revoke", &controller_prefix]);
    let revoke = run_bounded(&mut command, COMMAND_BOUND).await;
    let revoke_took = asked.elapsed();
    assert!(
        revoke.status.success(),
        "the revoke must succeed: {}",
        String::from_utf8_lossy(&revoke.stderr)
    );

    let output = wait_for_output(child, Duration::from_secs(30)).await;
    let gone = process_gone_within(remote, Duration::from_secs(5)).await;
    let empty = target_holds_no_process(&linked.target, Duration::from_secs(5)).await;
    signal_process(remote, libc::SIGKILL);

    assert_eq!(output.code, 137, "the code is 128 plus the second signal");
    assert!(
        output
            .stderr
            .contains(&english.msg_exec_ended_by_signal(9, "SIGKILL")),
        "the line names the signal of the end: {}",
        output.stderr
    );
    assert!(
        revoke_took >= Duration::from_secs(5),
        "the second signal comes after the grace: {revoke_took:?}"
    );
    assert!(
        revoke_took < Duration::from_secs(6) + MARGIN,
        "the revoke keeps the bound of the second signal: {revoke_took:?}"
    );
    assert!(gone, "the remote command must end with the second signal");
    assert!(empty, "the Target holds no entry after the bound");
}

/// A revoke ends the running command with its signal.
///
/// The Target takes the grant of the Controller back while the command
/// runs. The Target ends the process group, the exit message reaches
/// the Controller, and the command line exits with 143.
///
/// Falsification: drop the `wait_flows_closed` call of
/// `revoke_grant_by_prefix` (`lptr-daemon/src/session_lifecycle.rs`).
/// The Session then closes before the end of the command. The command
/// line reports a lost connection, and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_revoke_while_running_exits_143_with_message() {
    let dir = tempfile::TempDir::new().expect("the directory must exist");
    let pid_file = dir.path().join("remote.pid");
    let mut linked = Linked::start().await;
    // The revoke runs on the Target, so that Point serves its own
    // local socket.
    linked.target.serve_ipc();
    let english = Catalog::load(&["en".parse().expect("a valid language tag")]);

    let child = linked.spawn_exec("C", &["--", &long_command(&pid_file)]);
    let remote = wait_for_pid(&pid_file).await;

    let controller_prefix = linked.controller.device_id().full()[..12].to_string();
    let mut command = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"));
    command.env_remove("RUST_LOG");
    command
        .env("LPTR_DATA_DIR", linked.target.dir())
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .args(["grant", "revoke", &controller_prefix]);
    let revoke = run_bounded(&mut command, COMMAND_BOUND).await;
    assert!(
        revoke.status.success(),
        "the revoke must succeed: {}",
        String::from_utf8_lossy(&revoke.stderr)
    );

    let output = wait_for_output(child, Duration::from_secs(20)).await;
    let gone = process_gone_within(remote, Duration::from_secs(5)).await;
    let empty = target_holds_no_process(&linked.target, Duration::from_secs(5)).await;
    signal_process(remote, libc::SIGKILL);

    assert_eq!(output.code, 143, "the code is 128 plus the number");
    assert!(
        output
            .stderr
            .contains(&english.msg_exec_ended_by_signal(15, "SIGTERM")),
        "the line names the signal of the end: {}",
        output.stderr
    );
    assert!(gone, "the remote command must end within five seconds");
    assert!(empty, "the Target holds no entry within five seconds");

    // The record of this Controller held the grant alone, so the
    // revoke dropped it. A second command therefore meets the
    // handshake of the Target as a stranger.
    let again = linked.exec(&["--", "echo second"]).await;
    assert_eq!(again.code, 1, "a refused command exits with one");
    assert!(
        again.stderr.contains(&english.get("error-peer-rejected")),
        "the line names the refusal of the peer: {}",
        again.stderr
    );
    assert!(
        target_holds_no_process(&linked.target, REFUSAL_BOUND).await,
        "the refused command starts no process"
    );
}

/// The stop of the Target ends every command of that Point.
///
/// The Target of this case is a real service process. The person stops
/// it with SIGTERM while two commands run. The commands do not survive
/// its exit, and the service exits with zero. The session holder stays,
/// as it does for every stop of the Service, and the guard ends it.
///
/// Falsification: let `watch_controller` of the holder
/// (`lptr-cap-terminal/src/holder/job.rs`) ask for no end. The two
/// commands then survive the service and the case goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_service_stop_on_target_ends_process() {
    use common::seeded::{Markers, identity_id};

    let files = tempfile::TempDir::new().expect("the directory must exist");
    let target_dir = tempfile::TempDir::new().expect("the target directory must exist");
    // The session holder of the Target outlives its Service. The guard
    // ends it with the case.
    let _holder = common::holders::HolderGuard {
        data_dir: target_dir.path().to_path_buf(),
    };
    let mut controller = Service::start();

    // The Target writes its own identity on its first start.
    {
        let _first = common::ServiceProcess::start(target_dir.path());
    }
    let (target_id, target_key) = identity_id(target_dir.path());
    common::seeded::write_trust(
        target_dir.path(),
        &[(
            controller.dir(),
            Markers {
                grant: Some(1_789_000_000),
                link: None,
            },
        )],
    );
    let mut target = common::ServiceProcess::start(target_dir.path());

    // The Controller reaches the Target on the loopback address.
    let spki = SpkiDer::from(
        data_encoding::BASE64
            .decode(target_key.as_bytes())
            .expect("the public key must be base64"),
    );
    let device = DeviceId::parse(&target_id).expect("the Device ID must parse");
    controller
        .daemon
        .trust_store()
        .lock()
        .expect("the trust store lock must hold")
        .insert(PeerRecord {
            device_id: device.clone(),
            public_key_spki: spki,
            display_name: "peer".to_string(),
            linked_at: 1000,
            last_seen: 1000,
            control_grant: None,
            control_link: Some(ControlLink { since: 1000 }),
        })
        .expect("the record must be written");
    controller
        .daemon
        .discovery_cache()
        .lock()
        .expect("the discovery cache lock must hold")
        .insert(DiscoveredPoint {
            device_id: device.clone(),
            addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            port: target.port,
            target_capable: true,
            seen_at: Instant::now(),
        });
    controller.serve_ipc();

    // Two commands of the same Controller run on the Target.
    let first_file = files.path().join("first.pid");
    let second_file = files.path().join("second.pid");
    let prefix = target_id[..12].to_string();
    let spawn = |command: String| {
        let mut cmd = std::process::Command::new(assert_cmd::cargo::cargo_bin("lptr"));
        cmd.env_remove("RUST_LOG");
        cmd.env("LPTR_DATA_DIR", controller.dir())
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .args(["terminal", "exec", &prefix, "--", &command]);
        Guard::new(cmd.spawn().expect("the lptr binary must start"))
    };
    let first = spawn(long_command(&first_file));
    let second = spawn(long_command(&second_file));
    let first_pid = wait_for_pid(&first_file).await;
    let second_pid = wait_for_pid(&second_file).await;

    // The person stops the service of the Target.
    let started = Instant::now();
    let capture = tokio::task::spawn_blocking(move || target.stop_and_collect())
        .await
        .expect("the stop task must not panic");
    let stop_took = started.elapsed();

    let first_gone = process_gone_within(first_pid, Duration::from_secs(5)).await;
    let second_gone = process_gone_within(second_pid, Duration::from_secs(5)).await;
    signal_process(first_pid, libc::SIGKILL);
    signal_process(second_pid, libc::SIGKILL);
    let first_out = wait_for_output(first, Duration::from_secs(20)).await;
    let second_out = wait_for_output(second, Duration::from_secs(20)).await;

    assert_eq!(
        capture.status.code(),
        Some(0),
        "the service exits with zero"
    );
    assert!(
        stop_took < Duration::from_secs(6),
        "the service must exit inside six seconds: {stop_took:?}"
    );
    assert!(first_gone, "the first command must not survive the service");
    assert!(
        second_gone,
        "the second command must not survive the service"
    );
    assert_ne!(first_out.code, 0, "the first command line reports the end");
    assert_ne!(
        second_out.code, 0,
        "the second command line reports the end"
    );
}

/// A working directory that the Target cannot read refuses the command.
///
/// The Target checks the directory before it starts anything. The
/// command line prints the catalog line of that refusal and exits with
/// one.
///
/// A path under a regular file is no directory for any user. The first
/// user of the system meets that refusal as well. A directory of mode
/// 000 refuses every other user, so that step runs for them.
///
/// The case gives the closed directory its mode back at its end. The
/// test directory then leaves the temporary directory of the host.
///
/// Falsification: let `classify_cwd` answer `Missing` for every
/// failure (`lptr-cap-terminal/src/spawn.rs`), the check that the holder
/// runs. The Target then names
/// a missing directory and the first clause goes RED. Drop the read
/// check of `check_cwd`, and the step of the mode 000 goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lan_cwd_unreadable_exits_one() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::TempDir::new().expect("the directory must exist");
    // A path under a regular file. No user of the system reads it as
    // a directory.
    let file = dir.path().join("plain");
    std::fs::write(&file, b"one line\n").expect("the file must be written");
    let under_a_file = file.join("inside");

    let linked = Linked::start().await;
    let english = Catalog::load(&["en".parse().expect("a valid language tag")]);
    let output = linked
        .exec(&["--cwd", &under_a_file.to_string_lossy(), "--", "pwd"])
        .await;

    assert_eq!(output.code, 1, "a refused command exits with one");
    assert!(
        output.stderr.contains(&english.get("error-cwd-unreadable")),
        "the line names the unreadable directory: {}",
        output.stderr
    );
    assert!(
        output.stdout.is_empty(),
        "a refused command writes no output: {:?}",
        output.stdout
    );
    assert_eq!(
        process_count(&linked.target),
        0,
        "the refusal starts no process on the Target"
    );

    // SAFETY: `geteuid` takes no argument and reads no memory of this
    // process.
    let root = unsafe { libc::geteuid() } == 0;
    if !root {
        // The first user of the system reads every directory. Every
        // other user meets this refusal.
        let closed = dir.path().join("closed");
        std::fs::create_dir(&closed).expect("the directory must exist");
        let mut mode = std::fs::metadata(&closed)
            .expect("the directory must exist")
            .permissions();
        mode.set_mode(0o000);
        std::fs::set_permissions(&closed, mode).expect("the mode must apply");
        // A directory of mode 000 blocks the removal of the test
        // directory. The guard opens it again at the end of the case,
        // also after a failed assertion.
        let _reopen = ReopenDir(closed.clone());

        let closed_output = linked
            .exec(&["--cwd", &closed.to_string_lossy(), "--", "pwd"])
            .await;

        assert_eq!(
            closed_output.code, 1,
            "a directory of mode 000 refuses the command"
        );
        assert!(
            closed_output
                .stderr
                .contains(&english.get("error-cwd-unreadable")),
            "the line names the unreadable directory: {}",
            closed_output.stderr
        );
        assert!(
            closed_output.stdout.is_empty(),
            "a refused command writes no output: {:?}",
            closed_output.stdout
        );
        assert_eq!(
            process_count(&linked.target),
            0,
            "the refusal starts no process on the Target"
        );
    }
}

/// A directory that gets mode 700 back at the drop.
struct ReopenDir(std::path::PathBuf);

impl Drop for ReopenDir {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
    }
}
