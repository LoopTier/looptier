//! LoopTier CLI entry point.

mod commands;

use clap::{Parser, Subcommand};
use lptr::client::{self, ClientError};
use lptr::i18n::Catalog;
use lptr_daemon::{Daemon, DaemonError};
use lptr_ipc::*;
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

/// LoopTier: device connection and remote control.
#[derive(Parser)]
#[command(name = "lptr", version)]
struct Cli {
    /// Override the data directory (for testing).
    #[arg(long, env = "LPTR_DATA_DIR", global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Service management.
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Device (Point) operations.
    Point {
        #[command(subcommand)]
        action: PointAction,
    },
    /// Pairing operations.
    Pair {
        #[command(subcommand)]
        action: PairAction,
    },
    /// Access control operations.
    Access {
        #[command(subcommand)]
        action: AccessAction,
    },
    /// Network profile operations.
    Network {
        #[command(subcommand)]
        action: NetworkAction,
    },
    /// Show the status overview.
    Status {
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum NetworkAction {
    /// List all network profiles.
    List,
    /// Show the local network status.
    Local,
    /// Show one network profile detail.
    Show {
        /// The network name.
        network: String,
    },
    /// List the overlay peers of a network profile.
    Peers {
        /// The network name.
        network: String,
    },
    /// Add a network profile.
    Add {
        #[command(subcommand)]
        kind: NetworkAddKind,
    },
}

#[derive(Subcommand)]
enum NetworkAddKind {
    /// Add a Tailscale profile.
    Tailscale {
        /// Display name for the profile.
        #[arg(long)]
        name: String,
        /// Read the auth key from stdin.
        #[arg(long)]
        auth_key_stdin: bool,
        /// The control server URL.
        #[arg(long)]
        control_server: String,
        /// Override the node hostname.
        #[arg(long)]
        hostname: Option<String>,
    },
    /// Add an EasyTier profile.
    Easytier {
        /// Display name for the profile.
        #[arg(long)]
        name: String,
        /// The EasyTier network ID.
        #[arg(long)]
        network_id: String,
        /// Read the network secret from stdin.
        #[arg(long)]
        secret_stdin: bool,
        /// A peer URL to connect to.
        #[arg(long)]
        peer: Option<String>,
        /// The virtual address: "auto" or a CIDR.
        #[arg(long, default_value = "auto")]
        address: String,
    },
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Start the service in the foreground.
    Run,
    /// Show the service state.
    Status,
}

#[derive(Subcommand)]
enum PointAction {
    /// Show the local device identity.
    #[command(name = "self")]
    SelfCmd,
    /// Discover reachable Points on the network.
    Discover {
        /// The network to browse. Only "local" is available.
        #[arg(long, default_value = "local")]
        network: String,
    },
    /// Send ping probes to a Point through the secure channel.
    Ping {
        /// The target Point (prefix or full Device ID).
        point: String,
    },
    /// List the connection paths to a Point.
    Paths {
        /// The target Point (prefix or full Device ID).
        point: String,
    },
    /// List all paired Points.
    List,
    /// Remove a paired Point.
    Remove {
        /// The target Point (prefix or full Device ID).
        point: String,
    },
}

#[derive(Subcommand)]
enum PairAction {
    /// Send a pairing request to a target Point.
    ///
    /// On the overlay path (`--network`), the positional argument is the
    /// overlay peer address or hostname to dial.
    Request {
        /// Target Point (Device ID prefix) or overlay peer (address /
        /// hostname when `--network` is given).
        point: String,
        /// The overlay network to dial through.
        #[arg(long)]
        network: Option<String>,
    },
    /// Show the status of a pairing request.
    Status {
        /// The request ID (8 hex characters). Omit for the current request.
        id: Option<String>,
    },
    /// Cancel a pending pairing request.
    Cancel {
        /// The request ID (8 hex characters).
        id: String,
    },
}

#[derive(Subcommand)]
enum AccessAction {
    /// List inbound pairing requests.
    Requests,
    /// Allow a pairing request and start verification.
    Allow {
        /// The request ID (8 hex characters).
        id: String,
    },
    /// Deny a pairing request.
    Deny {
        /// The request ID (8 hex characters).
        id: String,
    },
}

/// Errors from CLI command handlers.
enum CliError {
    /// A daemon or key store error.
    Daemon(DaemonError),
    /// A client IPC error.
    Client(ClientError),
    /// The command ran, printed its report, and the report is a failure.
    ///
    /// The exit code is 1 and no second message follows. The report
    /// already names the cause. `point ping` uses this value when no
    /// probe returned.
    Reported,
}

fn main() {
    let cat = Catalog::load(&[lptr::i18n::locale_from_env()]);
    let cli = Cli::parse();
    let data_dir = resolve_data_dir(&cat, cli.data_dir);

    let result = match cli.command {
        Command::Service { action } => match action {
            ServiceAction::Run => cmd_service_run(&cat, &data_dir),
            ServiceAction::Status => cmd_service_status(&cat, &data_dir),
        },
        Command::Network { action } => match action {
            NetworkAction::List => cmd_ipc_simple(&cat, &data_dir, CMD_NETWORK_LIST, |body| {
                let result: NetworkListResult = decode_body(body)?;
                commands::network::print_network_list(&cat, &result);
                Ok(())
            }),
            NetworkAction::Local => cmd_ipc_simple(&cat, &data_dir, CMD_NETWORK_LOCAL, |body| {
                let result: NetworkLocalResult = decode_body(body)?;
                commands::network::print_network_local(&cat, &result);
                Ok(())
            }),
            NetworkAction::Show { network } => {
                let params = encode_body(&NetworkShowParams { network }).ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_NETWORK_SHOW,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: NetworkShowResult = decode_body(body)?;
                        commands::network::print_network_show(&cat, &result);
                        Ok(())
                    },
                )
            }
            NetworkAction::Peers { network } => {
                let params = encode_body(&NetworkPeersParams { network }).ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_NETWORK_PEERS,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: NetworkPeersResult = decode_body(body)?;
                        commands::network::print_network_peers(&cat, &result);
                        Ok(())
                    },
                )
            }
            NetworkAction::Add { kind } => cmd_network_add(&cat, &data_dir, kind),
        },
        Command::Status { json } => cmd_status(&cat, &data_dir, json),
        Command::Point { action } => match action {
            PointAction::SelfCmd => cmd_ipc_simple(&cat, &data_dir, CMD_SELF, |body| {
                let info: SelfInfo = decode_body(body)?;
                commands::point_self::print_self_info(&cat, &info);
                Ok(())
            }),
            PointAction::Discover { network } => {
                let params = encode_body(&DiscoverParams { network }).ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_DISCOVER,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: DiscoverResult = decode_body(body)?;
                        commands::point_discover::print_discover_result(&cat, &result);
                        Ok(())
                    },
                )
            }
            PointAction::Ping { point } => {
                let params = encode_body(&PointParams { point }).ok();
                // The exit code follows the count of the summary. The
                // closure keeps it here, because the reply lives only
                // inside that closure.
                let answered = std::cell::Cell::new(false);
                let printed = cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_PING,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: PingResultReply = decode_body(body)?;
                        commands::point_ping::print_ping_result(&cat, &result);
                        answered.set(result.summary.received > 0);
                        Ok(())
                    },
                );
                // A silent peer is a failed command. The summary already
                // named the silence, so the exit needs no second line.
                match printed {
                    Ok(()) if !answered.get() => Err(CliError::Reported),
                    other => other,
                }
            }
            PointAction::Paths { point } => {
                let params = encode_body(&PointParams { point }).ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_PATHS,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: PathsResult = decode_body(body)?;
                        commands::point_paths::print_paths(&cat, &result);
                        Ok(())
                    },
                )
            }
            PointAction::List => cmd_ipc_simple(&cat, &data_dir, CMD_POINT_LIST, |body| {
                let result: PointListResult = decode_body(body)?;
                commands::point_list::print_point_list(&cat, &result);
                Ok(())
            }),
            PointAction::Remove { point } => {
                let params = encode_body(&PointParams { point }).ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_POINT_REMOVE,
                    params.as_deref().unwrap_or(&[]),
                    |_body| {
                        println!("{}", cat.msg_point_removed());
                        Ok(())
                    },
                )
            }
        },
        Command::Pair { action } => match action {
            PairAction::Request { point, network } => {
                cmd_pair_request_ipc(&cat, &data_dir, &point, network.as_deref())
            }
            PairAction::Status { id } => {
                let params = encode_body(&PairStatusParams { id }).ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_PAIR_STATUS,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let info: PairStatusInfo = decode_body(body)?;
                        commands::pair::print_pair_status(&cat, &info);
                        Ok(())
                    },
                )
            }
            PairAction::Cancel { id } => {
                let params = encode_body(&IdParams { id }).ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_PAIR_CANCEL,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let info: PairEndedInfo = decode_body(body)?;
                        println!("{}", cat.msg_request_ended(&info.id, &info.state));
                        Ok(())
                    },
                )
            }
        },
        Command::Access { action } => match action {
            AccessAction::Requests => {
                cmd_ipc_simple(&cat, &data_dir, CMD_ACCESS_REQUESTS, |body| {
                    let list: AccessRequestsList = decode_body(body)?;
                    commands::access::print_access_requests(&cat, &list);
                    Ok(())
                })
            }
            AccessAction::Allow { id } => cmd_access_allow(&cat, &data_dir, &id),
            AccessAction::Deny { id } => {
                let params = encode_body(&IdParams { id }).ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_ACCESS_DENY,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let info: PairEndedInfo = decode_body(body)?;
                        println!("{}", cat.msg_request_ended(&info.id, &info.state));
                        Ok(())
                    },
                )
            }
        },
    };

    if let Err(e) = result {
        match &e {
            CliError::Daemon(de) => {
                eprintln!("{}: {}", cat.error_prefix(), cat.render_daemon_error(de));
            }
            CliError::Client(ce) => {
                eprintln!("{}: {}", cat.error_prefix(), cat.render_client_error(ce));
            }
            // The handler printed the report. A second line would repeat it.
            CliError::Reported => {}
        }
        process::exit(1);
    }
}

/// Helper: decode a body or return an error string.
fn decode_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    lptr_ipc::decode_body(body).map_err(|e| format!("decode reply: {e}"))
}

/// Helper: encode a body.
fn encode_body<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    lptr_ipc::encode_body(value).map_err(|e| format!("encode params: {e}"))
}

/// Run a simple IPC command with no parameters.
fn cmd_ipc_simple(
    cat: &Catalog,
    data_dir: &Path,
    cmd: &str,
    on_result: impl FnOnce(&[u8]) -> Result<(), String>,
) -> Result<(), CliError> {
    cmd_ipc_with_params(cat, data_dir, cmd, &[], on_result)
}

/// Run an IPC command with parameters.
fn cmd_ipc_with_params(
    _cat: &Catalog,
    data_dir: &Path,
    cmd: &str,
    params: &[u8],
    on_result: impl FnOnce(&[u8]) -> Result<(), String>,
) -> Result<(), CliError> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| CliError::Client(ClientError::Io(e)))?;

    rt.block_on(async {
        let result = client::call_with_params(data_dir, cmd, params)
            .await
            .map_err(CliError::Client)?;

        match result {
            Some(body) => on_result(&body).map_err(|e| CliError::Client(ClientError::Protocol(e))),
            None => on_result(&[]).map_err(|e| CliError::Client(ClientError::Protocol(e))),
        }
    })
}

/// Resolve the data directory.
fn resolve_data_dir(cat: &Catalog, override_dir: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = override_dir {
        return dir;
    }

    let base = dirs::data_dir().unwrap_or_else(|| {
        eprintln!("{}: {}", cat.error_prefix(), cat.error_no_data_dir());
        process::exit(1);
    });

    if cfg!(target_os = "macos") {
        base.join("LoopTier")
    } else {
        base.join("looptier")
    }
}

/// Status read timeout in seconds. An accepting-but-silent socket must
/// not hang `lptr status` indefinitely. The long-running flows (pair,
/// access) carry their own, longer deadlines:
/// `PAIR_STREAM_FIRST_READ_TIMEOUT_SECS` for the first message of the
/// pairing stream and `PAIR_STREAM_READ_TIMEOUT_SECS` for a later one.
const STATUS_READ_TIMEOUT_SECS: u64 = 2;

/// The bound for the runtime shutdown at the end of `service run`.
///
/// Every step of the stop before this point carries its own bound:
///
/// * the rejoin task,
/// * the discovery teardown,
/// * the close of each overlay stack,
/// * the join of each accept task.
///
/// A blocking task that still runs here is one the service gave up on.
/// `spawn_blocking` has no cancel, so the runtime cannot end such a
/// task.
///
/// The runtime waits this long for its threads, and it then leaves the
/// threads that still run. The process exits after that, and the
/// kernel takes such a thread with it. The value is short for that
/// reason: a longer wait buys nothing, and it holds the stop of the
/// service.
const RUNTIME_SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// `lptr status [--json]`: show the full status overview over IPC.
fn cmd_status(cat: &Catalog, data_dir: &Path, json: bool) -> Result<(), CliError> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| CliError::Client(ClientError::Io(e)))?;

    rt.block_on(async {
        let timeout = tokio::time::Duration::from_secs(STATUS_READ_TIMEOUT_SECS);
        let call = client::call_simple(data_dir, CMD_STATUS);
        let result = match tokio::time::timeout(timeout, call).await {
            Ok(r) => r.map_err(CliError::Client)?,
            Err(_) => {
                eprintln!("{}", cat.service_status_not_responding());
                process::exit(1);
            }
        };

        let body = result
            .ok_or_else(|| CliError::Client(ClientError::Protocol("no result body".to_string())))?;
        let status: StatusResult = lptr_ipc::decode_body(&body)
            .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;

        if json {
            commands::status::print_status_json(&status);
        } else {
            commands::status::print_status(cat, &status);
        }
        Ok(())
    })
}

/// `lptr service status`: report the service state with exit codes.
fn cmd_service_status(cat: &Catalog, data_dir: &Path) -> Result<(), CliError> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| CliError::Client(ClientError::Io(e)))?;

    let exit_code = rt.block_on(async {
        let timeout = tokio::time::Duration::from_secs(CLIENT_CONNECT_TIMEOUT_SECS);
        match tokio::time::timeout(timeout, client::call_simple(data_dir, CMD_SERVICE_INFO)).await {
            Ok(Ok(Some(body))) => match lptr_ipc::decode_body::<ServiceInfoResult>(&body) {
                Ok(info) => {
                    commands::status::print_service_info(cat, &info);
                    0
                }
                Err(_) => {
                    eprintln!("{}", cat.service_status_not_responding());
                    1
                }
            },
            Ok(Ok(None)) => {
                eprintln!("{}", cat.service_status_not_responding());
                1
            }
            Ok(Err(ClientError::NoService)) => {
                println!("{}", cat.service_status_stopped());
                EXIT_CODE_STOPPED
            }
            Ok(Err(_)) => {
                eprintln!("{}", cat.service_status_not_responding());
                1
            }
            Err(_) => {
                eprintln!("{}", cat.service_status_not_responding());
                1
            }
        }
    });

    if exit_code != 0 {
        process::exit(exit_code);
    }
    Ok(())
}

/// `lptr service run`: start the daemon and keep it running.
fn cmd_service_run(cat: &Catalog, data_dir: &Path) -> Result<(), CliError> {
    use lptr_daemon::ipc_server;

    // Install a tracing subscriber so connection errors from spawned
    // tasks reach stdout as plain log lines.
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(false)
        .init();

    ipc_server::ensure_dir_permissions(data_dir).map_err(CliError::Daemon)?;

    let _lock_file = ipc_server::acquire_lock(data_dir).map_err(CliError::Daemon)?;

    let daemon = Daemon::start(data_dir.to_path_buf()).map_err(CliError::Daemon)?;

    let device_id = daemon.identity().device_id().clone();
    let short_id = device_id.short();
    let display_name = daemon.identity().display_name().to_string();

    // The listener policy: the trust store answers for a paired peer, and
    // the pairing gate answers for an unknown key.
    let gate: Arc<dyn lptr_secure::PairingGate> = Arc::new(lptr_daemon::TrustPairingGate::new(
        Arc::clone(daemon.pairing_manager()),
    ));
    let trust_lookup: Arc<dyn lptr_secure::TrustLookup> = Arc::new(
        lptr_daemon::TrustPeerLookup::new(Arc::clone(daemon.trust_store())),
    );
    // One configuration for each dial intent. The listener reads the intent
    // from the preamble and selects one of the two.
    let server_configs = Arc::new(
        lptr_secure::ServerConfigs::new(daemon.identity().signer(), trust_lookup, gate)
            .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?,
    );

    // Service log lines are English operator diagnostics, not catalog
    // output. Use plain format strings.
    eprintln!("service started: {short_id} ({display_name})");

    let rt = tokio::runtime::Runtime::new().map_err(|e| CliError::Client(ClientError::Io(e)))?;

    let daemon = Arc::new(daemon);

    rt.block_on(async {
        let ipc_listener = ipc_server::bind_ipc_socket(data_dir).map_err(CliError::Daemon)?;

        let service_uid = unsafe { libc::getuid() };
        let ipc_server = Arc::new(ipc_server::IpcServer::new(Arc::clone(&daemon), service_uid));

        let listener = lptr_transport::local::LocalListener::bind(lptr_transport::DEFAULT_PORT)
            .await
            .map_err(|e| CliError::Daemon(DaemonError::from(e)))?;
        let port = listener.port();

        // Store the handshake materials so the overlay accept loops
        // started by `network add` can use them.
        daemon.set_handshake_materials(port, Arc::clone(&server_configs));

        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm =
            signal(SignalKind::terminate()).map_err(|e| CliError::Client(ClientError::Io(e)))?;
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);

        println!("service ready: {short_id} port {port}");

        // Rejoin saved profiles in the background so the IPC
        // accept loop starts immediately. Retain the handle so
        // shutdown can abort it.
        let rejoin_daemon = Arc::clone(&daemon);
        let _rejoin_handle = tokio::spawn(async move {
            rejoin_daemon.rejoin_saved_profiles().await;
        });

        // The catalog for service log lines is English (operator diagnostics).
        let svc_cat = Catalog::english();

        let _registration = match lptr_transport::dnssd::register(&device_id, port, true) {
            Ok((handle, None)) => {
                daemon.set_advertising(true);
                Some(handle)
            }
            Ok((handle, Some(err))) => {
                let info = lptr_daemon::transport_error_to_info(&err);
                let rendered = svc_cat.render_transport_error_info(&info);
                eprintln!("{rendered}; the service will retry in the background");
                daemon.set_advertising(true);
                Some(handle)
            }
            Err(err) => {
                let info = lptr_daemon::transport_error_to_info(&err);
                let rendered = svc_cat.render_transport_error_info(&info);
                eprintln!("{rendered}; discovery is unavailable for this run");
                None
            }
        };

        // Start a background browse that keeps the discovery cache
        // up to date. The cache feeds the online status for paired
        // peers (online = live session OR discovery presence).
        let _browse = match lptr_transport::dnssd::browse_continuous(
            &device_id,
            Arc::clone(daemon.discovery_cache()),
        ) {
            Ok(handle) => Some(handle),
            Err(e) => {
                eprintln!(
                    "{}",
                    cat.get1("warn-discovery-unavailable", "detail", &e.to_string())
                );
                None
            }
        };

        let reject_count = Arc::new(AtomicU64::new(0));
        let mut reject_interval = tokio::time::interval(tokio::time::Duration::from_secs(1));
        reject_interval.tick().await;

        loop {
            tokio::select! {
                result = ipc_listener.accept() => {
                    match result {
                        Ok((stream, _addr)) => {
                            ipc_server.handle_connection(stream).await;
                        }
                        Err(e) => {
                            eprintln!("{}", svc_cat.error_accept(&e));
                        }
                    }
                }
                result = listener.accept() => {
                    match result {
                        Ok((stream, _addr, guard)) => {
                            let configs = Arc::clone(&server_configs);
                            let counter = Arc::clone(&reject_count);
                            let mgr = Arc::clone(daemon.pairing_manager());
                            let sessions = Arc::clone(daemon.sessions());
                            let session_channels = Arc::clone(daemon.session_channels());
                            let trust = Arc::clone(daemon.trust_store());
                            let registry = Arc::clone(daemon.decision_registry());
                            let svc_name = display_name.clone();
                            tokio::spawn(async move {
                                let mut guard = Some(guard);
                                // The preamble of the dialer selects the
                                // policy of this connection.
                                let result =
                                    lptr_secure::accept(stream, configs.as_ref()).await;

                                let (mut stream, outcome) = match result {
                                    Ok(pair) => pair,
                                    Err(e) => {
                                        lptr_daemon::log_handshake_refusal(&e);
                                        counter.fetch_add(1, Ordering::Relaxed);
                                        drop(guard);
                                        return;
                                    }
                                };
                                let peer_id = outcome.peer_device_id().clone();

                                match outcome.mode() {
                                    lptr_secure::SessionMode::PairingOnly => {
                                        // Safety timeout covers the pending
                                        // window plus the verification window
                                        // plus a margin. The internal timeouts
                                        // inside run_responder are the primary
                                        // guards.
                                        let safety_dur = tokio::time::Duration::from_secs(
                                            lptr_trust::pairing::PENDING_WINDOW_SECS
                                            + lptr_trust::pairing::VERIFICATION_WINDOW_SECS
                                            + 30,
                                        );

                                        // Pre-create the rendezvous channels.
                                        let (decision_tx, decision_rx) =
                                            tokio::sync::oneshot::channel();
                                        let (cards_tx, cards_rx) =
                                            tokio::sync::oneshot::channel();
                                        let (pick_tx, pick_rx) =
                                            tokio::sync::oneshot::channel();
                                        let (result_tx, result_rx) =
                                            tokio::sync::oneshot::channel();

                                        // Shared holder for the request ID
                                        // so we can clean up the registry
                                        // after the flow completes.
                                        let req_id_holder: Arc<std::sync::Mutex<Option<String>>> =
                                            Arc::new(std::sync::Mutex::new(None));
                                        let holder_for_cb = Arc::clone(&req_id_holder);
                                        let reg_for_cb = Arc::clone(&registry);

                                        let on_created = move |request_id: &str| {
                                            if let Ok(mut h) = holder_for_cb.lock() {
                                                *h = Some(request_id.to_string());
                                            }
                                            reg_for_cb.register(
                                                request_id,
                                                decision_tx,
                                                cards_rx,
                                                pick_tx,
                                                result_rx,
                                            );
                                        };

                                        let decision_fut = async move {
                                            decision_rx.await.unwrap_or(
                                                lptr_trust::wire::ResponderDecision::Deny,
                                            )
                                        };

                                        let decide_fn = move |id: String,
                                            cards: [[u8; 3]; 3],
                                            _true_idx: usize|
                                        {
                                            async move {
                                                let payload = lptr_daemon::CardsPayload {
                                                    request_id: id,
                                                    cards: cards
                                                        .iter()
                                                        .map(|c| c.to_vec())
                                                        .collect(),
                                                    remaining_secs:
                                                        lptr_trust::pairing::VERIFICATION_WINDOW_SECS,
                                                };
                                                if cards_tx.send(payload).is_err() {
                                                    return None;
                                                }
                                                pick_rx.await.ok()
                                            }
                                        };

                                        let resp = tokio::time::timeout(
                                            safety_dur,
                                            lptr_trust::wire::run_responder(
                                                &mut stream,
                                                outcome,
                                                &svc_name,
                                                &mgr,
                                                decision_fut,
                                                decide_fn,
                                                on_created,
                                            ),
                                        ).await;

                                        // Send the result and clean up.
                                        let registered_id = req_id_holder
                                            .lock()
                                            .ok()
                                            .and_then(|h| h.clone());
                                        if let Some(ref id) = registered_id {
                                            let outcome = match &resp {
                                                Ok(Ok(r)) => lptr_daemon::ResponderOutcome {
                                                    paired: r.paired,
                                                    cancelled_by_requester: r.cancelled_by_requester,
                                                },
                                                _ => lptr_daemon::ResponderOutcome {
                                                    paired: false,
                                                    cancelled_by_requester: false,
                                                },
                                            };
                                            let _ = result_tx.send(outcome);
                                            registry.remove(id);
                                        }

                                        match resp {
                                            Ok(Ok(_res)) => {}
                                            Ok(Err(e)) => {
                                                lptr_daemon::log_pairing_refusal(&e);
                                                eprintln!("pairing responder: {e}");
                                            }
                                            Err(_) => {
                                                eprintln!("pairing responder: timed out");
                                            }
                                        }
                                    }
                                    lptr_secure::SessionMode::Paired => {
                                        let session = lptr_secure::session::Session::new(
                                            peer_id.clone(),
                                            lptr_secure::SessionMode::Paired,
                                            false,
                                        );
                                        let established = session.established_at();

                                        // Update the trust store last-seen time.
                                        if let Ok(mut ts) = trust.lock() {
                                            ts.touch(&peer_id);
                                        }

                                        if let Ok(mut st) = sessions.lock() {
                                            st.insert(session);
                                        }

                                        // Release the pre-handshake permit
                                        // before the long read. Otherwise, 64
                                        // live sessions exhaust the permits
                                        // and block new inbound connections.
                                        drop(guard.take());

                                        // Create a command channel and register it.
                                        let (cmd_tx, cmd_rx) =
                                            tokio::sync::mpsc::channel::<lptr_daemon::SessionCmd>(16);
                                        if let Ok(mut ch) = session_channels.lock() {
                                            ch.insert(peer_id.clone(), cmd_tx);
                                        }

                                        // Run the shared session task that handles
                                        // the mux read loop, control PINGs, and
                                        // deregisters on close.
                                        lptr_daemon::run_session(
                                            stream,
                                            peer_id,
                                            established,
                                            Arc::clone(&sessions),
                                            Arc::clone(&session_channels),
                                            cmd_rx,
                                        )
                                        .await;

                                        // The task cleaned up; skip the
                                        // manual stream/guard drop below.
                                        return;
                                    }
                                }

                                drop(guard);  // Option<Guard>: no-op when taken
                                drop(stream);
                            });
                        }
                        Err(e) => {
                            eprintln!("{}", svc_cat.error_accept(&e));
                        }
                    }
                }
                _ = reject_interval.tick() => {
                    let n = reject_count.swap(0, Ordering::Relaxed);
                    if n > 0 {
                        eprintln!("{}", svc_cat.msg_handshake_rejections(n));
                    }
                }
                _ = &mut ctrl_c => break,
                _ = sigterm.recv() => break,
            }
        }

        // Shutdown order per spec: close sessions, drop discovery
        // registration, remove socket, exit 0. The close of the
        // overlay stacks runs beside the discovery teardown.

        // 1. Close open sessions and drop command channels.
        if let Ok(mut ch) = daemon.session_channels().lock() {
            ch.clear();
        }
        if let Ok(mut st) = daemon.sessions().lock() {
            // Clearing the table drops every session record. The session
            // tasks then see the missing entry and close their streams. The
            // TLS state of each connection goes with them.
            *st = lptr_secure::session::SessionTable::new(daemon.identity().device_id().clone());
        }

        // 1b. Signal the cooperative shutdown flag so the rejoin task
        //     stops inserting stacks, then wait for it with a bounded
        //     timeout. JoinHandle::abort has no effect on a running
        //     spawn_blocking task, so cooperative cancellation is used.
        daemon.signal_shutdown();
        let _ = tokio::time::timeout(
            tokio::time::Duration::from_secs(10),
            _rejoin_handle,
        )
        .await;

        // 2. Stop the background browse and drop the discovery
        //    registration (unregister the DNS-SD advertisement). Each
        //    handle is an Option. The drop of a handle stops its
        //    thread. It joins that thread under a bound of two
        //    seconds.
        //
        //    The two drops run beside the close of the overlay stacks
        //    below. They block their thread, and they need nothing
        //    from the overlay, so a thread of their own carries them.
        //    A close that runs to its deadline would otherwise add
        //    its time to theirs. A spawn that fails drops the closure
        //    at once, and the two drops then run on this thread.
        let discovery_stop = std::thread::Builder::new()
            .name("lptr-stop-discovery".to_string())
            .spawn(move || {
                drop(_browse);
                drop(_registration);
            });

        // 3. Shut down overlay stacks and join accept tasks.
        daemon.shutdown_overlays().await;

        // 4. Join the discovery teardown. Both drops carry their own
        //    bound, so this join is bounded as well.
        if let Ok(handle) = discovery_stop {
            let _ = handle.join();
        }

        // 5. Drop the TCP listener.
        drop(listener);

        // 6. Remove the socket file.
        ipc_server::remove_socket(data_dir);

        Ok::<(), CliError>(())
    })?;

    // The exit path of the service:
    //   1. `shutdown_overlays` above closes every stack under
    //      `NETWORK_CLOSE_DEADLINE`. It takes the stacks out of the
    //      daemon, and each close marks its stack. A stack that runs
    //      past the deadline stays on its own blocking thread.
    //   2. This call consumes the runtime. It waits
    //      `RUNTIME_SHUTDOWN_TIMEOUT` for the threads of the runtime,
    //      and it then leaves the threads that still run. The service
    //      waits for such a thread nowhere else.
    //   3. The `daemon` handle drops. It holds no stack, so the drop
    //      runs no close.
    //   4. `main` returns, and the process exits.
    rt.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    Ok(())
}

/// `lptr pair request <point>`: send the request over IPC.
fn cmd_pair_request_ipc(
    cat: &Catalog,
    data_dir: &Path,
    point: &str,
    network: Option<&str>,
) -> Result<(), CliError> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| CliError::Client(ClientError::Io(e)))?;

    rt.block_on(async {
        // On the overlay path the positional argument is the peer
        // candidate, not a Device ID prefix.
        let params = lptr_ipc::encode_body(&PairRequestParams {
            point: point.to_string(),
            network: network.map(|s| s.to_string()),
            peer: if network.is_some() {
                Some(point.to_string())
            } else {
                None
            },
        })
        .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;

        let (mut reader, mut writer) = client::open_connection(data_dir)
            .await
            .map_err(CliError::Client)?;

        client::send_request(&mut writer, CMD_PAIR_REQUEST, &params)
            .await
            .map_err(CliError::Client)?;

        // The first message arrives only after the service walks the
        // dial candidates, runs the handshake, and waits out the
        // pending window on the target. It carries a longer deadline
        // than the later messages of the stream.
        let mut first_read = true;
        loop {
            let msg = if first_read {
                first_read = false;
                client::read_first_server_msg(&mut reader).await
            } else {
                client::read_server_msg(&mut reader).await
            }
            .map_err(CliError::Client)?;

            match msg {
                ServerMsg::Update { body } => {
                    if let Ok(update) = lptr_ipc::decode_body::<PairRequestUpdate>(&body)
                        && let Some(triple) = &update.triple
                    {
                        if let Some(ref peer_id) = update.peer_short_id {
                            println!("{}", cat.msg_overlay_peer_id(peer_id));
                        }
                        let emoji_line = cat.format_requester_emoji(triple);
                        let secs = update.remaining_secs;
                        println!("{}", cat.msg_verification_emoji(&emoji_line, secs));
                    }
                }
                ServerMsg::Final {
                    ok: true,
                    result: Some(body),
                    ..
                } => match lptr_ipc::decode_body::<PairRequestResult>(&body) {
                    Ok(pr) if pr.paired => {
                        println!("{}", cat.msg_pair_complete(&pr.peer_short_id));
                        return Ok(());
                    }
                    Ok(pr) if pr.state == "cancelled" => {
                        eprintln!("{}", cat.get("msg-pair-cancelled"));
                        process::exit(1);
                    }
                    Ok(_pr) => {
                        return Err(CliError::Client(ClientError::Protocol(
                            cat.msg_pair_failed(&cat.msg_pair_denied_or_failed()),
                        )));
                    }
                    Err(e) => {
                        return Err(CliError::Client(ClientError::Protocol(format!(
                            "decode pair result: {e}"
                        ))));
                    }
                },
                ServerMsg::Final {
                    ok: false,
                    error: Some(e),
                    ..
                } => return Err(CliError::Client(ClientError::IpcError(e))),
                ServerMsg::Final { .. } => {
                    return Err(CliError::Client(ClientError::Protocol(
                        cat.error_unexpected_reply(),
                    )));
                }
            }
        }
    })
}

/// `lptr access allow <id>`: allow a pairing request with the card/pick
/// exchange over IPC.
fn cmd_access_allow(cat: &Catalog, data_dir: &Path, id: &str) -> Result<(), CliError> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| CliError::Client(ClientError::Io(e)))?;

    rt.block_on(async {
        let params = lptr_ipc::encode_body(&IdParams { id: id.to_string() })
            .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;

        let (mut reader, mut writer) = client::open_connection(data_dir)
            .await
            .map_err(CliError::Client)?;

        client::send_request(&mut writer, CMD_ACCESS_ALLOW, &params)
            .await
            .map_err(CliError::Client)?;

        let msg = client::read_server_msg(&mut reader)
            .await
            .map_err(CliError::Client)?;

        match msg {
            ServerMsg::Update { body } => {
                let cards: AccessAllowResult = lptr_ipc::decode_body(&body)
                    .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;
                commands::access::print_access_allow(cat, &cards);

                let mut input = String::new();
                std::io::stdin()
                    .read_line(&mut input)
                    .map_err(|e| CliError::Client(ClientError::Io(e)))?;
                let pick: usize = input.trim().parse::<usize>().map_err(|_| {
                    CliError::Client(ClientError::Protocol(cat.get("error-invalid-pick-number")))
                })?;
                let pick = pick.saturating_sub(1);

                let input_body = lptr_ipc::encode_body(&PickInput { pick })
                    .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;

                let result =
                    client::send_input_and_read_final(&mut reader, &mut writer, input_body)
                        .await
                        .map_err(CliError::Client)?;

                if let Some(body) = result {
                    let pick_result: AccessPickResult = lptr_ipc::decode_body(&body)
                        .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;
                    if pick_result.state.as_deref() == Some("cancelled") {
                        println!("{}", cat.get("msg-pair-cancelled-by-requester"));
                        return Ok(());
                    }
                    if pick_result.correct {
                        println!("{}", cat.msg_pair_complete(&pick_result.id));
                    } else {
                        eprintln!("{}", cat.msg_wrong_pick());
                        process::exit(1);
                    }
                }
                Ok(())
            }
            // The wire task exited before the cards arrived (e.g. the
            // requester cancelled). The server sends a normal final
            // with state "cancelled" instead of an error.
            ServerMsg::Final {
                ok: true,
                result: Some(body),
                ..
            } => {
                if let Ok(pick_result) = lptr_ipc::decode_body::<AccessPickResult>(&body)
                    && pick_result.state.as_deref() == Some("cancelled")
                {
                    println!("{}", cat.get("msg-pair-cancelled-by-requester"));
                    return Ok(());
                }
                Err(CliError::Client(ClientError::Protocol(
                    cat.error_unexpected_reply(),
                )))
            }
            ServerMsg::Final {
                ok: false,
                error: Some(e),
                ..
            } => Err(CliError::Client(ClientError::IpcError(e))),
            _ => Err(CliError::Client(ClientError::Protocol(
                cat.error_unexpected_reply(),
            ))),
        }
    })
}

/// `lptr network add tailscale|easytier`: read the secret from stdin,
/// send `network_add` over IPC.
fn cmd_network_add(cat: &Catalog, data_dir: &Path, kind: NetworkAddKind) -> Result<(), CliError> {
    use lptr_ipc::{NetworkAddExtraParams, NetworkAddParams, NetworkAddResult};

    // Build the params from the CLI arguments.
    let (network_type, name, read_stdin, extra) = match &kind {
        NetworkAddKind::Tailscale {
            name,
            auth_key_stdin,
            control_server,
            hostname,
        } => (
            "tailscale".to_string(),
            name.clone(),
            *auth_key_stdin,
            NetworkAddExtraParams {
                control_server: Some(control_server.clone()),
                hostname: hostname.clone(),
                network_id: None,
                peer: None,
                address: None,
            },
        ),
        NetworkAddKind::Easytier {
            name,
            network_id,
            secret_stdin,
            peer,
            address,
        } => (
            "easytier".to_string(),
            name.clone(),
            *secret_stdin,
            NetworkAddExtraParams {
                control_server: None,
                hostname: None,
                network_id: Some(network_id.clone()),
                peer: peer.clone(),
                address: Some(address.clone()),
            },
        ),
    };

    // Read the secret from stdin when requested.
    let secret = if read_stdin {
        let mut buf = String::new();
        std::io::stdin()
            .read_line(&mut buf)
            .map_err(|e| CliError::Client(ClientError::Io(e)))?;
        let trimmed = buf.trim().to_string();
        if trimmed.is_empty() {
            return Err(CliError::Client(ClientError::Protocol(
                cat.get("error-secret-empty"),
            )));
        }
        // Wrap in Zeroizing so the heap copy is wiped.
        Some(Zeroizing::new(trimmed))
    } else {
        None
    };

    let add_params = NetworkAddParams {
        network_type,
        name,
        secret: secret.as_deref().map(|s| s.to_string()),
        params: Some(extra),
    };

    let params = lptr_ipc::encode_body(&add_params)
        .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;

    cmd_ipc_with_params(cat, data_dir, CMD_NETWORK_ADD, &params, |body| {
        let result: NetworkAddResult = decode_body(body)?;
        commands::network::print_network_add(cat, &result);
        Ok(())
    })
}
