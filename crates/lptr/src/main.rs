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
    /// Show the status overview.
    Status {
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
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
    Request {
        /// The target Point (prefix or full Device ID).
        point: String,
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
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_PING,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: PingResultReply = decode_body(body)?;
                        commands::point_ping::print_ping_result(&cat, &result);
                        Ok(())
                    },
                )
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
            PairAction::Request { point } => cmd_pair_request_ipc(&cat, &data_dir, &point),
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
        let msg = match &e {
            CliError::Daemon(de) => cat.render_daemon_error(de),
            CliError::Client(ce) => render_client_error(&cat, ce),
        };
        eprintln!("{}: {msg}", cat.error_prefix());
        process::exit(1);
    }
}

/// Render a client error as a user-facing string through the catalog.
fn render_client_error(cat: &Catalog, err: &ClientError) -> String {
    match err {
        ClientError::NoService => cat.get("error-no-service"),
        ClientError::LostConnection => cat.get("error-lost-connection"),
        ClientError::Protocol(detail) => cat.get1("error-protocol", "detail", detail),
        ClientError::IpcError(e) => cat.render_ipc_error(e),
        ClientError::Io(e) => e.to_string(),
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
/// not hang `lptr status` indefinitely. Long-running flows (pair,
/// access) stay unbounded.
const STATUS_READ_TIMEOUT_SECS: u64 = 2;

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
fn cmd_service_run(_cat: &Catalog, data_dir: &Path) -> Result<(), CliError> {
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

    let local_secret: Arc<Zeroizing<[u8; 32]>> =
        Arc::new(Zeroizing::new(*daemon.identity().secret_key_bytes()));

    let gate: Arc<dyn lptr_secure::XxGate> = Arc::new(lptr_daemon::TrustXxGate::new(Arc::clone(
        daemon.pairing_manager(),
    )));
    let known_keys: Arc<dyn lptr_secure::KnownKeys> = Arc::new(lptr_daemon::TrustKnownKeys::new(
        Arc::clone(daemon.trust_store()),
    ));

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

        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm =
            signal(SignalKind::terminate()).map_err(|e| CliError::Client(ClientError::Io(e)))?;
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);

        println!("service ready: {short_id} port {port}");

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
                        Ok((mut stream, _addr, guard)) => {
                            let gate = Arc::clone(&gate);
                            let known = Arc::clone(&known_keys);
                            let secret = Arc::clone(&local_secret);
                            let counter = Arc::clone(&reject_count);
                            let mgr = Arc::clone(daemon.pairing_manager());
                            let sessions = Arc::clone(daemon.sessions());
                            let trust = Arc::clone(daemon.trust_store());
                            let svc_name = display_name.clone();
                            let svc_pub = *daemon.identity().public_key_bytes();
                            tokio::spawn(async move {
                                let mut guard = Some(guard);
                                let result = lptr_secure::session::handle_inbound(
                                    &mut stream,
                                    &secret,
                                    gate.as_ref(),
                                    known.as_ref(),
                                ).await;

                                match result {
                                    Ok(lptr_secure::session::InboundResult::Xx(boxed_xx)) => {
                                        let xx = *boxed_xx;
                                        let timeout_dur = tokio::time::Duration::from_secs(
                                            lptr_trust::pairing::PENDING_WINDOW_SECS,
                                        );
                                        match tokio::time::timeout(
                                            timeout_dur,
                                            lptr_trust::wire::run_responder(
                                                &mut stream,
                                                xx,
                                                &svc_name,
                                                &svc_pub,
                                                &mgr,
                                                false,
                                                |_id, _cards, _true_idx| async { None },
                                            ),
                                        ).await {
                                            Ok(Ok(_res)) => {}
                                            Ok(Err(e)) => {
                                                eprintln!("pairing responder: {e}");
                                            }
                                            Err(_) => {
                                                eprintln!("pairing responder: timed out");
                                            }
                                        }
                                    }
                                    Ok(lptr_secure::session::InboundResult::Ik(session)) => {
                                        let peer_id = session.peer().clone();
                                        let established = session.established_at();

                                        // Update the trust store last-seen time.
                                        if let Ok(mut ts) = trust.lock() {
                                            ts.touch(&peer_id);
                                        }

                                        if let Ok(mut st) = sessions.lock() {
                                            st.insert(*session);
                                        }

                                        // Release the pre-handshake permit
                                        // before the long read. Otherwise, 64
                                        // live sessions exhaust the permits
                                        // and block new inbound connections.
                                        drop(guard.take());

                                        // Own the stream for the connection
                                        // lifetime. A read returns when the
                                        // remote end closes (EOF), errors, or
                                        // sends data (protocol violation).
                                        let mut buf = [0u8; 1];
                                        let _ = tokio::io::AsyncReadExt::read(
                                            &mut stream, &mut buf,
                                        )
                                        .await;

                                        // Remove the session only when the
                                        // table entry is still ours. A
                                        // reconnect may have replaced it.
                                        if let Ok(mut st) = sessions.lock() {
                                            st.remove_if_established_at(
                                                &peer_id,
                                                established,
                                            );
                                        }
                                    }
                                    Err(_) => {
                                        counter.fetch_add(1, Ordering::Relaxed);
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
        // registration, remove socket, exit 0.

        // 1. Close open sessions.
        if let Ok(mut st) = daemon.sessions().lock() {
            // Clearing the table drops all Session objects, which drops
            // their Noise transport state (zeroizes the key material).
            *st = lptr_secure::session::SessionTable::new(daemon.identity().device_id().clone());
        }

        // 2. Drop the discovery registration (unregister the DNS-SD
        //    advertisement). The handle is an Option; dropping it
        //    triggers unregistration.
        drop(_registration);

        // 3. Drop the TCP listener.
        drop(listener);

        // 4. Remove the socket file.
        ipc_server::remove_socket(data_dir);

        Ok::<(), CliError>(())
    })
}

/// `lptr pair request <point>`: send the request over IPC.
fn cmd_pair_request_ipc(cat: &Catalog, data_dir: &Path, point: &str) -> Result<(), CliError> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| CliError::Client(ClientError::Io(e)))?;

    rt.block_on(async {
        let params = lptr_ipc::encode_body(&PairRequestParams {
            point: point.to_string(),
        })
        .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;

        let (mut reader, mut writer) = client::open_connection(data_dir)
            .await
            .map_err(CliError::Client)?;

        client::send_request(&mut writer, CMD_PAIR_REQUEST, &params)
            .await
            .map_err(CliError::Client)?;

        loop {
            let msg = client::read_server_msg(&mut reader)
                .await
                .map_err(CliError::Client)?;

            match msg {
                ServerMsg::Update { body } => {
                    if let Ok(update) = lptr_ipc::decode_body::<PairRequestUpdate>(&body)
                        && let Some(triple) = &update.triple
                    {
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
                    if pick_result.correct {
                        println!("{}", cat.msg_pair_complete(&pick_result.id));
                    } else {
                        eprintln!("{}", cat.msg_wrong_pick());
                        process::exit(1);
                    }
                }
                Ok(())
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
