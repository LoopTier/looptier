//! LoopTier CLI entry point.

mod commands;

use clap::{Parser, Subcommand};
use lptr::i18n;
use lptr_daemon::{Daemon, DaemonError};
use lptr_ipc::IpcRequest;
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
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Start the service in the foreground.
    Run,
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
    /// No identity exists on disk.
    NoIdentity,
    /// A typed transport or discovery error from the daemon.
    Transport(lptr_ipc::TransportErrorInfo),
    /// A structured IPC error from the daemon.
    IpcError(lptr_ipc::IpcErrorKind),
    /// An IPC error from the daemon.
    Ipc(String),
}

fn main() {
    let cli = Cli::parse();
    let data_dir = resolve_data_dir(cli.data_dir);

    let result = match cli.command {
        Command::Service { action } => match action {
            ServiceAction::Run => cmd_service_run(&data_dir),
        },
        Command::Point { action } => match action {
            PointAction::SelfCmd => cmd_point_self(&data_dir),
            PointAction::Discover { network } => cmd_point_discover(&data_dir, &network),
            PointAction::Ping { point } => cmd_point_ping(&data_dir, &point),
            PointAction::Paths { point } => cmd_point_paths(&data_dir, &point),
            PointAction::List => cmd_point_list(&data_dir),
            PointAction::Remove { point } => cmd_point_remove(&data_dir, &point),
        },
        Command::Pair { action } => match action {
            PairAction::Request { point } => cmd_pair_request(&data_dir, &point),
            PairAction::Status { id } => cmd_pair_status(&data_dir, id.as_deref()),
            PairAction::Cancel { id } => cmd_pair_cancel(&data_dir, &id),
        },
        Command::Access { action } => match action {
            AccessAction::Requests => cmd_access_requests(&data_dir),
            AccessAction::Allow { id } => cmd_access_allow(&data_dir, &id),
            AccessAction::Deny { id } => cmd_access_deny(&data_dir, &id),
        },
    };

    if let Err(e) = result {
        let msg = match &e {
            CliError::Daemon(de) => i18n::render_daemon_error(de),
            CliError::NoIdentity => i18n::error_no_identity().to_string(),
            CliError::Transport(te) => i18n::render_transport_error_info(te),
            CliError::IpcError(kind) => i18n::render_ipc_error(kind),
            CliError::Ipc(detail) => i18n::error_service(detail),
        };
        eprintln!("{}: {msg}", i18n::error_prefix());
        process::exit(1);
    }
}

/// Resolve the data directory. The `--data-dir` flag and the `LPTR_DATA_DIR`
/// environment variable override the platform default.
fn resolve_data_dir(override_dir: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = override_dir {
        return dir;
    }

    let base = dirs::data_dir().unwrap_or_else(|| {
        eprintln!("{}: {}", i18n::error_prefix(), i18n::error_no_data_dir());
        process::exit(1);
    });

    if cfg!(target_os = "macos") {
        base.join("LoopTier")
    } else {
        base.join("looptier")
    }
}

/// `lptr service run`: start the daemon and keep it running.
///
/// The startup order is: identity, TCP listener, ready line, DNS-SD
/// advertisement. The ready line prints when the listener is bound and the
/// port is known. A DNS-SD registration failure at startup is not fatal:
/// the service logs the error and the background thread retries. On
/// shutdown the service drops the DNS-SD registration handle, which
/// unregisters the advertisement.
fn cmd_service_run(data_dir: &Path) -> Result<(), CliError> {
    let daemon = Daemon::start(data_dir.to_path_buf()).map_err(CliError::Daemon)?;

    let device_id = daemon.identity().device_id().clone();
    let short_id = device_id.short();
    let display_name = daemon.identity().display_name().to_string();

    // The secret is held in Arc<Zeroizing<...>> so the plain bytes are
    // zeroized on drop and only the Arc reference is cloned into tasks.
    let local_secret: Arc<Zeroizing<[u8; 32]>> =
        Arc::new(Zeroizing::new(*daemon.identity().secret_key_bytes()));

    // Wire the trust layer: real XxGate and KnownKeys.
    let gate: Arc<dyn lptr_secure::XxGate> = Arc::new(lptr_daemon::TrustXxGate::new(Arc::clone(
        daemon.pairing_manager(),
    )));
    let known_keys: Arc<dyn lptr_secure::KnownKeys> = Arc::new(lptr_daemon::TrustKnownKeys::new(
        Arc::clone(daemon.trust_store()),
    ));

    eprintln!("{}", i18n::msg_service_started(&short_id, &display_name));

    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| CliError::Ipc(i18n::error_create_runtime(&e)))?;

    rt.block_on(async {
        let listener = lptr_transport::local::LocalListener::bind(lptr_transport::DEFAULT_PORT)
            .await
            .map_err(|e| CliError::Daemon(DaemonError::from(e)))?;
        let port = listener.port();

        // Install signal handlers before the ready line so the whole
        // post-ready lifetime has handlers active. A SIGTERM that arrives
        // between the ready line and the end of register() must trigger a
        // clean exit, not the default disposition (rc 143).
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())
            .map_err(|e| CliError::Ipc(i18n::error_signal_handler(&e)))?;
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);

        println!("{}", i18n::service_ready(&short_id, port));

        let _registration = match lptr_transport::dnssd::register(&device_id, port, true) {
            Ok((handle, None)) => Some(handle),
            Ok((handle, Some(err))) => {
                let info = lptr_daemon::transport_error_to_info(&err);
                let rendered = i18n::render_transport_error_info(&info);
                eprintln!("{}", i18n::warn_registration_unavailable(&rendered));
                Some(handle)
            }
            Err(err) => {
                let info = lptr_daemon::transport_error_to_info(&err);
                let rendered = i18n::render_transport_error_info(&info);
                eprintln!("{}", i18n::warn_discovery_unavailable(&rendered));
                None
            }
        };

        // Rejected handshakes increment a shared counter. A 1-second
        // interval emits one summary line (not one line per connection)
        // to prevent unauthenticated log-flood amplification.
        let reject_count = Arc::new(AtomicU64::new(0));
        let mut reject_interval = tokio::time::interval(tokio::time::Duration::from_secs(1));
        reject_interval.tick().await; // consume the immediate first tick

        loop {
            tokio::select! {
                result = listener.accept() => {
                    match result {
                        Ok((mut stream, _addr, guard)) => {
                            let gate = Arc::clone(&gate);
                            let known = Arc::clone(&known_keys);
                            let secret = Arc::clone(&local_secret);
                            let counter = Arc::clone(&reject_count);
                            let mgr = Arc::clone(daemon.pairing_manager());
                            let svc_name = display_name.clone();
                            let svc_pub = *daemon.identity().public_key_bytes();
                            tokio::spawn(async move {
                                let result = lptr_secure::session::handle_inbound(
                                    &mut stream,
                                    &secret,
                                    gate.as_ref(),
                                    known.as_ref(),
                                ).await;

                                match result {
                                    Ok(lptr_secure::session::InboundResult::Xx(boxed_xx)) => {
                                        let xx = *boxed_xx;
                                        // Run the responder side of the
                                        // pairing flow under the pending
                                        // window timeout so a silent peer
                                        // cannot hold the permit forever.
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
                                    Ok(lptr_secure::session::InboundResult::Ik(_session)) => {
                                        // An IK session was established. The
                                        // session management infrastructure
                                        // belongs to a later feature.
                                    }
                                    Err(_) => {
                                        counter.fetch_add(1, Ordering::Relaxed);
                                    }
                                }

                                // Drop the guard and stream: frees the
                                // pre-handshake slot and closes the socket.
                                drop(guard);
                                drop(stream);
                            });
                        }
                        Err(e) => {
                            eprintln!("{}", i18n::error_accept(&e));
                        }
                    }
                }
                _ = reject_interval.tick() => {
                    let n = reject_count.swap(0, Ordering::Relaxed);
                    if n > 0 {
                        eprintln!("{}", i18n::msg_handshake_rejections(n));
                    }
                }
                _ = &mut ctrl_c => break,
                _ = sigterm.recv() => break,
            }
        }

        drop(listener);
        Ok::<(), CliError>(())
    })
}

/// `lptr point self`: show the local device identity (read-only).
///
/// This command never creates an identity. When no identity exists, it fails
/// and tells the user to run `lptr service run`.
fn cmd_point_self(data_dir: &Path) -> Result<(), CliError> {
    let daemon = Daemon::load(data_dir.to_path_buf())
        .map_err(CliError::Daemon)?
        .ok_or(CliError::NoIdentity)?;
    let reply = daemon.handle(&IpcRequest::GetSelf);
    match reply {
        lptr_ipc::IpcReply::SelfInfo(info) => {
            commands::point_self::print_self_info(&info);
            Ok(())
        }
        lptr_ipc::IpcReply::Error(msg) => Err(CliError::Ipc(msg)),
        _ => Err(CliError::Ipc(i18n::error_unexpected_reply().to_string())),
    }
}

/// `lptr point ping <point>`: send ping probes through the secure channel.
///
/// Validates the prefix, then delegates to the daemon. An unpaired target
/// returns a clear error naming pairing.
fn cmd_point_ping(data_dir: &Path, point: &str) -> Result<(), CliError> {
    let daemon = Daemon::load(data_dir.to_path_buf())
        .map_err(CliError::Daemon)?
        .ok_or(CliError::NoIdentity)?;
    let reply = daemon.handle(&IpcRequest::Ping {
        point: point.to_string(),
    });
    match reply {
        lptr_ipc::IpcReply::PingResult(result) => {
            commands::point_ping::print_ping_result(&result);
            Ok(())
        }
        lptr_ipc::IpcReply::IpcError(kind) => Err(CliError::IpcError(kind)),
        lptr_ipc::IpcReply::Error(msg) => Err(CliError::Ipc(msg)),
        _ => Err(CliError::Ipc(i18n::error_unexpected_reply().to_string())),
    }
}

/// `lptr point paths <point>`: list the connection paths to a Point.
fn cmd_point_paths(data_dir: &Path, point: &str) -> Result<(), CliError> {
    let daemon = Daemon::load(data_dir.to_path_buf())
        .map_err(CliError::Daemon)?
        .ok_or(CliError::NoIdentity)?;
    let reply = daemon.handle(&IpcRequest::Paths {
        point: point.to_string(),
    });
    match reply {
        lptr_ipc::IpcReply::PathsResult(result) => {
            commands::point_paths::print_paths(&result);
            Ok(())
        }
        lptr_ipc::IpcReply::IpcError(kind) => Err(CliError::IpcError(kind)),
        lptr_ipc::IpcReply::Error(msg) => Err(CliError::Ipc(msg)),
        _ => Err(CliError::Ipc(i18n::error_unexpected_reply().to_string())),
    }
}

/// `lptr point discover`: browse the network and list reachable Points.
fn cmd_point_discover(data_dir: &Path, network: &str) -> Result<(), CliError> {
    let daemon = Daemon::load(data_dir.to_path_buf())
        .map_err(CliError::Daemon)?
        .ok_or(CliError::NoIdentity)?;
    let reply = daemon.handle(&IpcRequest::Discover {
        network: network.to_string(),
    });
    match reply {
        lptr_ipc::IpcReply::DiscoverResult(result) => {
            commands::point_discover::print_discover_result(&result);
            Ok(())
        }
        lptr_ipc::IpcReply::TransportError(te) => Err(CliError::Transport(te)),
        lptr_ipc::IpcReply::Error(msg) => Err(CliError::Ipc(msg)),
        _ => Err(CliError::Ipc(i18n::error_unexpected_reply().to_string())),
    }
}

/// `lptr point list`.
fn cmd_point_list(data_dir: &Path) -> Result<(), CliError> {
    let daemon = Daemon::load(data_dir.to_path_buf())
        .map_err(CliError::Daemon)?
        .ok_or(CliError::NoIdentity)?;
    let reply = daemon.handle(&IpcRequest::PointList);
    match reply {
        lptr_ipc::IpcReply::PointListResult(result) => {
            commands::point_list::print_point_list(&result);
            Ok(())
        }
        lptr_ipc::IpcReply::IpcError(kind) => Err(CliError::IpcError(kind)),
        lptr_ipc::IpcReply::Error(msg) => Err(CliError::Ipc(msg)),
        _ => Err(CliError::Ipc(i18n::error_unexpected_reply().to_string())),
    }
}

/// `lptr point remove <point>`.
fn cmd_point_remove(data_dir: &Path, point: &str) -> Result<(), CliError> {
    let daemon = Daemon::load(data_dir.to_path_buf())
        .map_err(CliError::Daemon)?
        .ok_or(CliError::NoIdentity)?;
    let reply = daemon.handle(&IpcRequest::PointRemove {
        point: point.to_string(),
    });
    match reply {
        lptr_ipc::IpcReply::PointRemoved => {
            commands::point_remove::print_point_removed();
            Ok(())
        }
        lptr_ipc::IpcReply::IpcError(kind) => Err(CliError::IpcError(kind)),
        lptr_ipc::IpcReply::Error(msg) => Err(CliError::Ipc(msg)),
        _ => Err(CliError::Ipc(i18n::error_unexpected_reply().to_string())),
    }
}

/// `lptr pair request <point>`: run the full outbound pairing flow.
///
/// This command runs in the CLI process. It resolves the target from
/// discovery, opens a TCP connection, runs the XX handshake with the
/// peer-binding check, and drives the pairing stream. On success it
/// writes the requester's trust store.
fn cmd_pair_request(data_dir: &Path, point: &str) -> Result<(), CliError> {
    let daemon = Daemon::load(data_dir.to_path_buf())
        .map_err(CliError::Daemon)?
        .ok_or(CliError::NoIdentity)?;

    // Check if the target is already paired.
    {
        let ts = daemon
            .trust_store()
            .lock()
            .map_err(|_| CliError::Ipc("internal error".to_string()))?;
        let known: Vec<lptr_identity::DeviceId> = ts.peers().map(|p| p.device_id.clone()).collect();
        if let Ok(_idx) = lptr_identity::DeviceId::resolve_prefix(point, &known) {
            return Err(CliError::IpcError(lptr_ipc::IpcErrorKind::AlreadyPaired));
        }
    }

    // Discover the target. The browse blocks for the browse window.
    let browse_duration = std::time::Duration::from_secs(lptr_transport::BROWSE_WINDOW_SECS);
    let discovered =
        lptr_transport::dnssd::browse_once(daemon.identity().device_id(), browse_duration)
            .map_err(|e| CliError::Transport(lptr_daemon::transport_error_to_info(&e)))?;

    // Find the target in the discovery result. Must be tgt=1 and unpaired.
    let target_ids: Vec<lptr_identity::DeviceId> = discovered
        .iter()
        .filter(|p| p.target_capable)
        .map(|p| p.device_id.clone())
        .collect();
    let idx = lptr_identity::DeviceId::resolve_prefix(point, &target_ids).map_err(|_| {
        CliError::IpcError(lptr_ipc::IpcErrorKind::TargetNotFound {
            prefix: point.to_string(),
        })
    })?;
    let target_point = discovered
        .iter()
        .filter(|p| p.target_capable)
        .nth(idx)
        .ok_or_else(|| {
            CliError::IpcError(lptr_ipc::IpcErrorKind::TargetNotFound {
                prefix: point.to_string(),
            })
        })?;
    let target_id = target_point.device_id.clone();
    let target_addrs = lptr_transport::local::order_addresses(&target_point.addrs);
    let target_port = target_point.port;

    if target_addrs.is_empty() {
        return Err(CliError::IpcError(lptr_ipc::IpcErrorKind::TargetNotFound {
            prefix: point.to_string(),
        }));
    }

    let local_secret = *daemon.identity().secret_key_bytes();
    let local_pub = *daemon.identity().public_key_bytes();
    let local_name = daemon.identity().display_name().to_string();
    let mgr = Arc::clone(daemon.pairing_manager());

    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| CliError::Ipc(i18n::error_create_runtime(&e)))?;

    rt.block_on(async {
        // Connect to the target.
        let addr = std::net::SocketAddr::new(target_addrs[0], target_port);
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| CliError::Ipc(format!("connect to {addr}: {e}")))?;

        // Run the XX handshake. The peer-binding check runs inside
        // xx_initiate BEFORE message 3 (the initiator's static key).
        let xx = lptr_secure::handshake::xx_initiate(&mut stream, &local_secret, &target_id)
            .await
            .map_err(|e| match e {
                lptr_secure::SecureError::PeerBindingMismatch => {
                    CliError::IpcError(lptr_ipc::IpcErrorKind::PeerBindingMismatch)
                }
                other => CliError::Ipc(format!("handshake: {other}")),
            })?;

        // Run the pairing flow over the same stream. The on_verify
        // callback prints the emoji to the terminal BEFORE the
        // verification result arrives, so the human sees it during the
        // 30-second window.
        let result = lptr_trust::wire::run_initiator(
            &mut stream,
            xx,
            &target_id,
            &local_name,
            &local_pub,
            &mgr,
            |triple| {
                let emoji_line = i18n::format_requester_emoji(triple);
                let secs = lptr_trust::pairing::VERIFICATION_WINDOW_SECS;
                println!("{}", i18n::msg_verification_emoji(&emoji_line, secs));
            },
        )
        .await
        .map_err(|e| CliError::Ipc(format!("pairing: {e}")))?;

        if result.paired {
            println!("{}", i18n::msg_pair_complete(&target_id.short()));
            Ok(())
        } else {
            Err(CliError::Ipc(i18n::msg_pair_failed(
                &i18n::msg_pair_denied_or_failed(),
            )))
        }
    })
}

/// `lptr pair status` -- needs the daemon IPC socket (not available yet).
fn cmd_pair_status(data_dir: &Path, _id: Option<&str>) -> Result<(), CliError> {
    let _daemon = Daemon::load(data_dir.to_path_buf())
        .map_err(CliError::Daemon)?
        .ok_or(CliError::NoIdentity)?;
    // The status of a pending request lives in the service process. The
    // daemon IPC socket will connect this command to the running service.
    Err(CliError::Ipc(i18n::error_needs_service_ipc().to_string()))
}

/// `lptr pair cancel` -- needs the daemon IPC socket (not available yet).
fn cmd_pair_cancel(data_dir: &Path, _id: &str) -> Result<(), CliError> {
    let _daemon = Daemon::load(data_dir.to_path_buf())
        .map_err(CliError::Daemon)?
        .ok_or(CliError::NoIdentity)?;
    Err(CliError::Ipc(i18n::error_needs_service_ipc().to_string()))
}

/// `lptr access requests` -- needs the daemon IPC socket (not available yet).
fn cmd_access_requests(data_dir: &Path) -> Result<(), CliError> {
    let _daemon = Daemon::load(data_dir.to_path_buf())
        .map_err(CliError::Daemon)?
        .ok_or(CliError::NoIdentity)?;
    Err(CliError::Ipc(i18n::error_needs_service_ipc().to_string()))
}

/// `lptr access allow` -- needs the daemon IPC socket (not available yet).
fn cmd_access_allow(data_dir: &Path, _id: &str) -> Result<(), CliError> {
    let _daemon = Daemon::load(data_dir.to_path_buf())
        .map_err(CliError::Daemon)?
        .ok_or(CliError::NoIdentity)?;
    Err(CliError::Ipc(i18n::error_needs_service_ipc().to_string()))
}

/// `lptr access deny` -- needs the daemon IPC socket (not available yet).
fn cmd_access_deny(data_dir: &Path, _id: &str) -> Result<(), CliError> {
    let _daemon = Daemon::load(data_dir.to_path_buf())
        .map_err(CliError::Daemon)?
        .ok_or(CliError::NoIdentity)?;
    Err(CliError::Ipc(i18n::error_needs_service_ipc().to_string()))
}
