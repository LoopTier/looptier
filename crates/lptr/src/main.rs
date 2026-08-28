//! LoopTier CLI entry point.

mod commands;

use clap::{Parser, Subcommand};
use lptr::i18n;
use lptr_daemon::{Daemon, DaemonError};
use lptr_ipc::IpcRequest;
use lptr_secure::{KnownKeys, XxGate};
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

// ---------------------------------------------------------------------------
// Deny-all trust layer (no pairing yet)
// ---------------------------------------------------------------------------

/// An XX gate that denies all first-contact handshakes. No pairing flow is
/// active until the pairing feature lands.
struct DenyAllXxGate;

impl XxGate for DenyAllXxGate {
    fn may_accept_xx(&self) -> bool {
        false
    }
}

/// An empty known-keys store. No peers are paired yet, so every IK initiator
/// is unknown.
struct EmptyKnownKeys;

impl KnownKeys for EmptyKnownKeys {
    fn is_known(&self, _static_key: &[u8; 32]) -> bool {
        false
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

    // Extract the key material for the handshake responder path.
    // The secret is held in Arc<Zeroizing<...>> so the plain bytes are
    // zeroized on drop and only the Arc reference is cloned into tasks.
    let local_secret: Arc<Zeroizing<[u8; 32]>> =
        Arc::new(Zeroizing::new(*daemon.identity().secret_key_bytes()));
    let gate: Arc<dyn XxGate> = Arc::new(DenyAllXxGate);
    let known_keys: Arc<dyn KnownKeys> = Arc::new(EmptyKnownKeys);

    // Log the started message to stderr (informational).
    eprintln!("{}", i18n::msg_service_started(&short_id, &display_name));

    // Build a tokio runtime for the listener and signal handling.
    let rt = tokio::runtime::Runtime::new()
        .map_err(|e| CliError::Ipc(i18n::error_create_runtime(&e)))?;

    rt.block_on(async {
        // Bind the TCP listener (default port, ephemeral fallback).
        let listener = lptr_transport::local::LocalListener::bind(lptr_transport::DEFAULT_PORT)
            .await
            .map_err(|e| CliError::Daemon(DaemonError::from(e)))?;
        let port = listener.port();

        // Install signal handlers before the ready line so the whole
        // post-ready lifetime has handlers active. A SIGTERM that arrives
        // between the ready line and the end of register() (which can
        // block up to 15 s) must trigger a clean exit, not the default
        // disposition (rc 143).
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())
            .map_err(|e| CliError::Ipc(i18n::error_signal_handler(&e)))?;
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::pin!(ctrl_c);

        // Print the ready line to stdout (stable format, parsed by tests).
        // The service is ready when the listener is bound and the port is
        // known. Registration state does not affect readiness.
        println!("{}", i18n::service_ready(&short_id, port));

        // Register the DNS-SD advertisement with the bound port.
        // A first-attempt failure is not fatal. The background thread
        // keeps retrying and the advertisement appears when the daemon
        // becomes available.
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

        // Run the accept loop until a shutdown signal arrives. Each accepted
        // connection takes a PreHandshakeGuard. When the pre-handshake cap is
        // reached, the listener drops the over-cap connection immediately.
        //
        // Each connection runs handle_inbound under a 10 s handshake
        // timeout. The guard is released after the handshake completes or
        // fails.
        //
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
                            tokio::spawn(async move {
                                let result = lptr_secure::session::handle_inbound(
                                    &mut stream,
                                    &secret,
                                    gate.as_ref(),
                                    known.as_ref(),
                                ).await;

                                // Count the rejection. The summary line is
                                // emitted by the interval branch below.
                                if result.is_err() {
                                    counter.fetch_add(1, Ordering::Relaxed);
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

        // `_registration` is dropped here: the DNS-SD thread stops and the
        // advertisement is unregistered. `listener` is dropped here: the TCP
        // socket is closed.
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
///
/// The daemon browses for 3 seconds, then the CLI prints the results. An
/// empty result is exit code 0 (no error). An unknown network name is an
/// error.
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
