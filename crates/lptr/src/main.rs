//! LoopTier CLI entry point.

mod commands;

use clap::{Parser, Subcommand};
use lptr::i18n;
use lptr_daemon::{Daemon, DaemonError};
use lptr_ipc::IpcRequest;
use std::path::{Path, PathBuf};
use std::process;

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
}

/// Errors from CLI command handlers.
enum CliError {
    /// A daemon or key store error.
    Daemon(DaemonError),
    /// No identity exists on disk.
    NoIdentity,
    /// A typed transport or discovery error from the daemon.
    Transport(lptr_ipc::TransportErrorInfo),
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
        },
    };

    if let Err(e) = result {
        let msg = match &e {
            CliError::Daemon(de) => i18n::render_daemon_error(de),
            CliError::NoIdentity => i18n::error_no_identity().to_string(),
            CliError::Transport(te) => i18n::render_transport_error_info(te),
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
        // Today there is no handshake. An accepted
        // connection sits idle until the pre-handshake timeout fires and
        // the guard drops (closing the socket). A future feature will take
        // the stream and run the Noise handshake.
        loop {
            tokio::select! {
                result = listener.accept() => {
                    match result {
                        Ok((stream, _addr, guard)) => {
                            // The idle drop task owns the stream and the guard.
                            // When the timeout fires, both are dropped, which
                            // closes the socket and frees the slot.
                            lptr_transport::local::spawn_idle_drop(stream, guard);
                        }
                        Err(e) => {
                            eprintln!("{}", i18n::error_accept(&e));
                        }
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
