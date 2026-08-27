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
}

/// Errors from CLI command handlers.
enum CliError {
    /// A daemon or key store error.
    Daemon(DaemonError),
    /// No identity exists on disk.
    NoIdentity,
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
        },
    };

    if let Err(e) = result {
        let msg = match &e {
            CliError::Daemon(de) => i18n::render_daemon_error(de),
            CliError::NoIdentity => i18n::error_no_identity().to_string(),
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
/// In this skeleton the daemon loads the identity and exits. The full event
/// loop (IPC server, signal handling) comes with a later feature.
fn cmd_service_run(data_dir: &Path) -> Result<(), CliError> {
    let daemon = Daemon::start(data_dir.to_path_buf()).map_err(CliError::Daemon)?;
    let info = daemon.identity();
    eprintln!(
        "{}",
        i18n::msg_service_started(&info.device_id().short(), info.display_name())
    );
    Ok(())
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
    }
}
