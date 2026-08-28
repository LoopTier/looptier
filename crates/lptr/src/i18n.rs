//! Minimal English-only message catalog.
//!
//! Every user-facing string goes through this module. The full 16-language
//! mechanism replaces this module in a later feature. All call sites use
//! these functions, so the swap is contained.

use lptr_daemon::{DaemonError, IdentityError};

// ---------------------------------------------------------------------------
// Field labels
// ---------------------------------------------------------------------------

/// Label for the Point ID field.
pub fn label_point_id() -> &'static str {
    "Point ID"
}

/// Label for the display name field.
pub fn label_name() -> &'static str {
    "Name"
}

/// Label for the public key field.
pub fn label_public_key() -> &'static str {
    "Public key"
}

/// Label for the "can control" field.
pub fn label_can_control() -> &'static str {
    "Can control"
}

/// Label for the "can be controlled" field.
pub fn label_can_be_controlled() -> &'static str {
    "Can be controlled"
}

/// Label for the capabilities field.
pub fn label_capabilities() -> &'static str {
    "Capabilities"
}

/// Format a boolean ability as "yes" or "no".
pub fn format_bool(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// Text for an empty capability list.
pub fn capabilities_none() -> &'static str {
    "none"
}

// ---------------------------------------------------------------------------
// Error rendering
// ---------------------------------------------------------------------------

/// The prefix printed before every error message.
pub fn error_prefix() -> &'static str {
    "error"
}

/// Render a daemon error as user-facing text.
pub fn render_daemon_error(err: &DaemonError) -> String {
    match err {
        DaemonError::KeyStore(ks) => render_keystore_error(ks),
        DaemonError::Transport(te) => {
            let info = lptr_daemon::transport_error_to_info(te);
            render_transport_error_info(&info)
        }
    }
}

/// Render a key store error as user-facing text.
pub fn render_keystore_error(err: &IdentityError) -> String {
    match err {
        IdentityError::Io { context, source } => {
            format!("{context}: {source}")
        }
        IdentityError::CorruptIdentity { path, detail } => {
            format!("the identity file is corrupt: {}: {detail}", path.display())
        }
        IdentityError::MissingKeyWithTrust { path } => {
            format!(
                "the key file is missing: {}. A trust file exists, so the \
                 service will not create a new identity. Restore the key file \
                 or remove the trust file to start fresh.",
                path.display()
            )
        }
        IdentityError::LoosePermissions { path, actual } => {
            format!(
                "the key file {} has mode {:04o}; group and other access \
                 must be removed. Run: chmod go= {}",
                path.display(),
                actual,
                path.display()
            )
        }
        IdentityError::LooseDirPermissions { path, actual } => {
            format!(
                "the identity directory {} has mode {:04o}; group and other \
                 access must be removed. Run: chmod go= {}",
                path.display(),
                actual,
                path.display()
            )
        }
        IdentityError::IdentityExists { path } => {
            format!("the identity file already exists: {}", path.display())
        }
    }
}

/// Error text when `point self` finds no identity on disk.
pub fn error_no_identity() -> &'static str {
    "no identity exists. Run `lptr service run` to create one."
}

// ---------------------------------------------------------------------------
// Informational messages
// ---------------------------------------------------------------------------

/// The "service started" status line (stderr, informational).
pub fn msg_service_started(short_id: &str, name: &str) -> String {
    format!("service started: {short_id} ({name})")
}

/// The ready line printed to stdout when the service is fully up.
///
/// This format is stable. Tests parse the port from it.
pub fn service_ready(short_id: &str, port: u16) -> String {
    format!("service ready: {short_id} port {port}")
}

/// Error text when the platform data directory cannot be determined.
pub fn error_no_data_dir() -> &'static str {
    "cannot determine the data directory"
}

/// Wrap a raw daemon/IPC error detail in a catalog template.
pub fn error_service(detail: &str) -> String {
    format!("service error: {detail}")
}

/// Error text when the IPC reply has an unexpected type.
pub fn error_unexpected_reply() -> &'static str {
    "unexpected reply"
}

/// Error text when the async runtime cannot be created.
pub fn error_create_runtime(err: &std::io::Error) -> String {
    format!("create async runtime: {err}")
}

/// Error text when the signal handler fails to install.
pub fn error_signal_handler(err: &std::io::Error) -> String {
    format!("signal handler: {err}")
}

/// Error text when the accept loop encounters an error.
pub fn error_accept(err: &dyn std::fmt::Display) -> String {
    format!("accept error: {err}")
}

/// Warning text when DNS-SD registration cannot start but the background
/// thread is retrying.
pub fn warn_registration_unavailable(rendered_error: &str) -> String {
    format!("{rendered_error}; the service will retry in the background")
}

/// Warning text when DNS-SD registration fails with no retry thread.
/// Discovery is unavailable for this run. The service continues without it.
pub fn warn_discovery_unavailable(rendered_error: &str) -> String {
    format!(
        "{rendered_error}; discovery is unavailable for this run, \
         the service continues without it"
    )
}

// ---------------------------------------------------------------------------
// Discovery output (point discover)
// ---------------------------------------------------------------------------

/// Column header: the short Point ID.
pub fn header_point() -> &'static str {
    "POINT"
}

/// Column header: the address.
pub fn header_address() -> &'static str {
    "ADDRESS"
}

/// Column header: the port.
pub fn header_port() -> &'static str {
    "PORT"
}

/// Message when `point discover` finds no peers.
pub fn msg_no_points_found() -> &'static str {
    "no points found"
}

/// Render a structured transport error from the IPC layer.
///
/// This is the single render path for all transport errors. Both the
/// service-run path (via `render_daemon_error`) and the discover path
/// route through this function.
pub fn render_transport_error_info(err: &lptr_ipc::TransportErrorInfo) -> String {
    use lptr_ipc::TransportErrorKind;
    match &err.kind {
        TransportErrorKind::DaemonUnavailable => {
            format!("the DNS-SD daemon is not available: {}", err.detail)
        }
        TransportErrorKind::RegistrationFailed => {
            format!("DNS-SD registration failed: {}", err.detail)
        }
        TransportErrorKind::BrowseFailed => {
            format!("DNS-SD browse failed: {}", err.detail)
        }
        TransportErrorKind::AllAddressesUnreachable => {
            "all addresses for the peer are unreachable".to_string()
        }
        TransportErrorKind::BindFailed => {
            if let Some(port) = err.port {
                format!("bind failed on port {port}: {}", err.detail)
            } else {
                format!("bind failed: {}", err.detail)
            }
        }
        TransportErrorKind::Io => err.detail.clone(),
        TransportErrorKind::UnknownNetwork => {
            format!(
                "unknown network \"{}\"; only \"local\" is available",
                err.detail
            )
        }
    }
}
