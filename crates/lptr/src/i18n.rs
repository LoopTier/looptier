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

/// The "service started" status line.
pub fn msg_service_started(short_id: &str, name: &str) -> String {
    format!("service started: {short_id} ({name})")
}

/// Error text when the platform data directory cannot be determined.
pub fn error_no_data_dir() -> &'static str {
    "cannot determine the data directory"
}

/// Wrap a raw daemon/IPC error detail in a catalog template.
pub fn error_service(detail: &str) -> String {
    format!("service error: {detail}")
}
