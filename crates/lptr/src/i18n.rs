//! Message catalog for user-facing text.
//!
//! Most user-facing strings go through the [`MessageCatalog`]. Some
//! scaffolding tokens (`seq=`, `time=`, `min=`, `avg=`, `max=`,
//! ` ms`, `--- `, `-`, `*`) are hard-coded in the formatters and are
//! not yet covered by the catalog.
//!
//! English is the only catalog today. The localization feature will
//! design its own public surface later.

use lptr_daemon::{DaemonError, IdentityError};

// ---------------------------------------------------------------------------
// Catalog trait
// ---------------------------------------------------------------------------

/// The full set of user-facing messages.
///
/// This trait exists so the formatters can accept a catalog as a
/// parameter instead of calling free functions. Every label, error
/// template, and informational line has a method here. The default
/// implementation returns English text. A localized catalog overrides
/// the methods it translates.
///
/// This trait is not part of the stable public API. The localization
/// feature will design its own public surface later.
#[doc(hidden)]
pub trait MessageCatalog: Send + Sync {
    // -- Field labels --

    /// Label for the Point ID field.
    fn label_point_id(&self) -> &str {
        "Point ID"
    }

    /// Label for the display name field.
    fn label_name(&self) -> &str {
        "Name"
    }

    /// Label for the public key field.
    fn label_public_key(&self) -> &str {
        "Public key"
    }

    /// Label for the "can control" field.
    fn label_can_control(&self) -> &str {
        "Can control"
    }

    /// Label for the "can be controlled" field.
    fn label_can_be_controlled(&self) -> &str {
        "Can be controlled"
    }

    /// Label for the capabilities field.
    fn label_capabilities(&self) -> &str {
        "Capabilities"
    }

    /// Format a boolean ability as "yes" or "no".
    fn format_bool(&self, value: bool) -> &str {
        if value { "yes" } else { "no" }
    }

    /// Text for an empty capability list.
    fn capabilities_none(&self) -> &str {
        "none"
    }

    // -- Error rendering --

    /// The prefix printed before every error message.
    fn error_prefix(&self) -> &str {
        "error"
    }

    /// Render a daemon error as user-facing text.
    fn render_daemon_error(&self, err: &DaemonError) -> String {
        match err {
            DaemonError::KeyStore(ks) => self.render_keystore_error(ks),
            DaemonError::Transport(te) => {
                let info = lptr_daemon::transport_error_to_info(te);
                self.render_transport_error_info(&info)
            }
            DaemonError::Trust(te) => format!("trust store error: {te}"),
        }
    }

    /// Render a key store error as user-facing text.
    fn render_keystore_error(&self, err: &IdentityError) -> String {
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
    fn error_no_identity(&self) -> &str {
        "no identity exists. Run `lptr service run` to create one."
    }

    // -- Informational messages --

    /// The "service started" status line (stderr, informational).
    fn msg_service_started(&self, short_id: &str, name: &str) -> String {
        format!("service started: {short_id} ({name})")
    }

    /// The ready line printed to stdout when the service is fully up.
    ///
    /// This format is stable. Tests parse the port from it.
    fn service_ready(&self, short_id: &str, port: u16) -> String {
        format!("service ready: {short_id} port {port}")
    }

    /// Error text when the platform data directory cannot be determined.
    fn error_no_data_dir(&self) -> &str {
        "cannot determine the data directory"
    }

    /// Wrap a raw daemon/IPC error detail in a catalog template.
    fn error_service(&self, detail: &str) -> String {
        format!("service error: {detail}")
    }

    /// Error text when the IPC reply has an unexpected type.
    fn error_unexpected_reply(&self) -> &str {
        "unexpected reply"
    }

    /// Error text when the async runtime cannot be created.
    fn error_create_runtime(&self, err: &std::io::Error) -> String {
        format!("create async runtime: {err}")
    }

    /// Error text when the signal handler fails to install.
    fn error_signal_handler(&self, err: &std::io::Error) -> String {
        format!("signal handler: {err}")
    }

    /// Error text when the accept loop encounters an error.
    fn error_accept(&self, err: &dyn std::fmt::Display) -> String {
        format!("accept error: {err}")
    }

    /// Warning text when DNS-SD registration cannot start but the
    /// background thread is retrying.
    fn warn_registration_unavailable(&self, rendered_error: &str) -> String {
        format!("{rendered_error}; the service will retry in the background")
    }

    /// Warning text when DNS-SD registration fails with no retry thread.
    /// Discovery is unavailable for this run. The service continues
    /// without it.
    fn warn_discovery_unavailable(&self, rendered_error: &str) -> String {
        format!(
            "{rendered_error}; discovery is unavailable for this run, \
             the service continues without it"
        )
    }

    // -- Discovery output (point discover) --

    /// Column header: the short Point ID.
    fn header_point(&self) -> &str {
        "POINT"
    }

    /// Column header: the address.
    fn header_address(&self) -> &str {
        "ADDRESS"
    }

    /// Column header: the port.
    fn header_port(&self) -> &str {
        "PORT"
    }

    /// Message when `point discover` finds no peers.
    fn msg_no_points_found(&self) -> &str {
        "no points found"
    }

    // -- Ping output (point ping) --

    /// Text for a successful ping reply line.
    fn msg_ping_reply(&self) -> &str {
        "reply"
    }

    /// Text for a timed-out or failed ping probe.
    fn msg_ping_timeout(&self) -> &str {
        "timeout"
    }

    /// Header for the ping summary line.
    fn msg_ping_summary_header(&self, sent: u32, received: u32) -> String {
        format!("{sent} probes sent, {received} received")
    }

    /// Label for the round-trip time line in the ping summary.
    fn msg_ping_rtt_label(&self) -> &str {
        "rtt"
    }

    // -- Paths output (point paths) --

    /// Column header: the network name.
    fn header_network(&self) -> &str {
        "NETWORK"
    }

    /// Column header: the latency.
    fn header_latency(&self) -> &str {
        "LATENCY"
    }

    /// Message when `point paths` finds no paths.
    fn msg_no_paths(&self) -> &str {
        "no paths"
    }

    // -- IPC error rendering --

    /// Render a structured IPC error from the daemon.
    ///
    /// Every [`IpcErrorKind`](lptr_ipc::IpcErrorKind) variant maps to a
    /// catalog entry. No user-facing text is produced by the daemon.
    fn render_ipc_error(&self, kind: &lptr_ipc::IpcErrorKind) -> String {
        use lptr_ipc::IpcErrorKind;
        match kind {
            IpcErrorKind::NotPaired => {
                "the target point is not paired. Run `lptr pair request <point>` first.".to_string()
            }
            IpcErrorKind::PrefixEmpty => "the point argument is empty".to_string(),
            IpcErrorKind::PrefixTooLong { len, max } => {
                format!("the point argument is too long ({len} characters, maximum {max})")
            }
            IpcErrorKind::PrefixTooShort { len, min } => {
                format!("the point prefix is too short ({len} characters, minimum {min})")
            }
            IpcErrorKind::PrefixNotBase32 => {
                "the point argument contains characters outside the base32 alphabet".to_string()
            }
            IpcErrorKind::AlreadyPending => "a pairing request is already pending".to_string(),
            IpcErrorKind::AlreadyPaired => "the target is already paired".to_string(),
            IpcErrorKind::CooldownActive { remaining_secs } => {
                format!("cooldown active: {remaining_secs} seconds remain before the next attempt")
            }
            IpcErrorKind::RequestNotFound { id } => format!("request not found: {id}"),
            IpcErrorKind::WrongState {
                id,
                state,
                expected,
            } => format!("request {id} is in state {state}, expected {expected}"),
            IpcErrorKind::WrongPick => {
                "wrong verification pick. The pairing did not complete.".to_string()
            }
            IpcErrorKind::VerificationTimeout => "the verification window expired".to_string(),
            IpcErrorKind::PeerBindingMismatch => {
                "the peer's identity does not match the target".to_string()
            }
            IpcErrorKind::PeerRejectedIk => {
                "the peer rejected the connection. The peer may have removed this device. \
                 Run `lptr point remove <point>` and send a new `lptr pair request`."
                    .to_string()
            }
            IpcErrorKind::TargetNotFound { prefix } => {
                format!("no target found for \"{prefix}\" in the discovery result")
            }
        }
    }

    // -- Pairing messages --

    /// Message when a pairing request was created.
    fn msg_pair_request_created(&self, id: &str, target: &str, secs: u64) -> String {
        format!("pairing request {id} sent to {target} ({secs}s)")
    }

    /// Message when the verification starts (requester side).
    fn msg_verification_emoji(&self, emoji_line: &str, secs: u64) -> String {
        format!("{emoji_line} - {secs}s")
    }

    /// Label for the paired Points list header: STATUS column.
    fn header_status(&self) -> &str {
        "STATUS"
    }

    /// Label for the last-seen column.
    fn header_last_seen(&self) -> &str {
        "LAST SEEN"
    }

    /// Message when `point list` finds no paired Points.
    fn msg_no_paired_points(&self) -> &str {
        "no paired points"
    }

    /// Message when `access requests` finds no pending requests.
    fn msg_no_access_requests(&self) -> &str {
        "no pending requests"
    }

    /// Label for the "online" status.
    fn status_online(&self) -> &str {
        "online"
    }

    /// Label for the "offline" status.
    fn status_offline(&self) -> &str {
        "offline"
    }

    /// SAS emoji name by index. Returns the English name from the table.
    fn emoji_name(&self, index: u8) -> &str {
        if (index as usize) < lptr_trust::verify::EMOJI_COUNT {
            lptr_trust::verify::EMOJI_TABLE[index as usize].name
        } else {
            "?"
        }
    }

    /// SAS emoji character by index.
    fn emoji_char(&self, index: u8) -> &str {
        if (index as usize) < lptr_trust::verify::EMOJI_COUNT {
            lptr_trust::verify::EMOJI_TABLE[index as usize].emoji
        } else {
            "?"
        }
    }

    /// Format a verification card as a display line.
    fn format_card(&self, card_num: usize, indices: &[u8]) -> String {
        let parts: Vec<String> = indices
            .iter()
            .map(|&idx| {
                let emoji = self.emoji_char(idx);
                let name = self.emoji_name(idx);
                format!("{emoji} {name}")
            })
            .collect();
        format!("{}) {}", card_num, parts.join("   "))
    }

    /// Format the requester's emoji display line.
    fn format_requester_emoji(&self, triple: &[u8]) -> String {
        let parts: Vec<String> = triple
            .iter()
            .map(|&idx| {
                let emoji = self.emoji_char(idx);
                let name = self.emoji_name(idx);
                format!("{emoji} {name}")
            })
            .collect();
        parts.join("   ")
    }

    /// Message when the pairing completed on the requester side.
    fn msg_pair_complete(&self, peer_short: &str) -> String {
        format!("paired with {peer_short}")
    }

    /// Message when the pairing failed on the requester side.
    fn msg_pair_failed(&self, detail: &str) -> String {
        format!("pairing failed: {detail}")
    }

    /// Message for a pending countdown tick (requester waiting for allow).
    fn msg_pair_pending(&self, id: &str, secs: u64) -> String {
        format!("request {id}: waiting for the target ({secs}s)")
    }

    /// Message when a paired Point was removed.
    fn msg_point_removed(&self) -> &str {
        "point removed"
    }

    /// Prompt for the verification card pick.
    fn msg_pick_prompt(&self) -> &str {
        "Pick 1, 2, or 3:"
    }

    /// Detail text when the pairing failed because the target denied or
    /// the verification did not pass.
    fn msg_pair_denied_or_failed(&self) -> String {
        "the target denied or the verification failed".to_string()
    }

    /// Walking-skeleton error for commands that need the daemon IPC socket.
    fn error_needs_service_ipc(&self) -> &str {
        "this command needs the daemon IPC socket, which is not available yet. \
         The pairing flow runs through `lptr pair request` on the requester side. \
         The target side needs the daemon IPC feature to connect `access allow`."
    }

    /// Message when the service creates an inbound pending request.
    fn msg_inbound_request_created(&self, id: &str, peer_short: &str) -> String {
        format!("inbound pairing request {id} from {peer_short}")
    }

    /// Message when the inbound pending window expires without a decision.
    fn msg_inbound_expired(&self, id: &str) -> String {
        format!("inbound request {id} expired (no decision received)")
    }

    // -- Handshake reject messages --

    /// Summary line when handshakes were rejected in the last interval.
    ///
    /// One line per second replaces the former per-connection log. The
    /// caller emits this only when `count > 0`.
    fn msg_handshake_rejections(&self, count: u64) -> String {
        if count == 1 {
            "1 handshake rejected in the last second".to_string()
        } else {
            format!("{count} handshakes rejected in the last second")
        }
    }

    // -- Ping probe error rendering --

    /// Render a typed ping probe error through the catalog.
    fn render_ping_probe_error(&self, err: &lptr_ipc::PingProbeError) -> String {
        match err {
            lptr_ipc::PingProbeError::Timeout => self.msg_ping_timeout().to_string(),
            lptr_ipc::PingProbeError::ConnectionFailed => {
                "connection to the peer failed".to_string()
            }
        }
    }

    // -- Transport error rendering --

    /// Render a structured transport error from the IPC layer.
    ///
    /// This is the single render path for all transport errors. Both the
    /// service-run path (via `render_daemon_error`) and the discover path
    /// route through this function.
    fn render_transport_error_info(&self, err: &lptr_ipc::TransportErrorInfo) -> String {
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
}

// ---------------------------------------------------------------------------
// Default English catalog
// ---------------------------------------------------------------------------

/// The default English catalog. All methods use the trait defaults, which
/// return English text.
struct EnglishCatalog;

impl MessageCatalog for EnglishCatalog {}

/// Static English catalog instance.
static ENGLISH: EnglishCatalog = EnglishCatalog;

/// Return the English message catalog.
///
/// This function is not part of the stable public API. The localization
/// feature will design its own public surface later.
#[doc(hidden)]
pub fn english() -> &'static dyn MessageCatalog {
    &ENGLISH
}

// ---------------------------------------------------------------------------
// Public free functions -- delegate to the active catalog
// ---------------------------------------------------------------------------

// Field labels

/// Label for the Point ID field.
pub fn label_point_id() -> &'static str {
    ENGLISH.label_point_id()
}

/// Label for the display name field.
pub fn label_name() -> &'static str {
    ENGLISH.label_name()
}

/// Label for the public key field.
pub fn label_public_key() -> &'static str {
    ENGLISH.label_public_key()
}

/// Label for the "can control" field.
pub fn label_can_control() -> &'static str {
    ENGLISH.label_can_control()
}

/// Label for the "can be controlled" field.
pub fn label_can_be_controlled() -> &'static str {
    ENGLISH.label_can_be_controlled()
}

/// Label for the capabilities field.
pub fn label_capabilities() -> &'static str {
    ENGLISH.label_capabilities()
}

/// Format a boolean ability as "yes" or "no".
pub fn format_bool(value: bool) -> &'static str {
    ENGLISH.format_bool(value)
}

/// Text for an empty capability list.
pub fn capabilities_none() -> &'static str {
    ENGLISH.capabilities_none()
}

// Error rendering

/// The prefix printed before every error message.
pub fn error_prefix() -> &'static str {
    ENGLISH.error_prefix()
}

/// Render a daemon error as user-facing text.
pub fn render_daemon_error(err: &DaemonError) -> String {
    ENGLISH.render_daemon_error(err)
}

/// Render a key store error as user-facing text.
pub fn render_keystore_error(err: &IdentityError) -> String {
    ENGLISH.render_keystore_error(err)
}

/// Error text when `point self` finds no identity on disk.
pub fn error_no_identity() -> &'static str {
    ENGLISH.error_no_identity()
}

// Informational messages

/// The "service started" status line (stderr, informational).
pub fn msg_service_started(short_id: &str, name: &str) -> String {
    ENGLISH.msg_service_started(short_id, name)
}

/// The ready line printed to stdout when the service is fully up.
///
/// This format is stable. Tests parse the port from it.
pub fn service_ready(short_id: &str, port: u16) -> String {
    ENGLISH.service_ready(short_id, port)
}

/// Error text when the platform data directory cannot be determined.
pub fn error_no_data_dir() -> &'static str {
    ENGLISH.error_no_data_dir()
}

/// Wrap a raw daemon/IPC error detail in a catalog template.
pub fn error_service(detail: &str) -> String {
    ENGLISH.error_service(detail)
}

/// Error text when the IPC reply has an unexpected type.
pub fn error_unexpected_reply() -> &'static str {
    ENGLISH.error_unexpected_reply()
}

/// Error text when the async runtime cannot be created.
pub fn error_create_runtime(err: &std::io::Error) -> String {
    ENGLISH.error_create_runtime(err)
}

/// Error text when the signal handler fails to install.
pub fn error_signal_handler(err: &std::io::Error) -> String {
    ENGLISH.error_signal_handler(err)
}

/// Error text when the accept loop encounters an error.
pub fn error_accept(err: &dyn std::fmt::Display) -> String {
    ENGLISH.error_accept(err)
}

/// Warning text when DNS-SD registration cannot start but the background
/// thread is retrying.
pub fn warn_registration_unavailable(rendered_error: &str) -> String {
    ENGLISH.warn_registration_unavailable(rendered_error)
}

/// Warning text when DNS-SD registration fails with no retry thread.
/// Discovery is unavailable for this run. The service continues without it.
pub fn warn_discovery_unavailable(rendered_error: &str) -> String {
    ENGLISH.warn_discovery_unavailable(rendered_error)
}

// Discovery output (point discover)

/// Column header: the short Point ID.
pub fn header_point() -> &'static str {
    ENGLISH.header_point()
}

/// Column header: the address.
pub fn header_address() -> &'static str {
    ENGLISH.header_address()
}

/// Column header: the port.
pub fn header_port() -> &'static str {
    ENGLISH.header_port()
}

/// Message when `point discover` finds no peers.
pub fn msg_no_points_found() -> &'static str {
    ENGLISH.msg_no_points_found()
}

// Ping output (point ping)

/// Text for a successful ping reply line.
pub fn msg_ping_reply() -> &'static str {
    ENGLISH.msg_ping_reply()
}

/// Text for a timed-out or failed ping probe.
pub fn msg_ping_timeout() -> &'static str {
    ENGLISH.msg_ping_timeout()
}

/// Header for the ping summary line.
pub fn msg_ping_summary_header(sent: u32, received: u32) -> String {
    ENGLISH.msg_ping_summary_header(sent, received)
}

/// Label for the round-trip time line in the ping summary.
pub fn msg_ping_rtt_label() -> &'static str {
    ENGLISH.msg_ping_rtt_label()
}

// Paths output (point paths)

/// Column header: the network name.
pub fn header_network() -> &'static str {
    ENGLISH.header_network()
}

/// Column header: the latency.
pub fn header_latency() -> &'static str {
    ENGLISH.header_latency()
}

/// Message when `point paths` finds no paths.
pub fn msg_no_paths() -> &'static str {
    ENGLISH.msg_no_paths()
}

// IPC error rendering

/// Render a structured IPC error from the daemon.
///
/// Every `IpcErrorKind` variant maps to a catalog entry. No user-facing
/// text is produced by the daemon.
pub fn render_ipc_error(kind: &lptr_ipc::IpcErrorKind) -> String {
    ENGLISH.render_ipc_error(kind)
}

// Handshake reject messages (service stderr, informational)

/// Summary line when handshakes were rejected in the last interval.
///
/// One line per second replaces the former per-connection log. The caller
/// emits this only when `count > 0`.
pub fn msg_handshake_rejections(count: u64) -> String {
    ENGLISH.msg_handshake_rejections(count)
}

// Ping probe error rendering

/// Render a typed ping probe error through the catalog.
pub fn render_ping_probe_error(err: &lptr_ipc::PingProbeError) -> String {
    ENGLISH.render_ping_probe_error(err)
}

// Transport error rendering

/// Render a structured transport error from the IPC layer.
///
/// This is the single render path for all transport errors. Both the
/// service-run path (via `render_daemon_error`) and the discover path
/// route through this function.
pub fn render_transport_error_info(err: &lptr_ipc::TransportErrorInfo) -> String {
    ENGLISH.render_transport_error_info(err)
}

// Pairing messages

/// Message when a pairing request was created.
pub fn msg_pair_request_created(id: &str, target: &str, secs: u64) -> String {
    ENGLISH.msg_pair_request_created(id, target, secs)
}

/// Header for the STATUS column.
pub fn header_status() -> &'static str {
    ENGLISH.header_status()
}

/// Header for the LAST SEEN column.
pub fn header_last_seen() -> &'static str {
    ENGLISH.header_last_seen()
}

/// Message when `point list` finds no paired Points.
pub fn msg_no_paired_points() -> &'static str {
    ENGLISH.msg_no_paired_points()
}

/// Message when `access requests` finds no pending requests.
pub fn msg_no_access_requests() -> &'static str {
    ENGLISH.msg_no_access_requests()
}

/// Label for the "online" status.
pub fn status_online() -> &'static str {
    ENGLISH.status_online()
}

/// Label for the "offline" status.
pub fn status_offline() -> &'static str {
    ENGLISH.status_offline()
}

/// Format a verification card as a display line.
pub fn format_card(card_num: usize, indices: &[u8]) -> String {
    ENGLISH.format_card(card_num, indices)
}

/// Format the requester's emoji display line.
pub fn format_requester_emoji(triple: &[u8]) -> String {
    ENGLISH.format_requester_emoji(triple)
}

/// Format the verification emoji line with countdown.
pub fn msg_verification_emoji(emoji_line: &str, secs: u64) -> String {
    ENGLISH.msg_verification_emoji(emoji_line, secs)
}

/// Message when the pairing completed on the requester side.
pub fn msg_pair_complete(peer_short: &str) -> String {
    ENGLISH.msg_pair_complete(peer_short)
}

/// Message when the pairing failed on the requester side.
pub fn msg_pair_failed(detail: &str) -> String {
    ENGLISH.msg_pair_failed(detail)
}

/// Message for a pending countdown tick.
pub fn msg_pair_pending(id: &str, secs: u64) -> String {
    ENGLISH.msg_pair_pending(id, secs)
}

/// Message when a paired Point was removed.
pub fn msg_point_removed() -> &'static str {
    ENGLISH.msg_point_removed()
}

/// Prompt for the verification card pick.
pub fn msg_pick_prompt() -> &'static str {
    ENGLISH.msg_pick_prompt()
}

/// Detail text when the pairing failed because the target denied or the
/// verification did not pass.
pub fn msg_pair_denied_or_failed() -> String {
    ENGLISH.msg_pair_denied_or_failed()
}

/// Walking-skeleton error for commands that need the daemon IPC socket.
pub fn error_needs_service_ipc() -> &'static str {
    ENGLISH.error_needs_service_ipc()
}

/// Message when the service creates an inbound pending request.
pub fn msg_inbound_request_created(id: &str, peer_short: &str) -> String {
    ENGLISH.msg_inbound_request_created(id, peer_short)
}

/// Message when the inbound pending window expires without a decision.
pub fn msg_inbound_expired(id: &str) -> String {
    ENGLISH.msg_inbound_expired(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The verification card formatter uses catalog entries, not
    /// hard-coded text. A sentinel catalog that overrides emoji_name
    /// produces different output than the English default. An
    /// unsupported (missing) override falls back to English.
    #[test]
    fn card_formatter_uses_catalog() {
        // A sentinel catalog that replaces emoji names with markers.
        struct Sentinel;
        impl MessageCatalog for Sentinel {
            fn emoji_name(&self, index: u8) -> &str {
                match index {
                    0 => "S_DOG",
                    1 => "S_CAT",
                    2 => "S_LION",
                    _ => "S_OTHER",
                }
            }
        }

        let sentinel: &dyn MessageCatalog = &Sentinel;

        // Format a card with indices [0, 1, 2] under the sentinel.
        let card = sentinel.format_card(1, &[0, 1, 2]);
        assert!(card.contains("S_DOG"), "sentinel name must appear: {card}");
        assert!(card.contains("S_CAT"), "sentinel name must appear: {card}");
        assert!(card.contains("S_LION"), "sentinel name must appear: {card}");
        // The English default must NOT appear.
        assert!(
            !card.contains("dog"),
            "English default must not appear: {card}"
        );

        // Format the same card under the English default.
        let eng: &dyn MessageCatalog = english();
        let card_en = eng.format_card(1, &[0, 1, 2]);
        assert!(
            card_en.contains("dog"),
            "English name must appear: {card_en}"
        );
        assert!(
            !card_en.contains("S_DOG"),
            "sentinel name must not appear in English: {card_en}"
        );

        // Format the requester emoji line under the sentinel.
        let emoji_line = sentinel.format_requester_emoji(&[0, 1, 2]);
        assert!(
            emoji_line.contains("S_DOG"),
            "sentinel name must appear in requester line: {emoji_line}"
        );

        // An unsupported locale (no override) falls back to English
        // through the trait default.
        struct Fallback;
        impl MessageCatalog for Fallback {}
        let fb: &dyn MessageCatalog = &Fallback;
        let card_fb = fb.format_card(1, &[0, 1, 2]);
        assert!(
            card_fb.contains("dog"),
            "fallback must produce English: {card_fb}"
        );
    }
}
