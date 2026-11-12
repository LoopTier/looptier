//! Fluent-based message catalog for user-facing text.
//!
//! The catalog wraps a [`FluentLanguageLoader`] from `i18n-embed`. One
//! instance is created at startup with the resolved locale and passed as
//! a parameter to every function that produces output. No global state
//! is used; this avoids the parallel-test race that an earlier global
//! caused.
//!
//! Service log lines stay in English and do not go through the catalog.

use fluent_bundle::FluentValue;
use i18n_embed::LanguageLoader;
use i18n_embed::fluent::FluentLanguageLoader;
use lptr_daemon::{DaemonError, IdentityError};
use rust_embed::RustEmbed;
use std::collections::HashMap;
use unic_langid::LanguageIdentifier;

// ---------------------------------------------------------------------------
// Embedded locale assets
// ---------------------------------------------------------------------------

/// The embedded locale folder tree. `rust-embed` discovers every file
/// under `locales/` at compile time. A new language folder needs no
/// source-code change.
#[derive(RustEmbed)]
#[folder = "locales/"]
struct Localizations;

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

/// A loaded message catalog backed by Fluent.
///
/// Create one instance per command invocation with [`Catalog::load`] and
/// pass it to every function that produces output. The catalog is `Send`
/// and `Sync`, but it is not a global.
pub struct Catalog {
    loader: FluentLanguageLoader,
}

impl Catalog {
    /// Load the catalog for the given locale.
    ///
    /// Loads all available languages from the embedded assets, then
    /// selects the requested locale. When the locale is not available,
    /// the fallback language (`en`) is used.
    pub fn load(requested: &[LanguageIdentifier]) -> Self {
        let loader = Self::create_loader();
        // Load all available languages so fallback works.
        if let Err(e) = loader.load_available_languages(&Localizations) {
            eprintln!("warning: load locales: {e}");
        }
        if !requested.is_empty() {
            // Select the requested locale. Negotiation falls back to en.
            let _ = i18n_embed::select(&loader, &Localizations, requested);
        }
        Self { loader }
    }

    /// Load the catalog with English only (for tests and the service
    /// stderr path).
    ///
    /// The Service is the one production caller. A load failure is
    /// therefore a `warn` line of the log sink, not a print.
    pub fn english() -> Self {
        let loader = Self::create_loader();
        if let Err(error) = loader.load_languages(&Localizations, &[en_langid()]) {
            lptr_log::emit!(lptr_log::catalog::CATALOG_LOAD_FAILED, error = error);
        }
        Self { loader }
    }

    /// Create a catalog from a test-only FTL string. The provided
    /// FTL resource is loaded as the English locale. Use this to test
    /// production lookup paths (e.g. `getn1`) against FTL content that
    /// contains CLDR plural selectors.
    #[cfg(test)]
    fn with_test_ftl(ftl: &str) -> Self {
        use i18n_embed::I18nAssets;
        use std::borrow::Cow;

        struct TestAssets(Vec<u8>);
        impl I18nAssets for TestAssets {
            fn get_files(&self, file_path: &str) -> Vec<Cow<'_, [u8]>> {
                if file_path == "en/lptr.ftl" {
                    vec![Cow::Borrowed(&self.0)]
                } else {
                    vec![]
                }
            }
            fn filenames_iter(&self) -> Box<dyn Iterator<Item = String> + '_> {
                Box::new(std::iter::once("en/lptr.ftl".to_string()))
            }
        }

        let loader = Self::create_loader();
        let assets = TestAssets(ftl.as_bytes().to_vec());
        let _ = loader.load_languages(&assets, &[en_langid()]);
        Self { loader }
    }

    /// Create the base loader with `en` as the fallback.
    fn create_loader() -> FluentLanguageLoader {
        FluentLanguageLoader::new("lptr", en_langid())
    }

    // -- Simple getters (no arguments) --

    /// Look up a message by key. Returns the key name when the key is
    /// missing from both the selected language and English.
    ///
    /// The Fluent engine wraps placeholders in Unicode bidi isolation
    /// characters (U+2068 / U+2069). This method strips them so the
    /// output is clean for terminal display.
    pub fn get(&self, key: &str) -> String {
        strip_bidi(&self.loader.get(key))
    }

    /// Look up a message with one argument.
    pub fn get1(&self, key: &str, n1: &str, v1: &str) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert(n1, FluentValue::String(v1.into()));
        strip_bidi(&self.loader.get_args_concrete(key, args))
    }

    /// Look up a message with two arguments.
    pub fn get2(&self, key: &str, n1: &str, v1: &str, n2: &str, v2: &str) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert(n1, FluentValue::String(v1.into()));
        args.insert(n2, FluentValue::String(v2.into()));
        strip_bidi(&self.loader.get_args_concrete(key, args))
    }

    /// Look up a message with three arguments.
    #[allow(clippy::too_many_arguments)]
    pub fn get3(
        &self,
        key: &str,
        n1: &str,
        v1: &str,
        n2: &str,
        v2: &str,
        n3: &str,
        v3: &str,
    ) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert(n1, FluentValue::String(v1.into()));
        args.insert(n2, FluentValue::String(v2.into()));
        args.insert(n3, FluentValue::String(v3.into()));
        strip_bidi(&self.loader.get_args_concrete(key, args))
    }

    /// Look up a message with four string arguments.
    pub fn get4(&self, key: &str, args: [(&str, &str); 4]) -> String {
        let mut values: HashMap<&str, FluentValue<'_>> = HashMap::new();
        for (name, value) in args {
            values.insert(name, FluentValue::String(value.into()));
        }
        strip_bidi(&self.loader.get_args_concrete(key, values))
    }

    /// Look up a message with one numeric argument.
    pub fn getn1(&self, key: &str, n1: &str, v1: i64) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert(n1, FluentValue::from(v1));
        strip_bidi(&self.loader.get_args_concrete(key, args))
    }

    /// Look up a message with one numeric argument and one text
    /// argument. The number selects the plural form.
    pub fn get_count1(&self, key: &str, count: &str, value: i64, n1: &str, v1: &str) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert(count, FluentValue::from(value));
        args.insert(n1, FluentValue::String(v1.into()));
        strip_bidi(&self.loader.get_args_concrete(key, args))
    }

    /// Look up a message with two numeric arguments.
    pub fn getn2(&self, key: &str, n1: &str, v1: i64, n2: &str, v2: i64) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert(n1, FluentValue::from(v1));
        args.insert(n2, FluentValue::from(v2));
        strip_bidi(&self.loader.get_args_concrete(key, args))
    }

    // -- Convenience accessors for field labels --

    /// Label for the Point ID field.
    pub fn label_point_id(&self) -> String {
        self.get("label-point-id")
    }
    /// Label for the display name field.
    pub fn label_name(&self) -> String {
        self.get("label-name")
    }
    /// Label for the public key field.
    pub fn label_public_key(&self) -> String {
        self.get("label-public-key")
    }
    /// Label for the key residency field.
    pub fn label_key_residency(&self) -> String {
        self.get("label-key-residency")
    }
    /// The user-visible word for a key residency value.
    ///
    /// The service sends `software` or `secure-enclave`. Every other value
    /// comes back unchanged. A service that does not know the field sends an
    /// empty value, and the word is then empty too.
    pub fn residency_word(&self, value: &str) -> String {
        match value {
            "software" => self.get("residency-software"),
            "secure-enclave" => self.get("residency-secure-enclave"),
            other => other.to_string(),
        }
    }
    /// Label for the "can control" field.
    pub fn label_can_control(&self) -> String {
        self.get("label-can-control")
    }
    /// Label for the "can be controlled" field.
    pub fn label_can_be_controlled(&self) -> String {
        self.get("label-can-be-controlled")
    }
    /// Label for the capabilities field.
    pub fn label_capabilities(&self) -> String {
        self.get("label-capabilities")
    }
    /// Format a boolean ability as "yes" or "no".
    pub fn format_bool(&self, value: bool) -> String {
        if value {
            self.get("bool-yes")
        } else {
            self.get("bool-no")
        }
    }
    /// Text for an empty capability list.
    pub fn capabilities_none(&self) -> String {
        self.get("capabilities-none")
    }
    /// The prefix printed before every error message.
    pub fn error_prefix(&self) -> String {
        self.get("error-prefix")
    }

    // -- Error rendering --

    /// Render a client error as user-facing text.
    pub fn render_client_error(&self, err: &crate::client::ClientError) -> String {
        use crate::client::ClientError;
        match err {
            ClientError::NoService => self.get("error-no-service"),
            ClientError::LostConnection => self.get("error-lost-connection"),
            // The message carries a plural selector. The second count
            // must reach Fluent as a number, not as a string, or every
            // count selects the default branch.
            ClientError::NoReply(secs) => {
                self.getn1("error-service-no-reply", "secs", *secs as i64)
            }
            ClientError::Busy => self.get("error-service-busy"),
            ClientError::ServiceStopped => self.get("error-service-stopped-mid-stream"),
            ClientError::Protocol(detail) => self.get1("error-protocol", "detail", detail),
            ClientError::IpcError(e) => self.render_ipc_error(e),
            ClientError::Io(e) => e.to_string(),
        }
    }

    /// Render a daemon error as user-facing text.
    pub fn render_daemon_error(&self, err: &DaemonError) -> String {
        match err {
            DaemonError::KeyStore(ks) => self.render_keystore_error(ks),
            DaemonError::Transport(te) => {
                let info = lptr_daemon::transport_error_to_info(te);
                self.render_transport_error_info(&info)
            }
            DaemonError::Trust(lptr_trust::TrustError::IdentityV1 {
                identity_dir,
                trust_file,
                paths_file,
            }) => self.identity_v1(identity_dir, trust_file, paths_file),
            DaemonError::Trust(te) => self.get1("error-trust-store", "detail", &te.to_string()),
            DaemonError::LockHeld => self.get("error-lock-held"),
            DaemonError::Io { context, source } => self.get2(
                "error-io",
                "context",
                context,
                "detail",
                &source.to_string(),
            ),
        }
    }

    /// Render a key store error as user-facing text.
    pub fn render_keystore_error(&self, err: &IdentityError) -> String {
        match err {
            IdentityError::Io { context, source } => self.get2(
                "error-io",
                "context",
                context,
                "detail",
                &source.to_string(),
            ),
            IdentityError::CorruptIdentity { path, detail } => self.get2(
                "error-corrupt-identity",
                "path",
                &path.display().to_string(),
                "detail",
                detail,
            ),
            IdentityError::MissingKeyWithTrust { path } => self.get1(
                "error-missing-key-with-trust",
                "path",
                &path.display().to_string(),
            ),
            IdentityError::LoosePermissions { path, actual } => self.get2(
                "error-loose-permissions",
                "path",
                &path.display().to_string(),
                "mode",
                &format!("{actual:04o}"),
            ),
            IdentityError::LooseDirPermissions { path, actual } => self.get2(
                "error-loose-dir-permissions",
                "path",
                &path.display().to_string(),
                "mode",
                &format!("{actual:04o}"),
            ),
            IdentityError::IdentityExists { path } => {
                self.get1("error-identity-exists", "path", &path.display().to_string())
            }
            IdentityError::IdentityV1 {
                identity_dir,
                trust_file,
                paths_file,
            } => self.identity_v1(identity_dir, trust_file, paths_file),
            IdentityError::SignerUnavailable { path, signer } => self.get2(
                "error-identity-signer-unavailable",
                "path",
                &path.display().to_string(),
                "signer",
                signer,
            ),
        }
    }

    /// Render the refusal of a version 1 identity.
    ///
    /// The message names the three items that the user moves away. The
    /// network profiles stay.
    fn identity_v1(
        &self,
        identity_dir: &std::path::Path,
        trust_file: &std::path::Path,
        paths_file: &std::path::Path,
    ) -> String {
        self.get3(
            "error-identity-v1",
            "identity",
            &identity_dir.display().to_string(),
            "trust",
            &trust_file.display().to_string(),
            "paths",
            &paths_file.display().to_string(),
        )
    }

    /// Render a structured IPC error.
    ///
    /// The line comes from the key of the error ([`ipc_error_key`]).
    /// Values that parse as integers are passed as `FluentValue::Number`
    /// so CLDR plural selectors work. Other values are strings.
    ///
    /// A Service of a peer can name the detail of such an error. Every
    /// value that is no number therefore takes the visible form of
    /// [`error_argument`] first. The escape runs before Fluent. The
    /// isolation marks of Fluent then wrap the whole value, and
    /// [`strip_bidi`] removes those marks alone.
    pub fn render_ipc_error(&self, err: &lptr_ipc::IpcError) -> String {
        let key = ipc_error_key(err);
        let rendered = if err.args.is_empty() {
            self.get(key)
        } else {
            let shown: Vec<(&str, FluentValue<'_>)> = err
                .args
                .iter()
                .map(|(k, v)| {
                    let fv = match v.parse::<i64>() {
                        Ok(n) => FluentValue::from(n),
                        Err(_) => FluentValue::String(error_argument(v).into()),
                    };
                    (k.as_str(), fv)
                })
                .collect();
            let args: HashMap<&str, FluentValue<'_>> = shown.into_iter().collect();
            strip_bidi(&self.loader.get_args_concrete(key, args))
        };
        // Guard: when the Fluent engine leaves an unresolved
        // placeholder, fall back to the key text with all detail
        // args appended. Fluent renders unresolved variables as
        // "{$name}" (no space) or "{ $name }" (with spaces).
        if rendered.contains("{$") || rendered.contains("{ $") {
            let detail = err
                .args
                .values()
                .map(|value| error_argument(value))
                .collect::<Vec<_>>()
                .join("; ");
            if detail.is_empty() {
                // Strip the placeholder syntax so the user sees no
                // raw Fluent markup. Re-render the key text with a
                // generic suffix instead of the variable name.
                let clean = self.get(key);
                // Remove all "{$...}" and "{ $... }" patterns.
                let mut result = String::new();
                let mut chars = clean.chars().peekable();
                while let Some(c) = chars.next() {
                    if c == '{' {
                        // Skip until the closing '}'.
                        for inner in chars.by_ref() {
                            if inner == '}' {
                                break;
                            }
                        }
                    } else {
                        result.push(c);
                    }
                }
                // A line whose last value is missing ends with its
                // separator. The line then stops before that separator.
                return result
                    .trim()
                    .trim_end_matches([':', '\u{FF1A}'])
                    .trim_end()
                    .to_string();
            }
            return format!("{key}: {detail}");
        }
        rendered
    }

    /// Render a structured transport error from the IPC layer.
    pub fn render_transport_error_info(&self, err: &lptr_ipc::TransportErrorInfo) -> String {
        use lptr_ipc::TransportErrorKind;
        match &err.kind {
            TransportErrorKind::DaemonUnavailable => {
                self.get1("error-transport-daemon-unavailable", "detail", &err.detail)
            }
            TransportErrorKind::RegistrationFailed => {
                self.get1("error-transport-registration-failed", "detail", &err.detail)
            }
            TransportErrorKind::BrowseFailed => {
                self.get1("error-transport-browse-failed", "detail", &err.detail)
            }
            TransportErrorKind::AllAddressesUnreachable => {
                self.get("error-transport-all-unreachable")
            }
            TransportErrorKind::BindFailed => {
                if let Some(port) = err.port {
                    self.get2(
                        "error-transport-bind-failed",
                        "port",
                        &port.to_string(),
                        "detail",
                        &err.detail,
                    )
                } else {
                    self.get1("error-transport-bind-failed-no-port", "detail", &err.detail)
                }
            }
            TransportErrorKind::Io => err.detail.clone(),
            TransportErrorKind::UnknownNetwork => {
                self.get1("error-transport-unknown-network", "detail", &err.detail)
            }
        }
    }

    /// Render a typed ping probe error.
    pub fn render_ping_probe_error(&self, err: &lptr_ipc::PingProbeError) -> String {
        match err {
            lptr_ipc::PingProbeError::Timeout => self.get("msg-ping-timeout"),
            lptr_ipc::PingProbeError::ConnectionFailed => self.get("error-ping-connection-failed"),
        }
    }

    // -- Informational messages --

    /// Error text when the platform data directory cannot be determined.
    pub fn error_no_data_dir(&self) -> String {
        self.get("error-no-data-dir")
    }
    /// Error text when the IPC reply has an unexpected type.
    pub fn error_unexpected_reply(&self) -> String {
        self.get("error-unexpected-reply")
    }

    // -- Discovery output --

    /// Column header: the short Point ID.
    pub fn header_point(&self) -> String {
        self.get("header-point")
    }
    /// Column header: the address.
    pub fn header_address(&self) -> String {
        self.get("header-address")
    }
    /// Column header: the port.
    pub fn header_port(&self) -> String {
        self.get("header-port")
    }
    /// Message when `point discover` finds no peers.
    pub fn msg_no_points_found(&self) -> String {
        self.get("msg-no-points-found")
    }

    // -- Ping output --

    /// Text for a successful ping reply line.
    pub fn msg_ping_reply(&self) -> String {
        self.get("msg-ping-reply")
    }
    /// Text for a timed-out or failed ping probe.
    pub fn msg_ping_timeout(&self) -> String {
        self.get("msg-ping-timeout")
    }
    /// Header for the ping summary line.
    pub fn msg_ping_summary_header(&self, sent: u32, received: u32) -> String {
        self.getn2(
            "msg-ping-summary",
            "sent",
            sent as i64,
            "received",
            received as i64,
        )
    }
    /// Label for the round-trip time line.
    pub fn msg_ping_rtt_label(&self) -> String {
        self.get("msg-ping-rtt-label")
    }
    /// Line that names the silence of a peer that answered no probe.
    pub fn msg_ping_no_answer(&self) -> String {
        self.get("msg-ping-no-answer")
    }

    // -- Paths output --

    /// Column header: the network name.
    pub fn header_network(&self) -> String {
        self.get("header-network")
    }
    /// Column header: the latency.
    pub fn header_latency(&self) -> String {
        self.get("header-latency")
    }
    /// Column header for the active mark of `point paths`.
    pub fn header_active(&self) -> String {
        self.get("header-active")
    }
    /// The ACTIVE cell of a path whose Session drains.
    pub fn path_draining(&self) -> String {
        self.get("state-draining")
    }
    /// Message when `point paths` finds no paths.
    pub fn msg_no_paths(&self) -> String {
        self.get("msg-no-paths")
    }

    // -- Link messages --

    /// Header for the STATUS column.
    pub fn header_status(&self) -> String {
        self.get("header-status")
    }
    /// Header for the LAST SEEN column.
    pub fn header_last_seen(&self) -> String {
        self.get("header-last-seen")
    }
    /// Message when `control list` finds no Point that this Point
    /// controls.
    pub fn msg_no_control_links(&self) -> String {
        self.get("msg-no-control-links")
    }
    /// Message when `grant requests` finds no pending requests.
    pub fn msg_no_grant_requests(&self) -> String {
        self.get("msg-no-grant-requests")
    }
    /// Message when `grant list` finds no grant.
    pub fn msg_no_grants(&self) -> String {
        self.get("msg-no-grants")
    }
    /// Header for the LINK column of `point discover`.
    pub fn header_link(&self) -> String {
        self.get("header-link")
    }
    /// Header for the KIND column of `grant requests`.
    pub fn header_kind(&self) -> String {
        self.get("header-kind")
    }
    /// Header for the ID column of `grant requests`.
    pub fn header_request_id(&self) -> String {
        self.get("header-request-id")
    }
    /// Header for the NAME column of `grant requests`.
    pub fn header_peer_name(&self) -> String {
        self.get("header-peer-name")
    }
    /// Header for the REMAINING column of `grant requests`.
    pub fn header_remaining(&self) -> String {
        self.get("header-remaining")
    }
    /// Header for the SINCE column of `control list`.
    pub fn header_since(&self) -> String {
        self.get("header-since")
    }
    /// Header for the GRANTED column of `grant list`.
    pub fn header_granted(&self) -> String {
        self.get("header-granted")
    }
    /// Header for the PROCESSES field of `grant show`.
    pub fn header_processes(&self) -> String {
        self.get("header-processes")
    }
    /// The LINK value of a Point without a link.
    pub fn link_none(&self) -> String {
        self.get("link-none")
    }
    /// The LINK value of a Point that this Point controls.
    pub fn link_control(&self) -> String {
        self.get("link-control")
    }
    /// The LINK value of a Point that controls this Point.
    pub fn link_grant(&self) -> String {
        self.get("link-grant")
    }
    /// The LINK value of a Point with both directions.
    pub fn link_both(&self) -> String {
        self.get("link-both")
    }
    /// The KIND value of a control request.
    pub fn kind_control(&self) -> String {
        self.get("kind-control")
    }
    /// The KIND value of a grant offer.
    pub fn kind_grant(&self) -> String {
        self.get("kind-grant")
    }
    /// Message when the service stopped in the middle of a reply
    /// stream.
    pub fn error_service_stopped_mid_stream(&self) -> String {
        self.get("error-service-stopped-mid-stream")
    }
    /// Message when a command carries no word after the separator.
    pub fn error_exec_no_words(&self) -> String {
        self.get("error-exec-no-words")
    }
    /// Message that names the signal that ended a command.
    pub fn msg_exec_ended_by_signal(&self, number: i64, name: &str) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert("number", FluentValue::from(number));
        args.insert("name", FluentValue::from(name));
        strip_bidi(
            &self
                .loader
                .get_args_concrete("msg-exec-ended-by-signal", args),
        )
    }
    /// Message when a command stopped at the ask of this Point.
    pub fn msg_exec_stopped(&self) -> String {
        self.get("msg-exec-stopped")
    }
    /// Message when no grant exists for the named Point.
    pub fn error_no_grant(&self) -> String {
        self.get("error-no-grant")
    }
    /// Message when no provider serves the named capability.
    pub fn error_no_provider(&self, capability: &str) -> String {
        self.get1("error-no-provider", "capability", capability)
    }
    /// Message when the peer already controls this Point.
    pub fn msg_grant_exists(&self, peer_short: &str) -> String {
        self.get1("msg-grant-exists", "peer", peer_short)
    }
    /// Message when the peer gained control of this Point.
    pub fn msg_grant_complete(&self, peer_short: &str) -> String {
        self.get1("msg-grant-complete", "peer", peer_short)
    }
    /// Message when the grant of the peer was removed.
    pub fn msg_grant_revoked(&self, peer_short: &str, name: &str) -> String {
        self.get2("msg-grant-revoked", "peer", peer_short, "name", name)
    }
    /// The counts of a grant revocation: closed Sessions and ended
    /// processes.
    pub fn msg_grant_revoke_counts(&self, sessions: u64, processes: u64) -> String {
        self.getn2(
            "msg-grant-revoke-counts",
            "sessions",
            i64::try_from(sessions).unwrap_or(i64::MAX),
            "processes",
            i64::try_from(processes).unwrap_or(i64::MAX),
        )
    }
    /// Label for the grant time of `grant show`.
    pub fn label_granted(&self) -> String {
        self.get("label-granted")
    }
    /// Label for the status of `grant show`.
    pub fn label_status(&self) -> String {
        self.get("label-status")
    }
    /// Label for the last known address of `grant show`.
    pub fn label_address(&self) -> String {
        self.get("label-address")
    }
    /// Label for the network of that address in `grant show`.
    pub fn label_network(&self) -> String {
        self.get("label-network")
    }
    /// Label for the process count of `grant show`.
    pub fn label_processes(&self) -> String {
        self.get("label-processes")
    }
    /// Header for the ID column of `process list`.
    pub fn header_id(&self) -> String {
        self.get("header-id")
    }
    /// Header for the CONTROLLER column of `process list`.
    pub fn header_controller(&self) -> String {
        self.get("header-controller")
    }
    /// Header for the STARTED column of `process list`.
    pub fn header_started(&self) -> String {
        self.get("header-started")
    }
    /// Header for the COMMAND column of `process list`.
    pub fn header_command(&self) -> String {
        self.get("header-command")
    }
    /// Message when `process list` finds no process.
    pub fn msg_no_processes(&self) -> String {
        self.get("msg-no-processes")
    }
    /// The user-visible word of one process kind.
    ///
    /// `kind` is the stable word of the service. A word outside the
    /// table reaches the user unchanged, so a newer service still
    /// shows its kind.
    pub fn process_kind_word(&self, kind: &str) -> String {
        match kind {
            "terminal" => self.get("kind-terminal"),
            "agent" => self.get("kind-agent"),
            other => other.to_string(),
        }
    }
    /// The user-visible word of one process state.
    ///
    /// `state` is the stable word of the service. A word outside the
    /// table reaches the user unchanged, so a newer service still
    /// shows its state.
    pub fn process_state_word(&self, state: &str) -> String {
        match state {
            "starting" => self.get("state-starting"),
            "running" => self.get("state-running"),
            "ending" => self.get("state-ending"),
            other => other.to_string(),
        }
    }
    /// Label for the process ID of `process show`.
    pub fn label_process_id(&self) -> String {
        self.get("label-process-id")
    }
    /// Label for the Controller of `process show`.
    pub fn label_controller(&self) -> String {
        self.get("label-controller")
    }
    /// Label for the start time of `process show`.
    pub fn label_started(&self) -> String {
        self.get("label-started")
    }
    /// Label for the command text of `process show`.
    pub fn label_command(&self) -> String {
        self.get("label-command")
    }
    /// Label for the working directory of `process show`.
    pub fn label_directory(&self) -> String {
        self.get("label-directory")
    }
    /// Label for the process number of `process show`.
    pub fn label_pid(&self) -> String {
        self.get("label-pid")
    }
    /// Message that names the process and the signal of its end.
    ///
    /// `id` is the process ID. `number` is the signal number, and
    /// `name` is the name of that signal.
    pub fn msg_process_stopped(&self, id: &str, number: i64, name: &str) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert("id", FluentValue::from(id));
        args.insert("number", FluentValue::from(number));
        args.insert("name", FluentValue::from(name));
        strip_bidi(&self.loader.get_args_concrete("msg-process-stopped", args))
    }
    /// The line of `agent add`: the ID, the type word, and the
    /// availability word.
    pub fn agent_added(&self, id: &str, agent_type: &str, state: &str) -> String {
        self.get3(
            "msg-agent-added",
            "id",
            id,
            "type",
            agent_type,
            "state",
            state,
        )
    }
    /// The line of `agent set`: the names of the changed fields.
    pub fn agent_changed(&self, fields: &str) -> String {
        self.get1("msg-agent-changed", "fields", fields)
    }
    /// The line of `agent remove`.
    pub fn agent_removed(&self, id: &str) -> String {
        self.get1("msg-agent-removed", "id", id)
    }
    /// Message that names the process and its own exit code.
    ///
    /// `id` is the process ID, and `code` is the exit code of the
    /// process.
    pub fn msg_process_exited(&self, id: &str, code: i64) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert("id", FluentValue::from(id));
        args.insert("code", FluentValue::from(code));
        strip_bidi(&self.loader.get_args_concrete("msg-process-exited", args))
    }
    /// Message that names a stopped terminal session whose shell still
    /// runs.
    ///
    /// `id` is the process ID of the session, and `pid` is the process ID
    /// of the shell. The PID stays one text: it names a process and
    /// counts nothing.
    pub fn msg_process_still_running(&self, id: &str, pid: u32) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert("id", FluentValue::from(id));
        args.insert("pid", FluentValue::from(pid.to_string()));
        strip_bidi(
            &self
                .loader
                .get_args_concrete("msg-process-still-running", args),
        )
    }
    /// Hint for a removed command that `control` replaces.
    pub fn usage_removed_use_control(&self) -> String {
        self.get("usage-removed-use-control")
    }
    /// Hint for a removed command that `grant` replaces.
    pub fn usage_removed_use_grant(&self) -> String {
        self.get("usage-removed-use-grant")
    }
    /// Hint for the removed `point list` command.
    pub fn usage_point_list_removed(&self) -> String {
        self.get("usage-point-list-removed")
    }
    /// Label for the "online" status.
    pub fn status_online(&self) -> String {
        self.get("status-online")
    }
    /// Label for the "offline" status.
    pub fn status_offline(&self) -> String {
        self.get("status-offline")
    }
    /// SAS emoji name by index.
    pub fn emoji_name(&self, index: u8) -> String {
        let key = format!("emoji-{index:02}");
        self.get(&key)
    }
    /// Format a verification card as a display line.
    pub fn format_card(&self, card_num: usize, indices: &[u8]) -> String {
        let parts: Vec<String> = indices
            .iter()
            .map(|&idx| {
                let emoji = emoji_char(idx);
                let name = self.emoji_name(idx);
                format!("{emoji} {name}")
            })
            .collect();
        format!("{}) {}", card_num, parts.join("   "))
    }
    /// Format the requester's emoji display line.
    pub fn format_requester_emoji(&self, triple: &[u8]) -> String {
        let parts: Vec<String> = triple
            .iter()
            .map(|&idx| {
                let emoji = emoji_char(idx);
                let name = self.emoji_name(idx);
                format!("{emoji} {name}")
            })
            .collect();
        parts.join("   ")
    }
    /// Format the verification emoji line with countdown.
    pub fn msg_verification_emoji(&self, emoji_line: &str, secs: u64) -> String {
        self.get2(
            "msg-verification-emoji",
            "emoji",
            emoji_line,
            "secs",
            &secs.to_string(),
        )
    }
    /// Message showing the overlay peer Device ID during verification.
    pub fn msg_overlay_peer_id(&self, peer_short: &str) -> String {
        self.get1("msg-overlay-peer-id", "peer", peer_short)
    }
    /// Message when the link completed.
    pub fn msg_link_complete(&self, peer_short: &str) -> String {
        self.get1("msg-link-complete", "peer", peer_short)
    }
    /// Message when the link failed.
    pub fn msg_link_failed(&self, detail: &str) -> String {
        self.get1("msg-link-failed", "detail", detail)
    }
    /// Message when a linked Point was removed.
    pub fn msg_point_removed(&self) -> String {
        self.get("msg-point-removed")
    }
    /// Hint after `point remove`: the two commands that link again.
    pub fn msg_point_removed_hint(&self) -> String {
        self.get("msg-point-removed-hint")
    }
    /// Prompt for the verification card pick.
    pub fn msg_pick_prompt(&self) -> String {
        self.get("msg-pick-prompt")
    }
    /// Detail text when the link failed.
    pub fn msg_link_denied_or_failed(&self) -> String {
        self.get("msg-link-denied-or-failed")
    }

    // -- Status screen --

    /// Format the service status line (state, version, uptime).
    pub fn status_service_line(&self, state: &str, version: &str, uptime: u64) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert("state", FluentValue::String(state.into()));
        args.insert("version", FluentValue::String(version.into()));
        args.insert("uptime", FluentValue::from(uptime as i64));
        strip_bidi(&self.loader.get_args_concrete("status-service-line", args))
    }
    /// Format the link line (control count, grant count, online count).
    pub fn status_links_line(&self, control: usize, grant: usize, online: usize) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert("control", FluentValue::from(control as i64));
        args.insert("grant", FluentValue::from(grant as i64));
        args.insert("online", FluentValue::from(online as i64));
        strip_bidi(&self.loader.get_args_concrete("status-links-line", args))
    }
    /// Format the open request line (pending count).
    pub fn status_requests_line(&self, pending: usize) -> String {
        self.getn1("status-requests-line", "pending", pending as i64)
    }
    /// Format the Session line (open Session count).
    pub fn status_sessions_line(&self, sessions: usize) -> String {
        self.getn1("status-sessions-line", "sessions", sessions as i64)
    }
    /// Format the process line (running process count).
    pub fn status_processes_line(&self, processes: usize) -> String {
        self.getn1("status-processes-line", "processes", processes as i64)
    }
    /// Format the discovery line (advertising yes/no).
    pub fn status_discovery_line(&self, adv: &str) -> String {
        self.get1("status-discovery-line", "adv", adv)
    }
    /// The "service: stopped" message.
    pub fn service_status_stopped(&self) -> String {
        self.get("service-status-stopped")
    }
    /// The "service: not responding" message.
    pub fn service_status_not_responding(&self) -> String {
        self.get("service-status-not-responding")
    }
    /// The wrong-pick failure message.
    pub fn msg_wrong_pick(&self) -> String {
        self.get("msg-wrong-pick")
    }
    /// Format a request-ended line (cancel, deny).
    pub fn msg_request_ended(&self, id: &str, state: &str) -> String {
        self.get2("msg-request-ended", "id", id, "state", state)
    }

    // -- Service manager --

    /// The line after a first install: the unit file path.
    pub fn service_unit_written(&self, path: &str) -> String {
        self.get1("service-unit-written", "path", path)
    }
    /// The line after a reinstall: the unit file path and the restart.
    pub fn service_unit_rewritten(&self, path: &str) -> String {
        self.get1("service-unit-rewritten", "path", path)
    }
    /// The line after a reinstall on macOS: the plist path and the
    /// restart.
    pub fn service_plist_rewritten(&self, path: &str) -> String {
        self.get1("service-plist-rewritten", "path", path)
    }
    /// The warning line when the host refused linger.
    pub fn service_linger_refused(&self, user: &str) -> String {
        self.get1("service-linger-refused", "user", user)
    }
    /// The line after an uninstall.
    pub fn service_uninstalled(&self, path: &str) -> String {
        self.get1("service-uninstalled", "path", path)
    }
    /// The line after a managed start.
    pub fn service_manager_started(&self, name: &str) -> String {
        self.get1("service-manager-started", "name", name)
    }
    /// The line after a managed stop.
    pub fn service_manager_stopped(&self, name: &str) -> String {
        self.get1("service-manager-stopped", "name", name)
    }
    /// The line after a managed restart.
    pub fn service_manager_restarted(&self, name: &str) -> String {
        self.get1("service-manager-restarted", "name", name)
    }
    /// The manager line of `service status`.
    pub fn service_manager_line(&self, kind: &str, fields: &str) -> String {
        self.get2("service-manager-line", "kind", kind, "fields", fields)
    }
    /// The manager line when the manager cannot be read.
    pub fn service_manager_unknown(&self, reason: &str) -> String {
        self.get1("service-manager-unknown", "reason", reason)
    }
    /// The field "not installed".
    pub fn service_manager_not_installed(&self) -> String {
        self.get("service-manager-not-installed")
    }
    /// The field "installed".
    pub fn service_manager_installed(&self) -> String {
        self.get("service-manager-installed")
    }
    /// The field "enabled".
    pub fn service_manager_enabled(&self) -> String {
        self.get("service-manager-enabled")
    }
    /// The field "disabled".
    pub fn service_manager_disabled(&self) -> String {
        self.get("service-manager-disabled")
    }
    /// The field with the main pid.
    pub fn service_manager_pid(&self, pid: u32) -> String {
        self.getn1("service-manager-pid", "pid", pid as i64)
    }
    /// The field with the restart count.
    pub fn service_manager_restarts(&self, count: u64) -> String {
        self.getn1("service-manager-restarts", "count", count as i64)
    }
    /// The field with the last exit code.
    pub fn service_manager_last_exit(&self, code: i32) -> String {
        self.getn1("service-manager-last-exit", "code", code as i64)
    }
    /// The field with the last exit signal.
    pub fn service_manager_last_signal(&self, signal: i32) -> String {
        self.getn1("service-manager-last-signal", "signal", signal as i64)
    }
    /// The binary line of `service status`.
    pub fn service_binary_line(&self, path: &str, disk: &str, running: &str) -> String {
        self.get3(
            "service-binary-line",
            "path",
            path,
            "disk",
            disk,
            "running",
            running,
        )
    }
    /// The word for a value that is not known.
    pub fn service_value_unknown(&self) -> String {
        self.get("service-value-unknown")
    }
    /// The one refusal line of an install on a host without a reachable
    /// manager. The reason comes first, then the note that the unit text
    /// follows.
    pub fn service_manual_setup(&self, reason: &str) -> String {
        self.get1("service-manual-setup", "reason", reason)
    }
    /// The refusal when `XDG_RUNTIME_DIR` is not set.
    pub fn error_service_no_runtime_dir(&self) -> String {
        self.get("error-service-no-runtime-dir")
    }
    /// The refusal when the host has no user manager.
    pub fn error_service_no_user_manager(&self, condition: &str) -> String {
        self.get1("error-service-no-user-manager", "condition", condition)
    }
    /// The host condition: `systemctl` is not on `PATH`.
    pub fn service_condition_no_systemctl(&self) -> String {
        self.get("service-condition-no-systemctl")
    }
    /// The host condition: the manager state word.
    pub fn service_condition_manager_state(&self, state: &str) -> String {
        self.get1("service-condition-manager-state", "state", state)
    }
    /// The refusal when a Service runs outside the manager.
    pub fn error_service_foreground(&self) -> String {
        self.get("error-service-foreground")
    }
    /// The refusal when no unit file exists.
    pub fn error_service_not_installed(&self) -> String {
        self.get("error-service-not-installed")
    }
    /// The failure of a manager tool.
    pub fn error_service_manager_failed(&self, tool: &str, code: i32) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert("tool", FluentValue::String(tool.into()));
        args.insert("code", FluentValue::from(code as i64));
        strip_bidi(
            &self
                .loader
                .get_args_concrete("error-service-manager-failed", args),
        )
    }
    /// The failure of a manager tool with its last stderr line.
    pub fn error_service_manager_failed_detail(
        &self,
        tool: &str,
        code: i32,
        detail: &str,
    ) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert("tool", FluentValue::String(tool.into()));
        args.insert("code", FluentValue::from(code as i64));
        args.insert("detail", FluentValue::String(detail.into()));
        strip_bidi(
            &self
                .loader
                .get_args_concrete("error-service-manager-failed-detail", args),
        )
    }
    /// The refusal on a platform without a manager implementation.
    pub fn error_service_manager_unsupported(&self) -> String {
        self.get("error-service-manager-unsupported")
    }
    /// The failure when the started Service does not answer in time.
    /// `state` is the active state of the manager.
    pub fn error_service_start_silent(&self, secs: u64, state: &str) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert("secs", FluentValue::from(secs as i64));
        args.insert("state", FluentValue::String(state.into()));
        strip_bidi(
            &self
                .loader
                .get_args_concrete("error-service-start-silent", args),
        )
    }
    /// The failure when launchd still holds the agent at the bound of the
    /// wait after `launchctl bootout`. `state` is the state of the agent.
    pub fn error_service_bootout_past_bound(&self, secs: u64, state: &str) -> String {
        let mut args: HashMap<&str, FluentValue<'_>> = HashMap::new();
        args.insert("secs", FluentValue::from(secs as i64));
        args.insert("state", FluentValue::String(state.into()));
        strip_bidi(
            &self
                .loader
                .get_args_concrete("error-service-bootout-past-bound", args),
        )
    }
    /// The failure when `HOME` is not set.
    pub fn error_service_no_home(&self) -> String {
        self.get("error-service-no-home")
    }
    /// The failure when the log tool of the platform is not on `PATH`.
    pub fn error_service_tool_missing(&self, tool: &str) -> String {
        self.get1("error-service-tool-missing", "tool", tool)
    }
    /// The failure when a tool cannot start.
    pub fn error_service_io_run_tool(&self, tool: &str, error: &str) -> String {
        self.get2("error-service-io-run-tool", "tool", tool, "error", error)
    }
    /// The failure when the path of the running binary cannot be read.
    pub fn error_service_io_binary_path(&self, error: &str) -> String {
        self.get1("error-service-io-binary-path", "error", error)
    }
    /// The failure when a folder cannot be created.
    pub fn error_service_io_create_folder(&self, path: &str, error: &str) -> String {
        self.get2(
            "error-service-io-create-folder",
            "path",
            path,
            "error",
            error,
        )
    }
    /// The failure when a file cannot be written.
    pub fn error_service_io_write_file(&self, path: &str, error: &str) -> String {
        self.get2("error-service-io-write-file", "path", path, "error", error)
    }
    /// The failure when a file cannot be removed.
    pub fn error_service_io_remove_file(&self, path: &str, error: &str) -> String {
        self.get2("error-service-io-remove-file", "path", path, "error", error)
    }
    /// The refusal of a command that would end open terminal sessions.
    pub fn error_service_sessions_open(&self, count: usize) -> String {
        self.getn1(
            "error-service-sessions-open",
            "count",
            i64::try_from(count).unwrap_or(i64::MAX),
        )
    }
    /// The help text of the `--force` flag of `stop`, `restart`, and
    /// `uninstall`.
    pub fn service_force_help(&self) -> String {
        self.get("service-force-help")
    }
    /// The help text of the `--force` flag of `install`.
    pub fn service_force_help_reinstall(&self) -> String {
        self.get("service-force-help-reinstall")
    }
    /// The example line of the long help of a `service` row.
    pub fn service_help_example(&self, command: &str) -> String {
        self.get1("service-help-example", "command", command)
    }
    /// The help summary of `service run`.
    pub fn service_run_about(&self) -> String {
        self.get("service-run-about")
    }
    /// The help text of `--log-level` of `service run`.
    pub fn service_run_log_level_help(&self) -> String {
        self.get("service-run-log-level-help")
    }
    /// The usage error of a `--log-level` value outside the three names.
    pub fn service_run_log_level_unknown(&self, value: &str) -> String {
        self.get1("service-run-log-level-unknown", "value", value)
    }
    /// The help summary of `service logs`.
    pub fn service_logs_about(&self) -> String {
        self.get("service-logs-about")
    }
    /// The help text of `-n` of `service logs`.
    pub fn service_logs_lines_help(&self) -> String {
        self.get("service-logs-lines-help")
    }
    /// The help text of `-f` of `service logs`.
    pub fn service_logs_follow_help(&self) -> String {
        self.get("service-logs-follow-help")
    }
    /// The help text of `--since` of `service logs`.
    pub fn service_logs_since_help(&self) -> String {
        self.get("service-logs-since-help")
    }
    /// The usage error of a `--since` value outside the accepted forms.
    pub fn service_logs_since_invalid(&self, value: &str) -> String {
        self.get1("service-logs-since-invalid", "value", value)
    }
    /// The help text of `--json` of `service logs`.
    pub fn service_logs_json_help(&self) -> String {
        self.get("service-logs-json-help")
    }
    /// The refusal when a reachable Service gives no terminal session
    /// count within `secs` seconds.
    pub fn error_service_sessions_unknown(&self, secs: u64) -> String {
        self.getn1(
            "error-service-sessions-unknown",
            "secs",
            i64::try_from(secs).unwrap_or(i64::MAX),
        )
    }
}

// ---------------------------------------------------------------------------
// Catalog scan (pure function, testable)
// ---------------------------------------------------------------------------

/// The locales that must hold the full English key set.
///
/// A locale outside this list may miss a key. The loader then falls back
/// to English. The translation pass adds a locale here when its catalog
/// holds every key.
///
/// The list holds all sixteen launch locales. Every catalog carries the
/// full key set now.
pub const TRANSLATED_LOCALES: &[&str] = &[
    "en", "de", "es", "fr", "id", "it", "ja", "ko", "pl", "pt-BR", "ru", "tr", "uk", "vi",
    "zh-Hans", "zh-Hant",
];

/// The English keys that wait for their translation.
///
/// A new key enters the English catalog first. The other launch locales
/// get it in the next translation pass. Until then the key-set checks
/// let those locales miss these keys, and the loader shows English. The
/// list is empty after that pass.
pub const PENDING_TRANSLATION_KEYS: &[&str] = &[
    "msg-agent-session-help",
    "msg-agent-session-new-help",
    "msg-agent-session-attach-help",
    "msg-agent-session-list-help",
    "msg-agent-session-show-help",
    "msg-agent-session-send-help",
    "msg-agent-session-interrupt-help",
    "msg-agent-session-stop-help",
    "msg-agent-session-agent-help",
    "msg-agent-session-cwd-help",
    "msg-agent-session-branch-help",
    "msg-agent-session-name-help",
    "msg-agent-session-detached-help",
    "msg-agent-session-selector-help",
    "msg-agent-session-attach-selector-help",
    "msg-agent-session-all-help",
    "msg-agent-session-detach-keys-help",
    "msg-agent-session-prompt-help",
    "msg-agent-session-stdin-help",
    "msg-agent-session-list-agent-help",
    "header-branch",
    "header-native",
    "state-ended",
    "state-saved",
    "label-agent",
    "label-branch",
    "label-duration",
    "label-holder-session",
    "label-native-id",
    "msg-agent-session-started",
    "msg-agent-session-sent",
    "msg-agent-session-interrupted",
    "msg-agent-session-stopped-signal",
    "msg-agent-session-stopped-code",
    "msg-agent-session-stopped-running",
    "msg-agent-session-stopped-ended",
    "msg-agent-session-resumed",
    "msg-agent-attach-hint",
    "msg-agent-attach-hint-off",
    "msg-agent-session-detached",
    "msg-agent-session-ended-code",
    "msg-agent-session-ended-signal",
    "msg-agent-session-closed",
    "msg-agent-session-list-empty",
    "msg-agent-session-list-empty-here",
    "msg-agent-holder-needs-restart",
    "msg-agent-holder-needs-restart-here",
    "msg-agent-store-warning",
    "msg-agent-saved-left-out",
    "error-agent-unavailable",
    "error-agent-not-a-terminal",
    "error-agent-holder-version",
    "error-agent-holder-lost",
    "error-agent-input-stalled",
    "error-agent-session-ended",
    "error-agent-no-resume-form",
    "error-agent-native-id-unknown",
    "error-agent-not-a-git-tree",
    "error-agent-tree-dirty",
    "error-agent-branch-not-found",
    "error-agent-checkout-failed",
    "error-agent-checkout-timeout",
    "error-agent-branch-name",
    "error-agent-git-unavailable",
    "error-agent-session-not-found",
    "error-agent-name-in-use",
    "usage-agent-session-cwd-absolute",
    "usage-agent-session-native-agent",
    "usage-agent-session-watch-point",
    "usage-agent-session-watch-all",
    "usage-agent-session-prompt-both",
    "usage-agent-session-prompt-none",
    "usage-agent-session-prompt-too-large",
    "msg-agent-pi-model-help",
    "label-agent-pi-model",
    "usage-agent-pi-model-needed",
    "msg-file-agent-help",
    "msg-file-agent-directory-help",
];

/// The catalog key of a parameter error.
const INVALID_PARAMS_KEY: &str = "error-invalid-params";

/// The catalog key of a parameter error with its detail.
const INVALID_PARAMS_DETAIL_KEY: &str = "error-invalid-params-detail";

/// The catalog key of the line of one IPC error.
///
/// A parameter error that names a `detail` takes the line with the
/// detail slot. The user then reads the field and the cause, such as
/// `address: ...`. Every other error takes its own key.
fn ipc_error_key(err: &lptr_ipc::IpcError) -> &str {
    if err.key == INVALID_PARAMS_KEY && err.args.contains_key("detail") {
        INVALID_PARAMS_DETAIL_KEY
    } else {
        &err.key
    }
}

/// Collect the message keys of one Fluent catalog.
///
/// A Fluent message key starts at column zero. A single-line message
/// reads `key = value`. A multi-line message, such as a plural select
/// expression, reads `key =` with the value on the indented lines
/// below.
///
/// A line that starts with a space or a tab is a continuation line, an
/// attribute line, or part of a select expression. Such a line carries
/// no key, even when it holds an equals sign. A comment line and a
/// blank line carry no key either.
///
/// A key starts with a lowercase ASCII letter. After the first letter
/// it holds only lowercase ASCII letters, digits, and hyphens. The
/// function drops every other candidate, so a Fluent term (`-term`) and
/// a comment never enter the set.
///
/// Every catalog scan in the project uses this function. Two scanners
/// with two grammars would report two different key sets for the same
/// file.
pub fn catalog_keys(content: &str) -> std::collections::BTreeSet<String> {
    content
        .lines()
        .filter_map(|line| {
            // A key exists only at column zero.
            if line.starts_with(char::is_whitespace) {
                return None;
            }
            let key = line
                .split_once(" = ")
                .map(|(key, _)| key)
                .or_else(|| line.strip_suffix(" ="))?;
            if !key.starts_with(|c: char| c.is_ascii_lowercase())
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return None;
            }
            Some(key.to_string())
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Locale resolution (pure function, testable)
// ---------------------------------------------------------------------------

/// Discover the available launch languages from the embedded locale
/// folders. A new language folder needs no source-code change; the
/// loader finds it at start.
///
/// Returns a sorted, deduplicated list of language identifier strings.
pub fn discover_languages() -> Vec<String> {
    let mut langs: Vec<String> = Vec::new();
    for path in <Localizations as rust_embed::RustEmbed>::iter() {
        // Each embedded path looks like "en/lptr.ftl" or "zh-Hans/lptr.ftl".
        // The directory part is the language identifier.
        if let Some(dir) = path.as_ref().split('/').next() {
            let s = dir.to_string();
            if !langs.contains(&s) {
                langs.push(s);
            }
        }
    }
    langs.sort();
    langs
}

/// The expected number of launch languages. Tests use this to verify
/// that the embedded locale set is complete.
pub const EXPECTED_LANGUAGE_COUNT: usize = 16;

/// Resolve the best launch language from a locale string.
///
/// Applies the Chinese mapping: `zh-CN`/`zh-SG` select
/// `zh-Hans`; `zh-TW`/`zh-HK`/`zh-MO` select `zh-Hant`. A malformed
/// value or no match selects `en`. This function never panics.
pub fn resolve_locale(locale_str: &str) -> LanguageIdentifier {
    let cleaned = strip_encoding(locale_str);
    if cleaned.is_empty() {
        return en_langid();
    }

    // Parse the cleaned string as a language identifier.
    let parsed: LanguageIdentifier = match cleaned.parse() {
        Ok(lid) => lid,
        Err(_) => return en_langid(),
    };

    // Chinese mapping.
    if parsed.language == "zh" {
        let region = parsed.region.as_ref().map(|r| r.as_str());
        return match region {
            Some("CN") | Some("SG") => "zh-Hans".parse().unwrap_or_else(|_| en_langid()),
            Some("TW") | Some("HK") | Some("MO") => {
                "zh-Hant".parse().unwrap_or_else(|_| en_langid())
            }
            _ => {
                // Check script directly (zh-Hans, zh-Hant).
                let script = parsed.script.as_ref().map(|s| s.as_str());
                match script {
                    Some("Hans") => "zh-Hans".parse().unwrap_or_else(|_| en_langid()),
                    Some("Hant") => "zh-Hant".parse().unwrap_or_else(|_| en_langid()),
                    _ => en_langid(),
                }
            }
        };
    }

    // Check if the language (without region) matches an available
    // language from the embedded locale folders. This allows a new
    // language folder to serve with no source-code change.
    let lang_str = parsed.language.as_str();
    for launch in discover_languages() {
        let launch_id: LanguageIdentifier = match launch.parse() {
            Ok(lid) => lid,
            Err(_) => continue,
        };
        if launch_id.language == lang_str {
            return launch_id;
        }
    }

    en_langid()
}

/// Read the locale from the environment: `LC_ALL`, then `LC_MESSAGES`,
/// then `LANG`. The first non-empty value wins. `C` and `POSIX` select
/// English immediately (they do not fall through to the next variable).
/// Returns the resolved language identifier.
pub fn locale_from_env() -> LanguageIdentifier {
    for var in &["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                if trimmed == "C" || trimmed == "POSIX" {
                    return en_langid();
                }
                return resolve_locale(trimmed);
            }
        }
    }
    en_langid()
}

/// Strip Unicode bidi isolation markers (U+2068, U+2069) from a string.
///
/// The Fluent engine wraps every placeholder in first-strong isolate (FSI)
/// and pop directional isolate (PDI) characters. These are correct for
/// mixed-direction text but produce invisible bytes in plain terminal
/// output. This function removes them.
fn strip_bidi(s: &str) -> String {
    s.replace(['\u{2068}', '\u{2069}'], "")
}

/// How many columns one argument of an error line may take.
///
/// A Service of a peer can name the detail of an error. A long value
/// would flood the terminal of the owner. The room bounds every such
/// value.
///
/// The room is wide, because a local diagnostic stands in the same
/// place. The failed join of a network carries the log line of the
/// node. A narrow room would cut the cause that the owner needs. The
/// Service keeps a code of a peer under 64 characters where that code
/// arrives. No text of a peer therefore fills this room.
const ERROR_ARGUMENT_COLUMNS: usize = 512;

/// Return the form of one argument of an error line.
///
/// The value takes its visible form on one line, so no character of
/// it reaches the terminal as a command. A value over
/// [`ERROR_ARGUMENT_COLUMNS`] columns ends with the cut mark.
fn error_argument(value: &str) -> String {
    crate::text::cut_to(
        &crate::text::visible_one_line(value),
        ERROR_ARGUMENT_COLUMNS,
    )
}

/// Strip the encoding suffix (e.g. `.UTF-8`) from a locale string.
fn strip_encoding(s: &str) -> &str {
    match s.find('.') {
        Some(pos) => &s[..pos],
        None => s,
    }
}

/// Return the English language identifier.
fn en_langid() -> LanguageIdentifier {
    "en".parse().expect("en is a valid language identifier")
}

/// Return the emoji character for a given SAS table index.
///
/// The emoji characters are fixed by the protocol and do not go through
/// the catalog. Only the names are localized.
pub fn emoji_char(index: u8) -> &'static str {
    if (index as usize) < lptr_trust::verify::EMOJI_COUNT {
        lptr_trust::verify::EMOJI_TABLE[index as usize].emoji
    } else {
        "?"
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // -- Locale resolver tests --

    #[test]
    fn resolve_zh_cn_to_hans() {
        let lid = resolve_locale("zh_CN");
        assert_eq!(lid.to_string(), "zh-Hans");
    }

    #[test]
    fn resolve_zh_sg_to_hans() {
        let lid = resolve_locale("zh_SG");
        assert_eq!(lid.to_string(), "zh-Hans");
    }

    #[test]
    fn resolve_zh_tw_to_hant() {
        let lid = resolve_locale("zh_TW");
        assert_eq!(lid.to_string(), "zh-Hant");
    }

    #[test]
    fn resolve_zh_hk_to_hant() {
        let lid = resolve_locale("zh_HK");
        assert_eq!(lid.to_string(), "zh-Hant");
    }

    #[test]
    fn resolve_zh_mo_to_hant() {
        let lid = resolve_locale("zh_MO");
        assert_eq!(lid.to_string(), "zh-Hant");
    }

    #[test]
    fn resolve_zh_hans_direct() {
        let lid = resolve_locale("zh-Hans");
        assert_eq!(lid.to_string(), "zh-Hans");
    }

    #[test]
    fn resolve_en_us_to_en() {
        let lid = resolve_locale("en_US");
        assert_eq!(lid.language.as_str(), "en");
    }

    #[test]
    fn resolve_ja_jp_to_ja() {
        let lid = resolve_locale("ja_JP");
        assert_eq!(lid.language.as_str(), "ja");
    }

    #[test]
    fn resolve_de_de_utf8_stripped() {
        let lid = resolve_locale("de_DE.UTF-8");
        assert_eq!(lid.language.as_str(), "de");
    }

    #[test]
    fn resolve_garbage_to_en() {
        let lid = resolve_locale("!!garbage!!");
        assert_eq!(lid.to_string(), "en");
    }

    #[test]
    fn resolve_empty_to_en() {
        let lid = resolve_locale("");
        assert_eq!(lid.to_string(), "en");
    }

    #[test]
    fn resolve_unsupported_to_en() {
        let lid = resolve_locale("sw_KE");
        assert_eq!(lid.to_string(), "en");
    }

    // -- Catalog tests --

    #[test]
    fn english_catalog_has_all_labels() {
        let cat = Catalog::english();
        assert_eq!(cat.label_point_id(), "Point ID");
        assert_eq!(cat.label_name(), "Name");
        assert_eq!(cat.label_public_key(), "Public key");
        assert_eq!(cat.format_bool(true), "yes");
        assert_eq!(cat.format_bool(false), "no");
        assert_eq!(cat.capabilities_none(), "none");
        assert_eq!(cat.error_prefix(), "error");
        assert_eq!(cat.label_key_residency(), "Key residency");
    }

    /// The catalog holds one word for each key residency value.
    ///
    /// A value the catalog does not know comes back unchanged. A newer
    /// service therefore never makes the command print a message key.
    ///
    /// The English word of the enclave is the name of the Apple hardware,
    /// so it carries capital letters. The machine value of the identity
    /// file and of the reply stays `secure-enclave`.
    ///
    /// Falsification: return `self.get(value)` for every value in
    /// `residency_word`. The unknown-value assertion then reads the key name
    /// and goes RED. A second mutation: write the machine value into
    /// `residency-secure-enclave` of the English catalog. The word
    /// assertion then goes RED.
    #[test]
    fn residency_words_come_from_the_catalog() {
        let cat = Catalog::english();
        assert_eq!(cat.residency_word("software"), "software");
        assert_eq!(cat.residency_word("secure-enclave"), "Secure Enclave");
        assert_eq!(cat.residency_word("tpm"), "tpm");
        assert_eq!(cat.residency_word(""), "");
    }

    #[test]
    fn emoji_names_from_catalog() {
        let cat = Catalog::english();
        assert_eq!(cat.emoji_name(0), "dog");
        assert_eq!(cat.emoji_name(8), "panda");
        assert_eq!(cat.emoji_name(63), "pin");
    }

    #[test]
    fn missing_key_returns_key_name() {
        let cat = Catalog::english();
        // A key that does not exist in any catalog must produce the key
        // name (not a panic, not an empty string).
        let result = cat.get("nonexistent-key-12345");
        assert!(
            result.contains("nonexistent-key-12345"),
            "missing key must produce the key name, got: {result}"
        );
    }

    #[test]
    fn card_formatter_uses_catalog() {
        let cat = Catalog::english();
        let card = cat.format_card(1, &[0, 1, 2]);
        assert!(card.contains("dog"), "card must contain dog: {card}");
        assert!(card.contains("cat"), "card must contain cat: {card}");
        assert!(card.contains("lion"), "card must contain lion: {card}");
    }

    #[test]
    fn requester_emoji_uses_catalog() {
        let cat = Catalog::english();
        let line = cat.format_requester_emoji(&[0, 1, 2]);
        assert!(line.contains("dog"), "line must contain dog: {line}");
    }

    /// The production `Catalog::getn1` must pass numbers as
    /// `FluentValue::Number` so CLDR plural selectors work. This test
    /// loads a test-only FTL resource with a `{ $count -> }` selector
    /// through the production constructor and asserts that `getn1(1)`
    /// selects the `[one]` branch.
    ///
    /// Falsification: stringify the argument inside `getn1` (use
    /// `FluentValue::String` instead of `FluentValue::from`) -> the
    /// `[one]` branch never matches and the test fails.
    #[test]
    fn plural_selector_with_numeric_argument() {
        let ftl = "test-plural = { $count ->\n\
                    \x20   [one] one item\n\
                    \x20  *[other] { $count } items\n\
                    }";
        let cat = Catalog::with_test_ftl(ftl);

        // Numeric 1: must select the "one" branch.
        let result_one = cat.getn1("test-plural", "count", 1);
        assert_eq!(
            result_one, "one item",
            "getn1 with 1 must select the [one] branch, got: {result_one}"
        );

        // Numeric 5: must select the "other" branch.
        let result_five = cat.getn1("test-plural", "count", 5);
        assert!(
            result_five.contains("5") && result_five.contains("items"),
            "getn1 with 5 must select [other], got: {result_five}"
        );
    }

    /// The no-reply message carries a Fluent plural selector in the
    /// English, German, and Russian catalogs. The production render
    /// path must pass the second count as a number, so CLDR plural
    /// rules select the branch. German has two forms. Russian has
    /// three.
    ///
    /// Falsification: change `Catalog::getn1` to wrap the value in
    /// `FluentValue::String` -> every count falls to the default
    /// branch and the German case at 1 renders "Sekunden" -> RED.
    #[test]
    fn no_reply_message_selects_the_plural_form() {
        fn render(lang: &str, secs: u64) -> String {
            let lid: LanguageIdentifier = lang.parse().expect("a valid language tag");
            let cat = Catalog::load(&[lid]);
            cat.render_client_error(&crate::client::ClientError::NoReply(secs))
        }

        // English: singular at 1, plural at 60.
        let en_one = render("en", 1);
        assert!(
            en_one.contains("within 1 second."),
            "en at 1 must use the singular form, got: {en_one}"
        );
        let en_many = render("en", 60);
        assert!(
            en_many.contains("within 60 seconds."),
            "en at 60 must use the plural form, got: {en_many}"
        );

        // German: Sekunde at 1, Sekunden at 60.
        let de_one = render("de", 1);
        assert!(
            de_one.contains("von 1 Sekunde geantwortet"),
            "de at 1 must use Sekunde, got: {de_one}"
        );
        let de_many = render("de", 60);
        assert!(
            de_many.contains("von 60 Sekunden geantwortet"),
            "de at 60 must use Sekunden, got: {de_many}"
        );

        // Russian: one, few, and other forms.
        let ru_one = render("ru", 1);
        assert!(
            ru_one.contains("\u{437}\u{430} 1 \u{441}\u{435}\u{43a}\u{443}\u{43d}\u{434}\u{443}"), // за 1 секунду
            "ru at 1 must use the one form, got: {ru_one}"
        );
        let ru_few = render("ru", 3);
        assert!(
            ru_few.contains("\u{437}\u{430} 3 \u{441}\u{435}\u{43a}\u{443}\u{43d}\u{434}\u{44b}"), // за 3 секунды
            "ru at 3 must use the few form, got: {ru_few}"
        );
        let ru_many = render("ru", 60);
        assert!(
            ru_many.contains("\u{437}\u{430} 60 \u{441}\u{435}\u{43a}\u{443}\u{43d}\u{434}."), // за 60 секунд.
            "ru at 60 must use the other form, got: {ru_many}"
        );
    }

    /// The dial walk timeout message also carries a plural selector.
    /// The service sends the budget as an IPC argument string, so
    /// `render_ipc_error` must convert a numeric argument to a number
    /// before Fluent selects the branch.
    ///
    /// Falsification: drop the `parse::<i64>()` branch in
    /// `render_ipc_error` and always build `FluentValue::String` ->
    /// the German case at 1 renders "Sekunden" -> RED.
    #[test]
    fn dial_walk_timeout_message_selects_the_plural_form() {
        fn render(lang: &str, secs: u64) -> String {
            let lid: LanguageIdentifier = lang.parse().expect("a valid language tag");
            let cat = Catalog::load(&[lid]);
            let mut args = std::collections::BTreeMap::new();
            args.insert("secs".to_string(), secs.to_string());
            let err = lptr_ipc::IpcError::with_args(
                lptr_ipc::ERR_DIAL_WALK_TIMEOUT,
                "error-dial-walk-timeout",
                args,
            );
            cat.render_ipc_error(&err)
        }

        let en_one = render("en", 1);
        assert!(
            en_one.contains("within 1 second"),
            "en at 1 must use the singular form, got: {en_one}"
        );
        assert!(
            !en_one.contains("seconds"),
            "en at 1 must not use the plural form, got: {en_one}"
        );
        let en_many = render("en", 45);
        assert!(
            en_many.contains("within 45 seconds"),
            "en at 45 must use the plural form, got: {en_many}"
        );

        let de_one = render("de", 1);
        assert!(
            de_one.contains("von 1 Sekunde geantwortet"),
            "de at 1 must use Sekunde, got: {de_one}"
        );
        let de_many = render("de", 45);
        assert!(
            de_many.contains("von 45 Sekunden geantwortet"),
            "de at 45 must use Sekunden, got: {de_many}"
        );
    }

    /// The status screen output goes through the catalog. Hardcoding
    /// the English text must make this test fail.
    ///
    /// Falsification: replace the loader call with a hardcoded English
    /// string -> the Japanese substring assertion fails (RED).
    #[test]
    fn status_screen_uses_catalog() {
        // Load a non-English catalog.
        let ja: LanguageIdentifier = "ja".parse().unwrap();
        let cat = Catalog::load(&[ja]);

        let ja_line = cat.status_service_line("running", "0.1.0", 42);

        // The Japanese line must contain the injected values.
        assert!(
            ja_line.contains("running") && ja_line.contains("0.1.0") && ja_line.contains("42"),
            "status line must contain values: {ja_line}"
        );

        // The Japanese line must contain the Japanese word for
        // "service" (from the ja catalog).
        assert!(
            ja_line.contains("\u{30b5}\u{30fc}\u{30d3}\u{30b9}"), // サービス
            "status line must contain the Japanese template text: {ja_line}"
        );

        // The Japanese line must differ from the English line.
        let en_cat = Catalog::english();
        let en_line = en_cat.status_service_line("running", "0.1.0", 42);
        assert_ne!(
            ja_line, en_line,
            "Japanese and English status lines must differ"
        );

        let links = cat.status_links_line(3, 2, 1);
        assert!(
            links.contains("3") && links.contains("2") && links.contains("1"),
            "the link line must contain the three counts: {links}"
        );
    }

    /// `strip_bidi` removes Unicode bidi isolation markers. A no-op
    /// mutation (returning the input unchanged) must make this test fail.
    #[test]
    fn strip_bidi_removes_markers() {
        let input = "hello\u{2068}world\u{2069}end";
        let result = strip_bidi(input);
        assert_eq!(result, "helloworldend", "bidi markers must be removed");
        // An input without markers must pass through unchanged.
        let clean = "no markers here";
        assert_eq!(strip_bidi(clean), clean);
    }

    /// `LC_ALL=C` and `LC_ALL=POSIX` must select English immediately
    /// and not fall through to the next environment variable.
    #[test]
    fn lc_all_c_selects_english() {
        let lid = resolve_locale("C");
        // "C" does not parse as a language identifier, so it falls back.
        assert_eq!(lid.to_string(), "en");

        let lid2 = resolve_locale("POSIX");
        assert_eq!(lid2.to_string(), "en");
    }

    /// The language list is derived from the embedded locale folders.
    /// All 16 launch languages must appear.
    #[test]
    fn discover_languages_finds_all_launch() {
        let found = discover_languages();
        assert!(
            found.len() >= EXPECTED_LANGUAGE_COUNT,
            "at least {EXPECTED_LANGUAGE_COUNT} languages must be embedded, found {}",
            found.len()
        );
        // Spot-check a few representative languages.
        for sample in &["en", "ja", "zh-Hans", "zh-Hant", "de", "pt-BR"] {
            assert!(
                found.iter().any(|f| f == sample),
                "language {sample} must be in the discovered set: {found:?}"
            );
        }
    }

    /// An unsupported locale falls back to English. When the selected
    /// language does not exist in the embedded set, the output must be
    /// English.
    #[test]
    fn missing_locale_falls_back_to_english() {
        // Request a language that does not exist in the embedded set.
        let bogus: LanguageIdentifier = "sw".parse().unwrap();
        let cat = Catalog::load(&[bogus]);
        // The output must be English because "sw" has no folder.
        assert_eq!(
            cat.error_prefix(),
            "error",
            "a missing locale must fall back to English"
        );
    }

    /// The embedded locale files must carry no key outside English.
    ///
    /// A locale of [`TRANSLATED_LOCALES`] must hold the full English key
    /// set. Every other locale may miss a key: the loader then falls back
    /// to English. No locale may hold a key that English does not hold.
    /// A stale key after a rename fails here.
    #[test]
    fn all_locales_have_identical_key_set() {
        let langs = discover_languages();
        assert!(
            langs.len() >= 16,
            "at least 16 languages must be embedded, found {}",
            langs.len()
        );

        // Build the English reference key set.
        let en_bytes = <Localizations as rust_embed::RustEmbed>::get("en/lptr.ftl")
            .expect("en/lptr.ftl must exist");
        let en_content = std::str::from_utf8(&en_bytes.data).expect("en must be UTF-8");
        let en_keys = catalog_keys(en_content);

        for lang in &langs {
            if lang == "en" {
                continue;
            }
            let path = format!("{lang}/lptr.ftl");
            let bytes = <Localizations as rust_embed::RustEmbed>::get(&path)
                .unwrap_or_else(|| panic!("{path} must exist"));
            let content =
                std::str::from_utf8(&bytes.data).unwrap_or_else(|_| panic!("{path} must be UTF-8"));
            let keys = catalog_keys(content);

            let extra: Vec<_> = keys.difference(&en_keys).collect();
            assert!(extra.is_empty(), "{lang}: extra keys: {extra:?}");

            if TRANSLATED_LOCALES.contains(&lang.as_str()) {
                let missing: Vec<_> = en_keys
                    .difference(&keys)
                    .filter(|key| !PENDING_TRANSLATION_KEYS.contains(&key.as_str()))
                    .collect();
                assert!(missing.is_empty(), "{lang}: missing keys: {missing:?}");
            }
        }
    }

    /// The catalog scanner reads a key at column zero only.
    ///
    /// A plural select expression puts an indented variant line under
    /// the key. A variant line can hold an equals sign, so a scanner
    /// that trims the indentation first reports the variant as a key.
    /// Two scanners with two grammars then report two key sets for the
    /// same file, and one of the two catalog tests goes blind.
    ///
    /// Falsification: trim each line before the column-zero check, the
    /// way the earlier test-side scanner did. The indented
    /// `fake-key = x` then enters the set and the test goes red.
    #[test]
    fn catalog_scan_reads_a_key_at_column_zero_only() {
        // The fixture uses "demo-" keys. A real key prefix would enter
        // the source-reference scan of the integration test.
        let fixture = "\
# A comment line = not a key
demo-count = { $n ->
    [one] one item
   *[other] { $n } items
  }
demo-plain = plain text
    fake-key = x
\tfake-tab-key = x
-term-name = a term
demo-multi =
    the value on the next line
";
        let keys = catalog_keys(fixture);
        let expected: std::collections::BTreeSet<String> =
            ["demo-count", "demo-plain", "demo-multi"]
                .iter()
                .map(|s| s.to_string())
                .collect();
        assert_eq!(
            keys, expected,
            "only a line at column zero with the key grammar carries a key"
        );
    }

    /// A language folder whose .ftl file fails to parse is skipped.
    /// The broken locale serves English. Other languages stay
    /// available. No panic occurs.
    ///
    /// This test builds a custom I18nAssets source with one good
    /// folder (en) and one broken folder (de) and verifies per-folder
    /// isolation through the FluentLanguageLoader.
    #[test]
    fn broken_locale_folder_skipped_others_unaffected() {
        use i18n_embed::I18nAssets;
        use std::borrow::Cow;

        /// A test asset source with a good English .ftl and a broken
        /// German .ftl.
        struct BrokenAssets;

        impl I18nAssets for BrokenAssets {
            fn get_files(&self, file_path: &str) -> Vec<Cow<'_, [u8]>> {
                match file_path {
                    "en/lptr.ftl" => {
                        vec![Cow::Borrowed(b"error-prefix = error\nlabel-name = Name\n")]
                    }
                    "de/lptr.ftl" => {
                        // Deliberately broken FTL: an unclosed brace.
                        vec![Cow::Borrowed(b"error-prefix = {{{unclosed\n")]
                    }
                    _ => vec![],
                }
            }

            fn filenames_iter(&self) -> Box<dyn Iterator<Item = String> + '_> {
                Box::new(vec!["en/lptr.ftl".to_string(), "de/lptr.ftl".to_string()].into_iter())
            }
        }

        let loader = Catalog::create_loader();

        // Load both languages. The library must not panic on the
        // broken de file.
        let en: LanguageIdentifier = "en".parse().unwrap();
        let de: LanguageIdentifier = "de".parse().unwrap();
        let result = loader.load_languages(&BrokenAssets, &[de.clone(), en.clone()]);
        // The load may succeed (partial parse) or fail. Either way,
        // the process must not panic.
        let _ = result;

        // Try selecting the broken locale. The lookup must not panic
        // and must fall back to English for the broken key.
        let _ = i18n_embed::select(&loader, &BrokenAssets, &[de]);
        let cat = Catalog { loader };

        // The "label-name" key exists only in the good English file.
        // Under the broken de locale the loader falls back to en.
        let name = cat.get("label-name");
        assert_eq!(
            name, "Name",
            "a broken locale folder must fall back to English for missing/broken keys"
        );
    }

    /// The `protected_folder` code of the files capability renders with
    /// the folder path and the System Settings path.
    ///
    /// The code reaches this Point as an IPC error with the path argument.
    /// The line runs on every platform, so each host checks its text.
    ///
    /// Falsification: map `protected_folder` to the key of
    /// `permission_denied` in `lptr_ipc::file_error_key`. The line then
    /// names no System Settings path, and the test goes RED.
    #[test]
    fn protected_folder_names_the_folder_and_the_settings() {
        let cat = Catalog::english();
        let key =
            lptr_ipc::file_error_key(lptr_ipc::ERR_PROTECTED_FOLDER).expect("the code has a key");
        let mut args = std::collections::BTreeMap::new();
        args.insert(
            lptr_ipc::FILE_ARG_PATH.to_string(),
            "/Users/kimi/Documents".to_string(),
        );
        let error = lptr_ipc::IpcError::with_args(lptr_ipc::ERR_PROTECTED_FOLDER, key, args);
        let line = cat.render_ipc_error(&error);
        assert!(line.contains("/Users/kimi/Documents"), "{line}");
        assert!(
            line.contains("System Settings > Privacy & Security > Files and Folders"),
            "{line}"
        );
    }

    /// A files error without a path ends without a bare separator.
    ///
    /// The Target leaves out a path over the bound of the protocol. The
    /// line of each locale then stops before the separator of the path.
    ///
    /// Falsification: keep the separator at the end of the line. The
    /// English line then ends with a colon, and the test goes RED.
    #[test]
    fn a_files_error_without_a_path_ends_without_a_separator() {
        let codes = [lptr_ipc::ERR_PERMISSION_DENIED, lptr_ipc::ERR_NAME_INVALID];
        let english = Catalog::english();
        let line = |cat: &Catalog, code: &'static str| {
            let key = lptr_ipc::file_error_key(code).expect("the code has a key");
            cat.render_ipc_error(&lptr_ipc::IpcError::simple(code, key))
        };
        assert_eq!(
            line(&english, lptr_ipc::ERR_PERMISSION_DENIED),
            "permission denied"
        );
        assert_eq!(
            line(&english, lptr_ipc::ERR_NAME_INVALID),
            "the name is not valid on the target point"
        );
        for locale in TRANSLATED_LOCALES {
            let cat = Catalog::load(&[locale.parse().expect("a valid language tag")]);
            for code in codes {
                let text = line(&cat, code);
                assert!(
                    !text.is_empty() && !text.contains('{'),
                    "{locale} {code}: {text}"
                );
                assert!(
                    !text.ends_with([':', '\u{FF1A}']),
                    "{locale} {code} ends with a separator: {text}"
                );
            }
        }
    }

    /// A parameter error with a detail names the detail. One without a
    /// detail keeps the short line.
    ///
    /// Falsification: let `ipc_error_key` give the key of the error. The
    /// detail then goes, and the first assertion goes RED.
    #[test]
    fn a_parameter_error_names_its_detail() {
        let cat = Catalog::english();
        let mut args = std::collections::BTreeMap::new();
        args.insert(
            "detail".to_string(),
            "secret: the value holds a NUL byte".to_string(),
        );
        let detailed =
            lptr_ipc::IpcError::with_args("invalid_params", "error-invalid-params", args);
        assert_eq!(
            cat.render_ipc_error(&detailed),
            "invalid command parameters: secret: the value holds a NUL byte"
        );
        let bare = lptr_ipc::IpcError::simple("invalid_params", "error-invalid-params");
        assert_eq!(cat.render_ipc_error(&bare), "invalid command parameters");
    }

    /// The placeholder guard in `render_ipc_error` must never emit a
    /// string that contains `{$` (Fluent's unresolved variable
    /// syntax). The guard fires on empty args, wrong arg names, and
    /// any other cause. The fallback must not expose the bare
    /// variable name to the user.
    #[test]
    fn render_ipc_error_placeholder_guard() {
        let ftl = "test-dial = dial failed: { $detail }\n";
        let cat = Catalog::with_test_ftl(ftl);

        // Empty args: Fluent renders "{$detail}" literally. The
        // guard strips the placeholder and returns the key text.
        let err_no_args = lptr_ipc::IpcError::simple("dial_failed", "test-dial");
        let rendered = cat.render_ipc_error(&err_no_args);
        assert!(
            !rendered.contains("{$") && !rendered.contains("{ $"),
            "empty-args: must not contain unresolved placeholder, got: {rendered}"
        );
        assert!(
            !rendered.contains("detail"),
            "empty-args: must not expose the variable name, got: {rendered}"
        );

        // Wrong arg name: Fluent cannot resolve "$detail" because
        // only "wrong_name" was provided. The guard falls back to
        // the key text with the arg values appended.
        let mut wrong_args = std::collections::BTreeMap::new();
        wrong_args.insert("wrong_name".to_string(), "connection refused".to_string());
        let err_wrong = lptr_ipc::IpcError::with_args("dial_failed", "test-dial", wrong_args);
        let rendered = cat.render_ipc_error(&err_wrong);
        assert!(
            !rendered.contains("{$") && !rendered.contains("{ $"),
            "wrong-arg: must not contain unresolved placeholder, got: {rendered}"
        );
        assert!(
            rendered.contains("connection refused"),
            "wrong-arg: must contain the detail value, got: {rendered}"
        );

        // Correct args: Fluent resolves the placeholder.
        let mut args = std::collections::BTreeMap::new();
        args.insert("detail".to_string(), "connection refused".to_string());
        let err_ok = lptr_ipc::IpcError::with_args("dial_failed", "test-dial", args);
        let rendered = cat.render_ipc_error(&err_ok);
        assert!(
            !rendered.contains("{$") && !rendered.contains("{ $"),
            "correct-args: must not contain placeholder, got: {rendered}"
        );
        assert!(
            rendered.contains("connection refused"),
            "correct-args: must contain the detail, got: {rendered}"
        );
    }

    /// Every argument of an error line stands in its visible form.
    ///
    /// A Service of a peer names the detail of an error. The value of
    /// this case holds the escape character of a terminal. It also
    /// holds a line break and an override of the writing direction.
    /// The line holds none of them, and it keeps one line. The value
    /// is longer than the room of an argument, so the line ends with
    /// the cut mark.
    ///
    /// The fallback path of an unresolved placeholder takes the same
    /// form. Its value ends with the cut mark too, and it keeps the
    /// same room.
    ///
    /// Falsification: pass the value of the argument to Fluent in
    /// `render_ipc_error`. The first assertion then goes RED.
    #[test]
    fn an_error_argument_holds_its_visible_form() {
        let ftl = "test-dial = dial failed: { $detail }\n";
        let cat = Catalog::with_test_ftl(ftl);
        let value = format!("code\u{1b}[31m\n\u{202e}{}", "a".repeat(600));

        let mut args = std::collections::BTreeMap::new();
        args.insert("detail".to_string(), value.clone());
        let rendered = cat.render_ipc_error(&lptr_ipc::IpcError::with_args(
            "dial_failed",
            "test-dial",
            args,
        ));

        assert!(
            rendered.starts_with("dial failed: code\\x1b[31m \\u{202e}aaa"),
            "the line holds the visible value: {rendered}"
        );
        assert_eq!(rendered.lines().count(), 1, "the line stays one line");
        assert!(!rendered.contains('\u{1b}'), "no escape reaches the line");
        assert!(
            !rendered.contains('\u{202e}'),
            "no override reaches the line"
        );
        assert!(
            rendered.ends_with(crate::text::CUT_MARK),
            "the long value ends with the cut mark: {rendered}"
        );
        assert!(
            crate::text::width_of(&rendered) <= "dial failed: ".len() + ERROR_ARGUMENT_COLUMNS,
            "the value keeps its room: {rendered}"
        );

        // The fallback path of an unresolved placeholder holds the
        // same form.
        let mut wrong = std::collections::BTreeMap::new();
        wrong.insert("wrong_name".to_string(), value);
        let fallback = cat.render_ipc_error(&lptr_ipc::IpcError::with_args(
            "dial_failed",
            "test-dial",
            wrong,
        ));
        assert!(
            !fallback.contains('\u{1b}') && !fallback.contains('\u{202e}'),
            "no character of the value reaches the fallback line: {fallback}"
        );
        assert_eq!(fallback.lines().count(), 1, "the fallback stays one line");
        assert!(
            fallback.ends_with(crate::text::CUT_MARK),
            "the fallback ends with the cut mark: {fallback}"
        );
        // The fallback names the key of the catalog, then the value.
        let head = "test-dial: ";
        assert!(
            fallback.starts_with(head),
            "the fallback names the key: {fallback}"
        );
        assert_eq!(
            crate::text::width_of(&fallback),
            crate::text::width_of(head) + ERROR_ARGUMENT_COLUMNS,
            "the value of the fallback keeps its room: {fallback}"
        );
    }
}
