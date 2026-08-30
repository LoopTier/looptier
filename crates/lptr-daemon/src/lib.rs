//! LoopTier service daemon.
//!
//! The daemon loads or creates the device identity at startup, starts the
//! local TCP listener, registers the DNS-SD advertisement, and handles IPC
//! requests over a Unix domain socket.

pub mod ipc_server;
pub mod router;

use lptr_identity::keystore::{
    DeviceIdentity, FileKeyStore, HostnameProvider, KeyStore, KeyStoreError, SystemHostname,
};
use lptr_ipc::{
    IpcError, SelfInfo, ServiceInfoResult, StatusDiscovery, StatusPeers, StatusPoint, StatusResult,
    StatusService, TransportErrorInfo, TransportErrorKind,
};
use lptr_transport::TransportError;
use lptr_trust::pairing::PairingManager;
use lptr_trust::store::{FailureCounter, TrustStore};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;

// Re-export KeyStoreError so the CLI can match on error variants.
pub use lptr_identity::keystore::KeyStoreError as IdentityError;

// Re-export TransportError so the CLI can render transport errors.
pub use lptr_transport::TransportError as TransportErr;

// Re-export the trust gate types so the CLI wires them.
pub use lptr_trust::{TrustKnownKeys, TrustXxGate};

/// Errors from the daemon startup path.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// A key store error.
    #[error("{0}")]
    KeyStore(#[from] KeyStoreError),

    /// A transport error.
    #[error("{0}")]
    Transport(#[from] TransportError),

    /// A trust store error.
    #[error("{0}")]
    Trust(#[from] lptr_trust::TrustError),

    /// The service lock is held by another instance.
    #[error("another service instance is running in this data directory")]
    LockHeld,

    /// An I/O error during startup.
    #[error("{context}: {source}")]
    Io {
        /// What the operation tried to do.
        context: String,
        /// The underlying I/O error.
        source: std::io::Error,
    },
}

/// The running daemon state.
///
/// The daemon holds the identity, the trust store, the pairing manager,
/// the session table, and the service-level state needed by IPC handlers.
pub struct Daemon {
    identity: DeviceIdentity,
    /// The shared trust store.
    trust_store: Arc<Mutex<TrustStore>>,
    /// The shared pairing manager.
    pairing_manager: Arc<Mutex<PairingManager>>,
    /// The shared failure counter.
    failure_counter: Arc<Mutex<FailureCounter>>,
    /// The session table for live secure-channel sessions.
    sessions: Arc<Mutex<lptr_secure::session::SessionTable>>,
    /// The time the service started.
    started_at: Instant,
    /// Whether discovery advertising is active.
    advertising: Arc<Mutex<bool>>,
}

impl Daemon {
    /// Start the daemon with the given data directory.
    ///
    /// This runs integrity checks, then loads or creates the device identity.
    pub fn start(data_dir: PathBuf) -> Result<Self, DaemonError> {
        Self::start_with_hostname(data_dir, &SystemHostname)
    }

    /// Start the daemon with an injected hostname provider (for tests).
    pub fn start_with_hostname(
        data_dir: PathBuf,
        hostname: &dyn HostnameProvider,
    ) -> Result<Self, DaemonError> {
        let store = FileKeyStore::new(data_dir.clone());

        // Check integrity before loading.
        store.check_integrity()?;

        let identity = store.load_or_create(hostname)?;

        let trust_store = Arc::new(Mutex::new(TrustStore::load(data_dir.clone())?));
        let failure_counter = Arc::new(Mutex::new(FailureCounter::load(data_dir)));
        let pairing_manager = Arc::new(Mutex::new(PairingManager::new(
            identity.device_id().clone(),
            Arc::clone(&trust_store),
            Arc::clone(&failure_counter),
        )));

        let sessions = Arc::new(Mutex::new(lptr_secure::session::SessionTable::new(
            identity.device_id().clone(),
        )));

        Ok(Self {
            identity,
            trust_store,
            pairing_manager,
            failure_counter,
            sessions,
            started_at: Instant::now(),
            advertising: Arc::new(Mutex::new(false)),
        })
    }

    /// Load an existing identity without creating one.
    ///
    /// Returns `Ok(None)` when no identity exists. Use this for read-only
    /// commands such as `point self`.
    pub fn load(data_dir: PathBuf) -> Result<Option<Self>, DaemonError> {
        let store = FileKeyStore::new(data_dir.clone());
        store.check_integrity()?;
        match store.load()? {
            Some(identity) => {
                let trust_store = Arc::new(Mutex::new(TrustStore::load(data_dir.clone())?));
                let failure_counter = Arc::new(Mutex::new(FailureCounter::load(data_dir)));
                let pairing_manager = Arc::new(Mutex::new(PairingManager::new(
                    identity.device_id().clone(),
                    Arc::clone(&trust_store),
                    Arc::clone(&failure_counter),
                )));
                let sessions = Arc::new(Mutex::new(lptr_secure::session::SessionTable::new(
                    identity.device_id().clone(),
                )));
                Ok(Some(Self {
                    identity,
                    trust_store,
                    pairing_manager,
                    failure_counter,
                    sessions,
                    started_at: Instant::now(),
                    advertising: Arc::new(Mutex::new(false)),
                }))
            }
            None => Ok(None),
        }
    }

    /// Return a reference to the device identity.
    pub fn identity(&self) -> &DeviceIdentity {
        &self.identity
    }

    /// Return the shared pairing manager.
    pub fn pairing_manager(&self) -> &Arc<Mutex<PairingManager>> {
        &self.pairing_manager
    }

    /// Return the shared trust store.
    pub fn trust_store(&self) -> &Arc<Mutex<TrustStore>> {
        &self.trust_store
    }

    /// Return the shared failure counter.
    pub fn failure_counter(&self) -> &Arc<Mutex<FailureCounter>> {
        &self.failure_counter
    }

    /// Return the shared session table.
    pub fn sessions(&self) -> &Arc<Mutex<lptr_secure::session::SessionTable>> {
        &self.sessions
    }

    /// Return the time the service started.
    pub fn started_at(&self) -> Instant {
        self.started_at
    }

    /// Return the advertising state handle.
    pub fn advertising(&self) -> &Arc<Mutex<bool>> {
        &self.advertising
    }

    /// Set the advertising state.
    pub fn set_advertising(&self, active: bool) {
        if let Ok(mut v) = self.advertising.lock() {
            *v = active;
        }
    }

    /// Return the set of paired Device IDs. When the set is non-empty, the
    /// discover filter hides paired Points from the unpaired list.
    pub fn paired_ids(&self) -> HashSet<String> {
        match self.trust_store.lock() {
            Ok(ts) => ts.paired_ids(),
            Err(_) => HashSet::new(),
        }
    }

    /// Build the self-info reply.
    pub fn self_info(&self) -> SelfInfo {
        SelfInfo {
            device_id: self.identity.device_id().full(),
            display_name: self.identity.display_name().to_string(),
            public_key: self.identity.public_key_base32(),
            can_control: platform_can_control(),
            can_be_controlled: platform_can_be_controlled(),
            capabilities: Vec::new(),
        }
    }

    /// Build the full status result.
    pub fn status_result(&self) -> StatusResult {
        let info = self.self_info();
        let uptime = self.started_at.elapsed().as_secs();
        let (paired, online) = self.peer_counts();
        let advertising = self.advertising.lock().map(|v| *v).unwrap_or(false);

        StatusResult {
            point: StatusPoint {
                id: info.device_id.clone(),
                short_id: self.identity.device_id().short(),
                name: info.display_name.clone(),
                can_control: info.can_control,
                can_be_controlled: info.can_be_controlled,
            },
            service: StatusService {
                state: "running".to_string(),
                version: env!("CARGO_PKG_VERSION").to_string(),
                uptime_seconds: uptime,
            },
            peers: StatusPeers { paired, online },
            discovery: StatusDiscovery { advertising },
        }
    }

    /// Build the service info result.
    pub fn service_info_result(&self) -> ServiceInfoResult {
        ServiceInfoResult {
            state: "running".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            uptime_seconds: self.started_at.elapsed().as_secs(),
        }
    }

    /// Count paired and online peers.
    fn peer_counts(&self) -> (usize, usize) {
        let paired = match self.trust_store.lock() {
            Ok(ts) => ts.peers().count(),
            Err(_) => 0,
        };
        let online = match self.sessions.lock() {
            Ok(st) => st.len(),
            Err(_) => 0,
        };
        (paired, online)
    }
}

/// Filter discovered peers by the paired-device set.
///
/// When the paired set is empty, all peers pass (no pairing filter active).
/// When the set is non-empty, only peers whose full Device ID is NOT in the
/// set pass. Paired Points leave the discover result.
pub fn filter_paired(device_id: &lptr_identity::DeviceId, paired: &HashSet<String>) -> bool {
    if paired.is_empty() {
        return true;
    }
    !paired.contains(&device_id.full())
}

/// Map a transport error to the serializable IPC representation.
pub fn transport_error_to_info(err: &TransportError) -> TransportErrorInfo {
    let (kind, detail) = match err {
        TransportError::DaemonUnavailable { detail } => {
            (TransportErrorKind::DaemonUnavailable, detail.clone())
        }
        TransportError::RegistrationFailed { detail } => {
            (TransportErrorKind::RegistrationFailed, detail.clone())
        }
        TransportError::BrowseFailed { detail } => {
            (TransportErrorKind::BrowseFailed, detail.clone())
        }
        TransportError::AllAddressesUnreachable => {
            (TransportErrorKind::AllAddressesUnreachable, String::new())
        }
        TransportError::BindFailed { port, source } => {
            return TransportErrorInfo {
                kind: TransportErrorKind::BindFailed,
                detail: source.to_string(),
                port: Some(*port),
            };
        }
        TransportError::Io { context, source } => {
            (TransportErrorKind::Io, format!("{context}: {source}"))
        }
        TransportError::UnknownNetwork { name } => {
            (TransportErrorKind::UnknownNetwork, name.clone())
        }
    };
    TransportErrorInfo {
        kind,
        detail,
        port: None,
    }
}

/// Map a trust error to an IPC error.
pub fn trust_error_to_ipc(err: lptr_trust::TrustError) -> IpcError {
    use lptr_trust::TrustError;
    match err {
        TrustError::AlreadyPending => {
            IpcError::simple(lptr_ipc::ERR_ALREADY_PENDING, "error-already-pending")
        }
        TrustError::AlreadyPaired => {
            IpcError::simple(lptr_ipc::ERR_ALREADY_PAIRED, "error-already-paired")
        }
        TrustError::CooldownActive { remaining_secs } => {
            let mut args = std::collections::BTreeMap::new();
            args.insert("remaining".to_string(), remaining_secs.to_string());
            IpcError::with_args(lptr_ipc::ERR_COOLDOWN_ACTIVE, "error-cooldown-active", args)
        }
        TrustError::RequestNotFound { id } => {
            let mut args = std::collections::BTreeMap::new();
            args.insert("id".to_string(), id);
            IpcError::with_args(
                lptr_ipc::ERR_REQUEST_NOT_FOUND,
                "error-request-not-found",
                args,
            )
        }
        TrustError::WrongState {
            id,
            state,
            expected,
        } => {
            let mut args = std::collections::BTreeMap::new();
            args.insert("id".to_string(), id);
            args.insert("state".to_string(), state);
            args.insert("expected".to_string(), expected);
            IpcError::with_args(lptr_ipc::ERR_WRONG_STATE, "error-wrong-state", args)
        }
        TrustError::WrongPick => IpcError::simple(lptr_ipc::ERR_WRONG_PICK, "error-wrong-pick"),
        TrustError::VerificationTimeout => IpcError::simple(
            lptr_ipc::ERR_VERIFICATION_TIMEOUT,
            "error-verification-timeout",
        ),
        TrustError::PeerBindingMismatch => IpcError::simple(
            lptr_ipc::ERR_PEER_BINDING_MISMATCH,
            "error-peer-binding-mismatch",
        ),
        other => IpcError::simple("internal_error", &format!("error-internal: {other}")),
    }
}

/// Format a Unix timestamp as a UTC date-time string.
///
/// Uses a simple division-based format (YYYY-MM-DD HH:MM UTC) without
/// pulling in chrono. Returns "never" for a zero timestamp.
pub fn format_unix_time(unix: u64) -> String {
    if unix == 0 {
        return "never".to_string();
    }
    let total_secs = unix;
    let secs_in_day: u64 = 86400;
    let mut days = total_secs / secs_in_day;
    let day_secs = total_secs % secs_in_day;
    let hours = day_secs / 3600;
    let minutes = (day_secs % 3600) / 60;

    days += 719_468;
    let era = days / 146_097;
    let doe = days - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {hours:02}:{minutes:02} UTC")
}

/// Whether this platform can control other devices.
fn platform_can_control() -> bool {
    true
}

/// Whether this platform can be controlled by other devices.
fn platform_can_be_controlled() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use lptr_identity::DeviceId;

    /// Paired IDs are excluded from the discover result; unpaired IDs pass.
    #[test]
    fn filter_paired_excludes_paired_ids() {
        let pk_paired = [1u8; 32];
        let pk_unpaired = [2u8; 32];
        let id_paired = DeviceId::from_public_key(&pk_paired);
        let id_unpaired = DeviceId::from_public_key(&pk_unpaired);

        let mut paired = HashSet::new();
        paired.insert(id_paired.full());

        assert!(
            !filter_paired(&id_paired, &paired),
            "paired ID must be excluded"
        );
        assert!(
            filter_paired(&id_unpaired, &paired),
            "unpaired ID must pass"
        );
    }

    /// An empty paired set passes all IDs.
    #[test]
    fn filter_paired_empty_set_passes_all() {
        let pk = [3u8; 32];
        let id = DeviceId::from_public_key(&pk);
        let empty: HashSet<String> = HashSet::new();

        assert!(
            filter_paired(&id, &empty),
            "empty paired set must pass all IDs"
        );
    }

    /// format_unix_time returns "never" for zero and a UTC date for nonzero.
    #[test]
    fn format_unix_time_values() {
        assert_eq!(format_unix_time(0), "never");
        let formatted = format_unix_time(1_704_067_200);
        assert!(
            formatted.contains("2024") && formatted.contains("UTC"),
            "must contain year and UTC: {formatted}"
        );
    }
}
