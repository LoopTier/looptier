//! LoopTier service daemon.
//!
//! The daemon loads or creates the device identity at startup, starts the
//! local TCP listener, registers the DNS-SD advertisement, and handles IPC
//! requests. The full daemon (Unix socket IPC server, signal handling) comes
//! with a later feature.

use lptr_identity::DeviceId;
use lptr_identity::device_id::MIN_PREFIX_LEN;
use lptr_identity::keystore::{
    DeviceIdentity, FileKeyStore, HostnameProvider, KeyStore, KeyStoreError, SystemHostname,
};
use lptr_ipc::{
    AccessRequestInfo, AccessRequestsList, DiscoverResult, DiscoveredPointInfo, IpcErrorKind,
    IpcReply, IpcRequest, PairEndedInfo, PairStatusInfo, PairedPointInfo, PointListResult,
    SelfInfo, TransportErrorInfo, TransportErrorKind,
};
use lptr_transport::TransportError;
use lptr_trust::pairing::{Direction, PairingManager};
use lptr_trust::store::{FailureCounter, TrustStore};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
}

/// The running daemon state. In the walking skeleton, the daemon holds the
/// identity and answers IPC requests in-process.
pub struct Daemon {
    identity: DeviceIdentity,
    /// The shared trust store.
    trust_store: Arc<Mutex<TrustStore>>,
    /// The shared pairing manager.
    pairing_manager: Arc<Mutex<PairingManager>>,
    /// The shared failure counter.
    failure_counter: Arc<Mutex<FailureCounter>>,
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

        Ok(Self {
            identity,
            trust_store,
            pairing_manager,
            failure_counter,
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
                Ok(Some(Self {
                    identity,
                    trust_store,
                    pairing_manager,
                    failure_counter,
                }))
            }
            None => Ok(None),
        }
    }

    /// Handle an IPC request and return a reply.
    pub fn handle(&self, request: &IpcRequest) -> IpcReply {
        match request {
            IpcRequest::GetSelf => IpcReply::SelfInfo(self.self_info()),
            IpcRequest::Discover { network } => self.handle_discover(network),
            IpcRequest::Ping { point } => self.handle_ping(point),
            IpcRequest::Paths { point } => self.handle_paths(point),
            IpcRequest::PairRequest { point: _ } => {
                // The full pair request flow requires async network I/O.
                // The real flow is driven by the CLI process via
                // `cmd_pair_request`. The in-process IPC path cannot
                // drive it.
                IpcReply::Error(
                    "the pair request flow runs through the CLI; use `lptr pair request`"
                        .to_string(),
                )
            }
            IpcRequest::PairStatus { id } => self.handle_pair_status(id.as_deref()),
            IpcRequest::PairCancel { id } => self.handle_pair_cancel(id),
            IpcRequest::AccessRequests => self.handle_access_requests(),
            IpcRequest::AccessAllow { id } => self.handle_access_allow(id),
            IpcRequest::AccessDeny { id } => self.handle_access_deny(id),
            IpcRequest::AccessPick { id, pick } => self.handle_access_pick(id, *pick),
            IpcRequest::PointList => self.handle_point_list(),
            IpcRequest::PointRemove { point } => self.handle_point_remove(point),
        }
    }

    /// Handle a discover request.
    ///
    /// This method blocks the calling thread for the browse window duration.
    /// The async wrapper belongs to a later feature.
    fn handle_discover(&self, network: &str) -> IpcReply {
        if network != "local" {
            return IpcReply::TransportError(transport_error_to_info(
                &TransportError::UnknownNetwork {
                    name: network.to_string(),
                },
            ));
        }

        let browse_duration = Duration::from_secs(lptr_transport::BROWSE_WINDOW_SECS);
        match lptr_transport::dnssd::browse_once(self.identity.device_id(), browse_duration) {
            Ok(points) => {
                let paired = self.paired_ids();
                let infos: Vec<DiscoveredPointInfo> = points
                    .into_iter()
                    .filter(|p| p.target_capable)
                    .filter(|p| filter_paired(&p.device_id, &paired))
                    .map(|p| {
                        let ordered = lptr_transport::local::order_addresses(&p.addrs);
                        DiscoveredPointInfo {
                            device_id: p.device_id.full(),
                            short_id: p.device_id.short(),
                            addrs: ordered.iter().map(|a| a.to_string()).collect(),
                            port: p.port,
                            target_capable: p.target_capable,
                        }
                    })
                    .collect();
                IpcReply::DiscoverResult(DiscoverResult { points: infos })
            }
            Err(e) => IpcReply::TransportError(transport_error_to_info(&e)),
        }
    }

    /// Handle a ping request.
    ///
    /// Validates the prefix argument. Returns an error when the target is not
    /// paired.
    fn handle_ping(&self, point: &str) -> IpcReply {
        if let Some(err_kind) = validate_point_prefix(point) {
            return IpcReply::IpcError(err_kind);
        }

        // Check if the target is paired.
        if let Ok(ts) = self.trust_store.lock() {
            let known: Vec<DeviceId> = ts.peers().map(|p| p.device_id.clone()).collect();
            if DeviceId::resolve_prefix(point, &known).is_ok() {
                // The peer is paired but no live session exists yet. The
                // full ping flow requires the session infrastructure.
                return IpcReply::Error(
                    "the peer is paired but no session is active yet".to_string(),
                );
            }
        }

        IpcReply::IpcError(IpcErrorKind::NotPaired)
    }

    /// Handle a paths request.
    fn handle_paths(&self, point: &str) -> IpcReply {
        if let Some(err_kind) = validate_point_prefix(point) {
            return IpcReply::IpcError(err_kind);
        }

        IpcReply::IpcError(IpcErrorKind::NotPaired)
    }

    /// Handle `pair status`.
    fn handle_pair_status(&self, id: Option<&str>) -> IpcReply {
        let mgr = match self.pairing_manager.lock() {
            Ok(g) => g,
            Err(_) => return IpcReply::Error("internal error".to_string()),
        };

        let req = match id {
            Some(rid) => mgr.find(rid),
            None => mgr.current_or_recent(),
        };

        match req {
            Some(r) => IpcReply::PairStatusResult(PairStatusInfo {
                id: r.id_hex(),
                peer_short_id: r.peer.short(),
                peer_name: r.claimed_name.clone(),
                state: r.state.to_string(),
                remaining_secs: r.remaining().as_secs(),
                direction: match r.direction {
                    Direction::Outbound => "outbound".to_string(),
                    Direction::Inbound => "inbound".to_string(),
                },
            }),
            None => IpcReply::IpcError(IpcErrorKind::RequestNotFound {
                id: id.unwrap_or("").to_string(),
            }),
        }
    }

    /// Handle `pair cancel`.
    fn handle_pair_cancel(&self, id: &str) -> IpcReply {
        let mut mgr = match self.pairing_manager.lock() {
            Ok(g) => g,
            Err(_) => return IpcReply::Error("internal error".to_string()),
        };

        match mgr.cancel(id) {
            Ok(_dir) => IpcReply::PairEnded(PairEndedInfo {
                id: id.to_string(),
                state: "cancelled".to_string(),
            }),
            Err(e) => trust_error_to_ipc(e),
        }
    }

    /// Handle `access requests`.
    fn handle_access_requests(&self) -> IpcReply {
        let mgr = match self.pairing_manager.lock() {
            Ok(g) => g,
            Err(_) => return IpcReply::Error("internal error".to_string()),
        };

        let requests: Vec<AccessRequestInfo> = mgr
            .inbound_requests()
            .iter()
            .map(|r| AccessRequestInfo {
                id: r.id_hex(),
                peer_short_id: r.peer.short(),
                peer_name: r.claimed_name.clone(),
                remaining_secs: r.remaining().as_secs(),
            })
            .collect();

        IpcReply::AccessRequestsList(AccessRequestsList { requests })
    }

    /// Handle `access allow`.
    ///
    /// The in-process IPC path cannot independently complete a pairing
    /// because it has no wire flow to send `verify_result`. The daemon
    /// IPC feature will drive the same wire flow as `run_responder`.
    /// Until then, this handler returns the walking-skeleton error.
    fn handle_access_allow(&self, _id: &str) -> IpcReply {
        IpcReply::Error(
            "access allow needs the daemon IPC socket to drive the wire flow".to_string(),
        )
    }

    /// Handle `access deny`.
    fn handle_access_deny(&self, id: &str) -> IpcReply {
        let mut mgr = match self.pairing_manager.lock() {
            Ok(g) => g,
            Err(_) => return IpcReply::Error("internal error".to_string()),
        };

        match mgr.deny(id) {
            Ok(()) => IpcReply::PairEnded(PairEndedInfo {
                id: id.to_string(),
                state: "denied".to_string(),
            }),
            Err(e) => trust_error_to_ipc(e),
        }
    }

    /// Handle `access pick`.
    ///
    /// The in-process IPC path cannot independently complete a pairing
    /// because it has no wire flow to send `verify_result`. The daemon
    /// IPC feature will drive the same wire flow as `run_responder`.
    /// Until then, this handler returns the walking-skeleton error.
    fn handle_access_pick(&self, _id: &str, _pick: usize) -> IpcReply {
        IpcReply::Error(
            "access pick needs the daemon IPC socket to drive the wire flow".to_string(),
        )
    }

    /// Handle `point list`.
    fn handle_point_list(&self) -> IpcReply {
        let ts = match self.trust_store.lock() {
            Ok(g) => g,
            Err(_) => return IpcReply::Error("internal error".to_string()),
        };

        let points: Vec<PairedPointInfo> = ts
            .peers()
            .map(|r| {
                let last_seen = format_unix_time(r.last_seen);
                PairedPointInfo {
                    short_id: r.device_id.short(),
                    name: r.display_name.clone(),
                    online: false, // Sessions are not tracked yet.
                    network: String::new(),
                    last_seen,
                }
            })
            .collect();

        IpcReply::PointListResult(PointListResult { points })
    }

    /// Handle `point remove`.
    fn handle_point_remove(&self, point: &str) -> IpcReply {
        if let Some(err_kind) = validate_point_prefix(point) {
            return IpcReply::IpcError(err_kind);
        }

        let mut ts = match self.trust_store.lock() {
            Ok(g) => g,
            Err(_) => return IpcReply::Error("internal error".to_string()),
        };

        let known: Vec<DeviceId> = ts.peers().map(|p| p.device_id.clone()).collect();
        match DeviceId::resolve_prefix(point, &known) {
            Ok(idx) => {
                let id = known[idx].clone();
                match ts.remove(&id) {
                    Ok(Some(_)) => IpcReply::PointRemoved,
                    Ok(None) => IpcReply::IpcError(IpcErrorKind::NotPaired),
                    Err(e) => trust_error_to_ipc(lptr_trust::TrustError::Io {
                        context: format!("{e}"),
                        source: std::io::Error::other(e.to_string()),
                    }),
                }
            }
            Err(_) => IpcReply::IpcError(IpcErrorKind::NotPaired),
        }
    }

    /// Return the set of paired Device IDs. When the set is non-empty, the
    /// discover filter hides paired Points from the unpaired list.
    fn paired_ids(&self) -> HashSet<String> {
        match self.trust_store.lock() {
            Ok(ts) => ts.paired_ids(),
            Err(_) => HashSet::new(),
        }
    }

    /// Build the self-info reply.
    fn self_info(&self) -> SelfInfo {
        SelfInfo {
            device_id: self.identity.device_id().full(),
            display_name: self.identity.display_name().to_string(),
            public_key: self.identity.public_key_base32(),
            can_control: platform_can_control(),
            can_be_controlled: platform_can_be_controlled(),
            capabilities: Vec::new(),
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
}

/// Filter discovered peers by the paired-device set.
///
/// When the paired set is empty, all peers pass (no pairing filter active).
/// When the set is non-empty, only peers whose full Device ID is NOT in the
/// set pass. Paired Points leave the discover result.
fn filter_paired(device_id: &DeviceId, paired: &HashSet<String>) -> bool {
    if paired.is_empty() {
        return true;
    }
    !paired.contains(&device_id.full())
}

/// Validate a point prefix argument.
///
/// Returns `None` on success, or `Some(IpcErrorKind)` with the structured
/// error. Checks empty, too short, too long, and non-base32 inputs.
fn validate_point_prefix(prefix: &str) -> Option<IpcErrorKind> {
    if prefix.is_empty() {
        return Some(IpcErrorKind::PrefixEmpty);
    }
    let char_count = prefix.chars().count();
    if char_count > lptr_identity::device_id::FULL_LEN {
        return Some(IpcErrorKind::PrefixTooLong {
            len: char_count,
            max: lptr_identity::device_id::FULL_LEN,
        });
    }
    if char_count < MIN_PREFIX_LEN {
        return Some(IpcErrorKind::PrefixTooShort {
            len: char_count,
            min: MIN_PREFIX_LEN,
        });
    }
    // Base32 alphabet: RFC 4648, characters a-z and 2-7 (case-insensitive).
    let valid_base32 = prefix
        .bytes()
        .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'2'..=b'7'));
    if !valid_base32 {
        return Some(IpcErrorKind::PrefixNotBase32);
    }
    None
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

/// Map a trust error to an IPC reply.
fn trust_error_to_ipc(err: lptr_trust::TrustError) -> IpcReply {
    use lptr_trust::TrustError;
    match err {
        TrustError::AlreadyPending => IpcReply::IpcError(IpcErrorKind::AlreadyPending),
        TrustError::AlreadyPaired => IpcReply::IpcError(IpcErrorKind::AlreadyPaired),
        TrustError::CooldownActive { remaining_secs } => {
            IpcReply::IpcError(IpcErrorKind::CooldownActive { remaining_secs })
        }
        TrustError::RequestNotFound { id } => {
            IpcReply::IpcError(IpcErrorKind::RequestNotFound { id })
        }
        TrustError::WrongState {
            id,
            state,
            expected,
        } => IpcReply::IpcError(IpcErrorKind::WrongState {
            id,
            state,
            expected,
        }),
        TrustError::WrongPick => IpcReply::IpcError(IpcErrorKind::WrongPick),
        TrustError::VerificationTimeout => IpcReply::IpcError(IpcErrorKind::VerificationTimeout),
        TrustError::PeerBindingMismatch => IpcReply::IpcError(IpcErrorKind::PeerBindingMismatch),
        other => IpcReply::Error(other.to_string()),
    }
}

/// Format a Unix timestamp as a UTC date-time string.
///
/// Uses a simple division-based format (YYYY-MM-DD HH:MM UTC) without
/// pulling in chrono. Returns "never" for a zero timestamp.
fn format_unix_time(unix: u64) -> String {
    if unix == 0 {
        return "never".to_string();
    }
    // Days from the Unix epoch to the timestamp.
    let total_secs = unix;
    let secs_in_day: u64 = 86400;
    let mut days = total_secs / secs_in_day;
    let day_secs = total_secs % secs_in_day;
    let hours = day_secs / 3600;
    let minutes = (day_secs % 3600) / 60;

    // Convert days since 1970-01-01 to (year, month, day) using a civil
    // calendar algorithm (Howard Hinnant).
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
        // 2024-01-01 00:00:00 UTC = 1704067200
        let formatted = format_unix_time(1_704_067_200);
        assert!(
            formatted.contains("2024") && formatted.contains("UTC"),
            "must contain year and UTC: {formatted}"
        );
    }
}
