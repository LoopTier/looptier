//! LoopTier service daemon.
//!
//! The daemon loads or creates the device identity at startup, starts the
//! local TCP listener, registers the DNS-SD advertisement, and handles IPC
//! requests. The full daemon (Unix socket IPC server, signal handling) comes
//! with a later feature.

use lptr_identity::DeviceId;
use lptr_identity::keystore::{
    DeviceIdentity, FileKeyStore, HostnameProvider, KeyStore, KeyStoreError, SystemHostname,
};
use lptr_ipc::{
    DiscoverResult, DiscoveredPointInfo, IpcReply, IpcRequest, SelfInfo, TransportErrorInfo,
    TransportErrorKind,
};
use lptr_transport::TransportError;
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::Duration;

// Re-export KeyStoreError so the CLI can match on error variants.
pub use lptr_identity::keystore::KeyStoreError as IdentityError;

// Re-export TransportError so the CLI can render transport errors.
pub use lptr_transport::TransportError as TransportErr;

/// Errors from the daemon startup path.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// A key store error.
    #[error("{0}")]
    KeyStore(#[from] KeyStoreError),

    /// A transport error.
    #[error("{0}")]
    Transport(#[from] TransportError),
}

/// The running daemon state. In the walking skeleton, the daemon holds the
/// identity and answers IPC requests in-process.
pub struct Daemon {
    identity: DeviceIdentity,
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
        let store = FileKeyStore::new(data_dir);

        // Check integrity before loading.
        store.check_integrity()?;

        let identity = store.load_or_create(hostname)?;
        Ok(Self { identity })
    }

    /// Load an existing identity without creating one.
    ///
    /// Returns `Ok(None)` when no identity exists. Use this for read-only
    /// commands such as `point self`.
    pub fn load(data_dir: PathBuf) -> Result<Option<Self>, DaemonError> {
        let store = FileKeyStore::new(data_dir);
        store.check_integrity()?;
        match store.load()? {
            Some(identity) => Ok(Some(Self { identity })),
            None => Ok(None),
        }
    }

    /// Handle an IPC request and return a reply.
    pub fn handle(&self, request: &IpcRequest) -> IpcReply {
        match request {
            IpcRequest::GetSelf => IpcReply::SelfInfo(self.self_info()),
            IpcRequest::Discover { network } => self.handle_discover(network),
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
                // Apply the paired-device filter. Today the paired set is
                // empty, so all discovered points pass through. When pairing
                // is implemented, the set will contain the Device IDs of
                // paired peers, and only those peers will appear in results.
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

    /// Return the set of paired Device IDs. An empty set means "no pairing
    /// filter; show all discovered peers."
    ///
    /// This is a seam for the pairing feature. The current implementation
    /// always returns an empty set.
    fn paired_ids(&self) -> HashSet<String> {
        HashSet::new()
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
}

/// Filter discovered peers by the paired-device set.
///
/// When the paired set is empty, all peers pass (no pairing filter active).
/// When the set is non-empty, only peers whose full Device ID is in the set
/// pass.
fn filter_paired(device_id: &DeviceId, paired: &HashSet<String>) -> bool {
    if paired.is_empty() {
        return true;
    }
    paired.contains(&device_id.full())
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

/// Whether this platform can control other devices.
/// On macOS and Linux, this is always true.
fn platform_can_control() -> bool {
    true
}

/// Whether this platform can be controlled by other devices.
/// On macOS and Linux, this is always true.
fn platform_can_be_controlled() -> bool {
    true
}
