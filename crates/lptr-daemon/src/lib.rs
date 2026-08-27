//! LoopTier service daemon.
//!
//! This is a walking skeleton for the device identity feature. It loads or
//! creates the device identity at startup and handles the `get-self` IPC
//! request. The full daemon (IPC server, request routing, session management)
//! comes with a later feature.

use lptr_identity::keystore::{
    DeviceIdentity, FileKeyStore, HostnameProvider, KeyStore, KeyStoreError, SystemHostname,
};
use lptr_ipc::{IpcReply, IpcRequest, SelfInfo};
use std::path::PathBuf;

// Re-export KeyStoreError so the CLI can match on error variants.
pub use lptr_identity::keystore::KeyStoreError as IdentityError;

/// Errors from the daemon startup path.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// A key store error.
    #[error("{0}")]
    KeyStore(#[from] KeyStoreError),
}

/// The running daemon state. In the device-identity skeleton, the daemon holds
/// the identity and answers IPC requests in-process. The Unix socket transport
/// comes with a later feature.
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
