//! Network registry: the built-in Local profile and configured overlay
//! profiles from `networks.json`.
//!
//! The registry file is `<data-dir>/networks.json`. `network add` writes
//! it. An entry with an unknown type stays in the file and renders with
//! the state `unsupported`.

use super::{NetworkProfile, NetworkState, NetworkType, ProfileOrigin, local_status};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The on-disk schema for the network registry file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryFile {
    /// Schema version (must be 1).
    pub v: u32,
    /// The profile entries.
    pub profiles: Vec<FileProfile>,
}

/// One profile entry in the registry file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileProfile {
    /// The stable profile identifier.
    pub id: String,
    /// The network type name.
    #[serde(rename = "type")]
    pub profile_type: NetworkType,
    /// A display name for the profile.
    pub display_name: String,
    /// The origin of the entry.
    pub origin: ProfileOrigin,
    /// Configuration parameters (type-specific, no secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
    /// The creation timestamp (UTC Unix seconds).
    #[serde(default)]
    pub added_utc: u64,
}

/// Read the registry file from the data directory.
///
/// Returns an empty list when the file does not exist. Returns an error
/// only on a read or parse failure.
pub fn read_registry_file(data_dir: &Path) -> Result<Vec<FileProfile>, std::io::Error> {
    let path = data_dir.join("networks.json");
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = std::fs::read_to_string(&path)?;
    let registry: RegistryFile = serde_json::from_str(&content)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(registry.profiles)
}

/// Write the registry file to the data directory.
fn write_registry_file(data_dir: &Path, profiles: &[FileProfile]) -> Result<(), std::io::Error> {
    let file = RegistryFile {
        v: 1,
        profiles: profiles.to_vec(),
    };
    let content = serde_json::to_string_pretty(&file)?;
    std::fs::write(data_dir.join("networks.json"), content)
}

/// One change of the runtime state of the registry.
#[derive(Debug, Clone)]
pub enum RegistryEvent {
    /// The Local profile took a new reading of the host interfaces.
    LocalRefreshed(local_status::LocalProbe),
    /// One configured profile took a new runtime state.
    ProfileState {
        /// The profile ID.
        id: String,
        /// The state word of the profile.
        state: String,
    },
}

/// The receiver of the runtime changes of the registry.
///
/// The registry calls it once per change, while the caller holds the
/// lock of the registry. The call must not block and must not take the
/// lock of the registry.
#[derive(Clone)]
pub struct RegistrySink(std::sync::Arc<dyn Fn(RegistryEvent) + Send + Sync>);

impl RegistrySink {
    /// Wrap one change receiver.
    pub fn new(sink: impl Fn(RegistryEvent) + Send + Sync + 'static) -> Self {
        Self(std::sync::Arc::new(sink))
    }
}

/// The runtime network registry.
///
/// Holds the merged set of profiles: built-in Local and file entries.
pub struct Registry {
    data_dir: PathBuf,
    /// The built-in Local profile (always present).
    local: NetworkProfile,
    /// Profiles loaded from the registry file.
    file_profiles: Vec<FileProfile>,
    /// Runtime states for configured profiles, keyed by profile ID.
    runtime_states: std::collections::HashMap<String, (NetworkState, Option<String>)>,
    /// The receiver of the runtime changes, when one is set.
    sink: Option<RegistrySink>,
}

impl Registry {
    /// Create a new registry for the given data directory.
    ///
    /// Loads file entries and creates the built-in Local profile.
    pub fn new(data_dir: PathBuf) -> Self {
        let file_profiles = read_registry_file(&data_dir).unwrap_or_default();

        let local = NetworkProfile {
            id: "local".to_string(),
            network_type: NetworkType::Local,
            display_name: "Local".to_string(),
            origin: ProfileOrigin::Builtin,
            state: NetworkState::NoInterface,
            self_addr: None,
        };

        Self {
            data_dir,
            local,
            file_profiles,
            runtime_states: std::collections::HashMap::new(),
            sink: None,
        }
    }

    /// Set the receiver of the runtime changes.
    ///
    /// The registry calls the sink under its own lock, in the order of
    /// the changes. A reading of the host interfaces and a state of a
    /// profile each give one call.
    pub fn set_sink(&mut self, sink: RegistrySink) {
        self.sink = Some(sink);
    }

    /// Give one change to the sink, when one is set.
    fn emit(&self, event: RegistryEvent) {
        if let Some(sink) = &self.sink {
            (sink.0)(event);
        }
    }

    /// Refresh the Local profile state and address from one probe
    /// reading.
    ///
    /// The caller reads the host state with `local_status::probe_local`.
    /// That probe blocks, so an async caller runs it on a blocking
    /// thread and takes the registry lock only for this update. The
    /// same reading also builds the `network local` view, so both
    /// consumers report the same interface.
    ///
    /// The sink gets the reading, also when the state stays the same.
    pub fn refresh_local(&mut self, probe: &local_status::LocalProbe) {
        self.local.state = if probe.primary_ip.is_some() {
            match probe.interface.0.as_deref() {
                Some("Wi-Fi") => NetworkState::Wifi,
                Some("Ethernet") => NetworkState::Ethernet,
                _ => NetworkState::NoPointNearby,
            }
        } else {
            NetworkState::NoInterface
        };
        self.local.self_addr = probe.primary_ip.clone();
        self.emit(RegistryEvent::LocalRefreshed(probe.clone()));
    }

    /// Add a new profile to the registry and save.
    ///
    /// Returns an error when a profile with the same display name exists.
    pub fn add(
        &mut self,
        id: String,
        network_type: NetworkType,
        display_name: String,
        params: Option<serde_json::Value>,
    ) -> Result<(), RegistryError> {
        // Reject duplicate name or ID.
        if self
            .file_profiles
            .iter()
            .any(|fp| fp.display_name == display_name)
        {
            return Err(RegistryError::DuplicateName(display_name));
        }
        if display_name.eq_ignore_ascii_case("local") {
            return Err(RegistryError::DuplicateName(display_name));
        }
        if self.file_profiles.iter().any(|fp| fp.id == id) {
            return Err(RegistryError::DuplicateName(id));
        }

        let added_utc = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let entry = FileProfile {
            id,
            profile_type: network_type,
            display_name,
            origin: ProfileOrigin::Configured,
            params,
            added_utc,
        };
        // Persist before mutating memory. On write failure, memory
        // stays unchanged.
        let mut with_new = self.file_profiles.clone();
        with_new.push(entry.clone());
        write_registry_file(&self.data_dir, &with_new)?;
        self.file_profiles.push(entry);
        Ok(())
    }

    /// Remove a profile by ID (for rollback on join failure).
    pub fn remove_by_id(&mut self, id: &str) -> Result<(), std::io::Error> {
        self.file_profiles.retain(|fp| fp.id != id);
        self.runtime_states.remove(id);
        write_registry_file(&self.data_dir, &self.file_profiles)
    }

    /// Update the runtime state for a profile.
    pub fn set_state(&mut self, id: &str, state: NetworkState, addr: Option<String>) {
        let word = state.to_string();
        self.runtime_states.insert(id.to_string(), (state, addr));
        self.emit(RegistryEvent::ProfileState {
            id: id.to_string(),
            state: word,
        });
    }

    /// Return all profiles in the registry.
    ///
    /// Order: Local first, then configured profiles in add order.
    pub fn profiles(&self) -> Vec<NetworkProfile> {
        let mut result = vec![self.local.clone()];
        for fp in &self.file_profiles {
            let (state, addr) = self.runtime_states.get(&fp.id).cloned().unwrap_or_else(|| {
                let s = match &fp.profile_type {
                    NetworkType::Local | NetworkType::Tailscale | NetworkType::Easytier => {
                        NetworkState::Joining
                    }
                    NetworkType::Unknown(_) => NetworkState::Unsupported,
                };
                (s, None)
            });
            result.push(NetworkProfile {
                id: fp.id.clone(),
                network_type: fp.profile_type.clone(),
                display_name: fp.display_name.clone(),
                origin: fp.origin.clone(),
                state,
                self_addr: addr,
            });
        }
        result
    }

    /// Look up a profile by name (display name, case-insensitive).
    pub fn find_by_name(&self, name: &str) -> Option<NetworkProfile> {
        self.profiles()
            .into_iter()
            .find(|p| p.display_name.eq_ignore_ascii_case(name) || p.id == name)
    }

    /// Return the known profile names (for error messages).
    pub fn known_names(&self) -> Vec<String> {
        self.profiles()
            .iter()
            .map(|p| p.display_name.clone())
            .collect()
    }

    /// Return the file profile entry by ID.
    pub fn file_profile(&self, id: &str) -> Option<&FileProfile> {
        self.file_profiles.iter().find(|fp| fp.id == id)
    }

    /// Return the data directory path.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
}

/// Errors from the registry.
#[derive(Debug)]
pub enum RegistryError {
    /// A profile with this display name already exists.
    DuplicateName(String),
    /// An I/O error during save.
    Io(std::io::Error),
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateName(name) => {
                write!(f, "a profile named \"{name}\" already exists")
            }
            Self::Io(e) => write!(f, "registry I/O: {e}"),
        }
    }
}

impl std::error::Error for RegistryError {}

impl From<std::io::Error> for RegistryError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_local_always_present() {
        let tmp = tempfile::TempDir::new().unwrap();
        let registry = Registry::new(tmp.path().to_path_buf());
        let profiles = registry.profiles();
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].id, "local");
        assert_eq!(profiles[0].network_type, NetworkType::Local);
    }

    #[test]
    fn unknown_type_from_file_shows_unsupported() {
        let tmp = tempfile::TempDir::new().unwrap();
        let file = RegistryFile {
            v: 1,
            profiles: vec![FileProfile {
                id: "frobnet-001".to_string(),
                profile_type: NetworkType::Unknown("frobnet".to_string()),
                display_name: "FrobNet".to_string(),
                origin: ProfileOrigin::Configured,
                params: None,
                added_utc: 0,
            }],
        };
        let content = serde_json::to_string(&file).unwrap();
        std::fs::write(tmp.path().join("networks.json"), content).unwrap();

        let registry = Registry::new(tmp.path().to_path_buf());
        let profiles = registry.profiles();
        assert_eq!(profiles.len(), 2); // local + frobnet
        assert_eq!(profiles[1].id, "frobnet-001");
        assert_eq!(profiles[1].state, NetworkState::Unsupported);
    }

    #[test]
    fn file_unchanged_after_read() {
        let tmp = tempfile::TempDir::new().unwrap();
        let file = RegistryFile {
            v: 1,
            profiles: vec![FileProfile {
                id: "frobnet-001".to_string(),
                profile_type: NetworkType::Unknown("frobnet".to_string()),
                display_name: "FrobNet".to_string(),
                origin: ProfileOrigin::Configured,
                params: None,
                added_utc: 0,
            }],
        };
        let content = serde_json::to_string_pretty(&file).unwrap();
        let path = tmp.path().join("networks.json");
        std::fs::write(&path, &content).unwrap();

        let _registry = Registry::new(tmp.path().to_path_buf());
        let after = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content, after, "the file must not change after a read");
    }

    #[test]
    fn add_and_find() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut registry = Registry::new(tmp.path().to_path_buf());
        registry
            .add(
                "ts-001".to_string(),
                NetworkType::Tailscale,
                "My Tailnet".to_string(),
                None,
            )
            .unwrap();
        let profiles = registry.profiles();
        assert_eq!(profiles.len(), 2);
        let found = registry.find_by_name("My Tailnet");
        assert!(found.is_some());
        assert_eq!(found.unwrap().id, "ts-001");
    }

    #[test]
    fn duplicate_name_rejected() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut registry = Registry::new(tmp.path().to_path_buf());
        registry
            .add(
                "ts-001".to_string(),
                NetworkType::Tailscale,
                "MyNet".to_string(),
                None,
            )
            .unwrap();
        let err = registry.add(
            "ts-002".to_string(),
            NetworkType::Tailscale,
            "MyNet".to_string(),
            None,
        );
        assert!(err.is_err());
    }

    #[test]
    fn remove_by_id_rollback() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut registry = Registry::new(tmp.path().to_path_buf());
        registry
            .add(
                "ts-001".to_string(),
                NetworkType::Tailscale,
                "MyNet".to_string(),
                None,
            )
            .unwrap();
        assert_eq!(registry.profiles().len(), 2);
        registry.remove_by_id("ts-001").unwrap();
        assert_eq!(registry.profiles().len(), 1);
        // Reload from disk to confirm.
        let registry2 = Registry::new(tmp.path().to_path_buf());
        assert_eq!(registry2.profiles().len(), 1);
    }
}
