//! Network registry: merge built-in Local, file entries, and detected profiles.
//!
//! The registry file is `<data-dir>/networks.json`. This iteration reads it
//! and never writes it. An entry with an unknown type stays in the file and
//! renders with the state `unsupported`.

use super::{
    NetworkAdapter, NetworkDetail, NetworkProfile, NetworkState, NetworkType, PeerEntry,
    ProfileOrigin,
};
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
    let registry: RegistryFile =
        serde_json::from_str(&content).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(registry.profiles)
}

/// The runtime network registry.
///
/// Holds the merged set of profiles: built-in Local, file entries, and
/// detected runtime entries. Call [`Registry::refresh`] to update the
/// detected entries.
pub struct Registry {
    data_dir: PathBuf,
    /// The built-in Local profile (always present).
    local: NetworkProfile,
    /// Profiles loaded from the registry file.
    file_profiles: Vec<NetworkProfile>,
    /// The Tailscale adapter (if the platform supports it).
    tailscale_adapter: Option<Box<dyn NetworkAdapter>>,
    /// The EasyTier adapter.
    easytier_adapter: Option<Box<dyn NetworkAdapter>>,
    /// The last detected Tailscale profile.
    tailscale_profile: Option<NetworkProfile>,
    /// The last detected EasyTier profile.
    easytier_profile: Option<NetworkProfile>,
}

impl Registry {
    /// Create a new registry for the given data directory.
    ///
    /// Loads file entries and creates the built-in Local profile. Call
    /// [`refresh`](Self::refresh) to detect running daemons.
    pub fn new(
        data_dir: PathBuf,
        tailscale: Option<Box<dyn NetworkAdapter>>,
        easytier: Option<Box<dyn NetworkAdapter>>,
    ) -> Self {
        let file_profiles = read_registry_file(&data_dir)
            .unwrap_or_default()
            .into_iter()
            .map(|fp| {
                let state = match &fp.profile_type {
                    NetworkType::Local
                    | NetworkType::Tailscale
                    | NetworkType::Easytier => NetworkState::Stopped,
                    NetworkType::Unknown(_) => NetworkState::Unsupported,
                };
                NetworkProfile {
                    id: fp.id,
                    network_type: fp.profile_type,
                    display_name: fp.display_name,
                    origin: fp.origin,
                    state,
                    self_addr: None,
                }
            })
            .collect();

        let local = NetworkProfile {
            id: "local".to_string(),
            network_type: NetworkType::Local,
            display_name: "Local".to_string(),
            origin: ProfileOrigin::Builtin,
            state: NetworkState::Running,
            self_addr: None,
        };

        Self {
            data_dir,
            local,
            file_profiles,
            tailscale_adapter: tailscale,
            easytier_adapter: easytier,
            tailscale_profile: None,
            easytier_profile: None,
        }
    }

    /// Refresh the detected profiles by querying the adapters.
    pub async fn refresh(&mut self) {
        if let Some(adapter) = &self.tailscale_adapter {
            self.tailscale_profile = adapter.detect().await;
        }
        if let Some(adapter) = &self.easytier_adapter {
            self.easytier_profile = adapter.detect().await;
        }
        // Update the local address.
        self.local.self_addr = local_status::primary_ip();
    }

    /// Return all profiles in the registry.
    ///
    /// Order: Local first, then detected profiles, then file entries
    /// (unknown types last).
    pub fn profiles(&self) -> Vec<&NetworkProfile> {
        let mut result = vec![&self.local];
        if let Some(ref ts) = self.tailscale_profile {
            result.push(ts);
        }
        if let Some(ref et) = self.easytier_profile {
            result.push(et);
        }
        for fp in &self.file_profiles {
            // Skip file entries that overlap with built-in or detected.
            if fp.id == "local" || fp.id == "tailscale" || fp.id == "easytier" {
                continue;
            }
            result.push(fp);
        }
        result
    }

    /// Look up a profile by ID.
    pub fn get(&self, id: &str) -> Option<&NetworkProfile> {
        self.profiles().into_iter().find(|p| p.id == id)
    }

    /// Return the known profile IDs (for error messages).
    pub fn known_ids(&self) -> Vec<String> {
        self.profiles().iter().map(|p| p.id.clone()).collect()
    }

    /// Return the detail view for `network show`.
    pub async fn detail(&self, id: &str) -> Option<NetworkDetail> {
        match id {
            "local" => Some(NetworkDetail::Local(local_status::local_view())),
            "tailscale" => {
                if let Some(adapter) = &self.tailscale_adapter {
                    adapter.detail().await
                } else {
                    None
                }
            }
            "easytier" => {
                if let Some(adapter) = &self.easytier_adapter {
                    adapter.detail().await
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Return the overlay peers for `network peers`.
    pub async fn peers(&self, id: &str) -> Option<Vec<PeerEntry>> {
        match id {
            "tailscale" => {
                if let Some(adapter) = &self.tailscale_adapter {
                    Some(adapter.peers().await)
                } else {
                    None
                }
            }
            "easytier" => {
                if let Some(adapter) = &self.easytier_adapter {
                    Some(adapter.peers().await)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Return the data directory path.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_local_always_present() {
        let tmp = tempfile::TempDir::new().unwrap();
        let registry = Registry::new(tmp.path().to_path_buf(), None, None);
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
                id: "frobnet".to_string(),
                profile_type: NetworkType::Unknown("frobnet".to_string()),
                display_name: "FrobNet".to_string(),
                origin: ProfileOrigin::Configured,
            }],
        };
        let content = serde_json::to_string(&file).unwrap();
        std::fs::write(tmp.path().join("networks.json"), content).unwrap();

        let registry = Registry::new(tmp.path().to_path_buf(), None, None);
        let profiles = registry.profiles();
        assert_eq!(profiles.len(), 2); // local + frobnet
        assert_eq!(profiles[1].id, "frobnet");
        assert_eq!(profiles[1].state, NetworkState::Unsupported);
    }

    #[test]
    fn file_unchanged_after_read() {
        let tmp = tempfile::TempDir::new().unwrap();
        let file = RegistryFile {
            v: 1,
            profiles: vec![FileProfile {
                id: "frobnet".to_string(),
                profile_type: NetworkType::Unknown("frobnet".to_string()),
                display_name: "FrobNet".to_string(),
                origin: ProfileOrigin::Configured,
            }],
        };
        let content = serde_json::to_string_pretty(&file).unwrap();
        let path = tmp.path().join("networks.json");
        std::fs::write(&path, &content).unwrap();

        let _registry = Registry::new(tmp.path().to_path_buf(), None, None);
        let after = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content, after, "the file must not change after a read");
    }
}
