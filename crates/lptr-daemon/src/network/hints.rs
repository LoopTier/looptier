//! Address hint store (`paths.json`).
//!
//! Per linked Device, per profile, the last working overlay address and
//! port with a timestamp. Hints are routing data, not trust data. They
//! never enter `trust.json`. The file is mode 0600.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// The on-disk schema for the hint store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HintFile {
    /// Schema version (must be 1).
    pub v: u32,
    /// Hints keyed by Device ID, then by profile ID.
    pub hints: HashMap<String, HashMap<String, AddressHint>>,
}

/// One address hint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AddressHint {
    /// The overlay address.
    pub address: String,
    /// The port.
    pub port: u16,
    /// The last successful use time (UTC Unix timestamp).
    pub last_success_utc: u64,
    /// The profile add timestamp (for rule 4: later-added first).
    #[serde(default)]
    pub profile_added_utc: u64,
}

/// The runtime hint store.
pub struct HintStore {
    path: PathBuf,
    data: HintFile,
}

impl HintStore {
    /// Load or create the hint store at `<data-dir>/paths.json`.
    pub fn load(data_dir: &Path) -> Self {
        let path = data_dir.join("paths.json");
        let data = if path.exists() {
            match std::fs::read_to_string(&path) {
                Ok(content) => serde_json::from_str(&content).unwrap_or_else(|_| HintFile {
                    v: 1,
                    hints: HashMap::new(),
                }),
                Err(_) => HintFile {
                    v: 1,
                    hints: HashMap::new(),
                },
            }
        } else {
            HintFile {
                v: 1,
                hints: HashMap::new(),
            }
        };
        Self { path, data }
    }

    /// Get the hint for a device on a network profile.
    pub fn get(&self, device_id: &str, profile_id: &str) -> Option<&AddressHint> {
        self.data
            .hints
            .get(device_id)
            .and_then(|m| m.get(profile_id))
    }

    /// Insert or update a hint.
    ///
    /// `profile_added_utc` is the timestamp from `FileProfile.added_utc`
    /// in the registry. The ordering puts later-added profiles first
    /// (spec rule 4), then the most recent working hint within the same
    /// add time.
    pub fn put(
        &mut self,
        device_id: &str,
        profile_id: &str,
        address: &str,
        port: u16,
        timestamp_utc: u64,
        profile_added_utc: u64,
    ) {
        let hint = AddressHint {
            address: address.to_string(),
            port,
            last_success_utc: timestamp_utc,
            profile_added_utc,
        };
        self.data
            .hints
            .entry(device_id.to_string())
            .or_default()
            .insert(profile_id.to_string(), hint);
    }

    /// Save the hint store to disk with mode 0600.
    pub fn save(&self) -> Result<(), std::io::Error> {
        let content = serde_json::to_string_pretty(&self.data)?;
        std::fs::write(&self.path, &content)?;
        // Set permissions to 0600.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o600);
            std::fs::set_permissions(&self.path, perms)?;
        }
        Ok(())
    }

    /// Return the Device ID that a hint of one profile names.
    ///
    /// The lookup runs the other way than [`HintStore::get`]. The
    /// caller holds an overlay address and a profile, and it needs the
    /// identity behind that address. A command over an overlay gets the
    /// address from the peer list, which carries no identity.
    ///
    /// The answer is `None` when no hint of that profile holds the
    /// address. The caller then treats the peer as a new Point.
    ///
    /// Two devices never share one address on one profile, because the
    /// overlay gives each node its own address. The scan therefore
    /// returns the first match.
    pub fn device_for_address(&self, profile_id: &str, address: &str) -> Option<&str> {
        self.data.hints.iter().find_map(|(device, profiles)| {
            let hint = profiles.get(profile_id)?;
            (hint.address == address).then_some(device.as_str())
        })
    }

    /// Return all hints for a device, ordered per the spec:
    /// later-added profile first, then the most recent working hint.
    pub fn hints_for_device(&self, device_id: &str) -> Vec<(&str, &AddressHint)> {
        match self.data.hints.get(device_id) {
            Some(map) => {
                let mut entries: Vec<(&str, &AddressHint)> =
                    map.iter().map(|(k, v)| (k.as_str(), v)).collect();
                entries.sort_by(|a, b| {
                    b.1.profile_added_utc
                        .cmp(&a.1.profile_added_utc)
                        .then_with(|| b.1.last_success_utc.cmp(&a.1.last_success_utc))
                });
                entries
            }
            None => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_missing_file_creates_empty() {
        let tmp = tempfile::TempDir::new().unwrap();
        let store = HintStore::load(tmp.path());
        assert!(store.data.hints.is_empty());
    }

    #[test]
    fn put_and_get() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut store = HintStore::load(tmp.path());
        store.put("device-abc", "tailscale", "100.64.0.1", 47100, 1000, 500);
        let hint = store.get("device-abc", "tailscale").unwrap();
        assert_eq!(hint.address, "100.64.0.1");
        assert_eq!(hint.port, 47100);
        assert_eq!(hint.last_success_utc, 1000);
        assert_eq!(hint.profile_added_utc, 500);
    }

    #[test]
    fn save_and_reload() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut store = HintStore::load(tmp.path());
        store.put("device-abc", "tailscale", "100.64.0.1", 47100, 1000, 500);
        store.save().unwrap();

        // Check file permissions on unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(tmp.path().join("paths.json")).unwrap();
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "paths.json must be mode 0600");
        }

        let store2 = HintStore::load(tmp.path());
        let hint = store2.get("device-abc", "tailscale").unwrap();
        assert_eq!(hint.address, "100.64.0.1");
        assert_eq!(hint.profile_added_utc, 500);
    }

    #[test]
    fn hints_for_device_ordered() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut store = HintStore::load(tmp.path());
        // tailscale added at t=100, easytier added at t=200.
        store.put("device-abc", "tailscale", "100.64.0.1", 47100, 1000, 100);
        store.put("device-abc", "easytier", "10.0.0.1", 47100, 2000, 200);
        let hints = store.hints_for_device("device-abc");
        assert_eq!(hints.len(), 2);
        // Later-added profile first (easytier added at 200 > tailscale 100).
        assert_eq!(hints[0].0, "easytier");
        assert_eq!(hints[1].0, "tailscale");
    }

    /// When profile-add order and first-success order diverge, the
    /// later-added profile ranks first regardless of success time.
    ///
    /// Falsification: sort by last_success_utc instead of
    /// profile_added_utc -> the first entry changes.
    #[test]
    fn diverging_add_and_success_order() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut store = HintStore::load(tmp.path());
        // Profile "alpha" added early (t=100) but succeeded late (t=5000).
        store.put("dev-1", "alpha", "10.0.0.1", 47100, 5000, 100);
        // Profile "beta" added late (t=900) but succeeded early (t=1000).
        store.put("dev-1", "beta", "10.0.0.2", 47100, 1000, 900);
        let hints = store.hints_for_device("dev-1");
        assert_eq!(hints.len(), 2);
        // beta ranks first: later-added (900 > 100) wins over alpha's
        // later success time (5000 > 1000).
        assert_eq!(hints[0].0, "beta");
        assert_eq!(hints[1].0, "alpha");
    }
}
