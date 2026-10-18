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

/// The mark of the next temporary file of a save.
///
/// Each save takes one value, so two saves of one process write two
/// files.
static TEMP_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Replace one file of the data folder with new content, mode 0600.
///
/// The write goes to a temporary file in the directory of `path`
/// first. The file takes the mode of the store at its creation. The
/// write flushes the bytes to the disk. It then renames the file over
/// `path`. A reader therefore sees the old file or the new file, and
/// never a part of one. A failed write leaves the old file and no
/// temporary file.
///
/// The rename needs the same directory, because a rename works inside
/// one file system alone.
pub(crate) fn replace_file(path: &Path, content: &[u8]) -> Result<(), std::io::Error> {
    let directory = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    // The counter keeps the name of one save to that save. Two saves
    // of one process therefore never share a file.
    let mark = TEMP_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let temp = directory.join(format!("{name}.{}.{mark}.tmp", std::process::id()));
    let result = write_temp(&temp, content).and_then(|()| {
        // The rename replaces the file in one step.
        std::fs::rename(&temp, path)
    });
    if result.is_err() {
        // The file keeps its old content, so the temporary file has
        // no reader.
        let _ = std::fs::remove_file(&temp);
    }
    result
}

/// Write the bytes of a store into one temporary file.
///
/// The file takes the mode of the store at its creation. No other
/// user therefore reads it between the two steps. The flush puts the
/// bytes on the disk before the rename.
fn write_temp(temp: &Path, content: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(temp)?;
    file.write_all(content)?;
    file.sync_all()?;
    // A file that the process made before keeps its own mode. The
    // call sets the mode of the store on every path.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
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
    ///
    /// The save takes the form of [`replace_file`]. It writes a
    /// temporary file in the directory of the store, flushes it, and
    /// renames it over the store. A reader of the store therefore sees
    /// the old file or the
    /// new file, and never a part of one.
    pub fn save(&self) -> Result<(), std::io::Error> {
        let content = serde_json::to_string_pretty(&self.data)?;
        replace_file(&self.path, content.as_bytes())
    }

    /// Drop every hint of one profile, for every Device.
    ///
    /// The answer names each Device that lost a hint, in no fixed
    /// order. A Device without another hint leaves the store.
    pub fn remove_profile(&mut self, profile_id: &str) -> Vec<String> {
        let mut changed = Vec::new();
        self.data.hints.retain(|device, profiles| {
            if profiles.remove(profile_id).is_some() {
                changed.push(device.clone());
            }
            !profiles.is_empty()
        });
        changed
    }

    /// Drop every hint of one Device.
    ///
    /// The answer is whether the Device held a hint.
    pub fn remove_device(&mut self, device_id: &str) -> bool {
        self.data.hints.remove(device_id).is_some()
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

    /// The number of Points of the concurrent save case.
    const PARTIAL_ENTRIES: usize = 400;

    /// The number of saves of the concurrent save case.
    const PARTIAL_SAVES: usize = 200;

    /// A save never shows a reader a part of the store.
    ///
    /// One thread saves the store again and again. The main thread
    /// loads the store at the same time. Every load finds the whole
    /// store, because the rename replaces the file in one step.
    ///
    /// A load of a broken file gives an empty store. A truncated file
    /// therefore shows up in the count of the entries.
    ///
    /// Falsification: write the content over the store file instead of
    /// the temporary file and the rename. A load then finds a part of
    /// the file, and the case goes RED.
    #[test]
    fn a_save_shows_no_part_of_the_store() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut store = HintStore::load(tmp.path());
        for index in 0..PARTIAL_ENTRIES {
            store.put(
                &format!("device-{index:040}"),
                "tailscale",
                "100.64.0.1",
                47100,
                1000,
                500,
            );
        }
        store.save().unwrap();

        let directory = tmp.path().to_path_buf();
        let writer = std::thread::spawn(move || {
            for round in 0..PARTIAL_SAVES {
                let first = format!("device-{:040}", 0);
                store.put(&first, "tailscale", "100.64.0.2", 47100, round as u64, 500);
                store.save().unwrap();
            }
        });

        let mut loads = 0usize;
        while !writer.is_finished() {
            let seen = HintStore::load(&directory);
            assert_eq!(
                seen.data.hints.len(),
                PARTIAL_ENTRIES,
                "a load beside a save must find the whole store"
            );
            loads += 1;
        }
        writer.join().unwrap();
        assert!(
            loads > 0,
            "the reader must load the store at least one time"
        );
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

    /// A store with two Devices and two profiles each.
    fn two_by_two(data_dir: &std::path::Path) -> HintStore {
        let mut store = HintStore::load(data_dir);
        store.put("device-a", "easytier-1", "198.51.100.1", 47100, 1000, 100);
        store.put("device-a", "easytier-2", "198.51.100.2", 47100, 1000, 200);
        store.put("device-b", "easytier-1", "198.51.100.3", 47100, 1000, 100);
        store.put("device-b", "easytier-2", "198.51.100.4", 47100, 1000, 200);
        store
    }

    /// The mode of the store file.
    #[cfg(unix)]
    fn store_mode(data_dir: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(data_dir.join("paths.json"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    /// The removal of one profile drops its hint of every Device. The
    /// other profile stays, and the saved file keeps mode 0600.
    ///
    /// Falsification: let `remove_profile` keep the entry of the second
    /// Device. The second assertion goes RED.
    #[test]
    fn remove_profile_drops_the_hints_of_one_profile() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut store = two_by_two(tmp.path());
        let mut changed = store.remove_profile("easytier-1");
        changed.sort();
        assert_eq!(changed, ["device-a", "device-b"]);
        store.save().unwrap();

        let store = HintStore::load(tmp.path());
        assert!(store.get("device-a", "easytier-1").is_none());
        assert!(store.get("device-b", "easytier-1").is_none());
        assert_eq!(
            store.get("device-a", "easytier-2").unwrap().address,
            "198.51.100.2"
        );
        assert_eq!(
            store.get("device-b", "easytier-2").unwrap().address,
            "198.51.100.4"
        );
        #[cfg(unix)]
        assert_eq!(store_mode(tmp.path()), 0o600);
    }

    /// A Device whose last hint goes leaves the store.
    ///
    /// Device A holds a hint of one profile, and Device B of two. The
    /// removal of the shared profile leaves no entry of A in the saved
    /// file. B keeps its entry with the other profile.
    ///
    /// Falsification: let `remove_profile` keep a Device with no hint.
    /// The saved file then holds an empty entry of A, and the key
    /// assertion goes RED.
    #[test]
    fn a_device_without_a_hint_leaves_the_store() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut store = HintStore::load(tmp.path());
        store.put("device-a", "easytier-1", "198.51.100.1", 47100, 1000, 100);
        store.put("device-b", "easytier-1", "198.51.100.3", 47100, 1000, 100);
        store.put("device-b", "easytier-2", "198.51.100.4", 47100, 1000, 200);
        let mut changed = store.remove_profile("easytier-1");
        changed.sort();
        assert_eq!(changed, ["device-a", "device-b"]);
        store.save().unwrap();

        let text = std::fs::read_to_string(tmp.path().join("paths.json")).unwrap();
        let saved: serde_json::Value = serde_json::from_str(&text).unwrap();
        let devices: Vec<&String> = saved["hints"]
            .as_object()
            .expect("the hints object")
            .keys()
            .collect();
        assert_eq!(devices, ["device-b"], "{text}");
    }

    /// The removal of one Device drops its hints of both profiles. The
    /// other Device keeps both, and the saved file keeps mode 0600.
    ///
    /// Falsification: let `remove_device` drop one profile of the
    /// Device alone. The first assertion goes RED.
    #[test]
    fn remove_device_drops_every_hint_of_a_device() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut store = two_by_two(tmp.path());
        assert!(store.remove_device("device-a"));
        assert!(
            !store.remove_device("device-a"),
            "a second removal finds nothing"
        );
        store.save().unwrap();

        let store = HintStore::load(tmp.path());
        assert!(store.hints_for_device("device-a").is_empty());
        assert_eq!(store.hints_for_device("device-b").len(), 2);
        #[cfg(unix)]
        assert_eq!(store_mode(tmp.path()), 0o600);
    }
}
