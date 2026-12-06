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
    /// Whether the profile runs an instance.
    ///
    /// `network down` clears the flag, and `network up` sets it. A
    /// file of an older Service holds no key, and the entry then reads
    /// as enabled.
    #[serde(default = "enabled_default")]
    pub enabled: bool,
    /// Configuration parameters (type-specific, no secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
    /// The creation timestamp (UTC Unix seconds).
    #[serde(default)]
    pub added_utc: u64,
}

/// The value of `enabled` for an entry without the key.
fn enabled_default() -> bool {
    true
}

/// The peer URLs of the params of an EasyTier profile.
///
/// A profile of this Service stores the list under `peers`. A file of
/// an older Service holds `peer`: one string, or an array with one
/// URL. Every form gives one list, in the order of the file.
pub fn peer_urls(params: &serde_json::Value) -> Vec<String> {
    let value = match params.get("peers") {
        Some(peers) => peers,
        None => match params.get("peer") {
            Some(peer) => peer,
            None => return Vec::new(),
        },
    };
    match value {
        serde_json::Value::String(url) => vec![url.clone()],
        serde_json::Value::Array(urls) => urls
            .iter()
            .filter_map(|url| url.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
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
///
/// The write takes the form of the hint store. It writes a temporary
/// file in the data directory with mode 0600 and flushes it. It then
/// renames the file over the registry file. A reader sees the old file
/// or the new file. A
/// failed write leaves the old file and no temporary file.
fn write_registry_file(data_dir: &Path, profiles: &[FileProfile]) -> Result<(), std::io::Error> {
    let file = RegistryFile {
        v: 1,
        profiles: profiles.to_vec(),
    };
    let content = serde_json::to_string_pretty(&file)?;
    super::hints::replace_file(&data_dir.join("networks.json"), content.as_bytes())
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
    /// One configured profile left the registry.
    ProfileRemoved {
        /// The profile ID.
        id: String,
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
    /// The cause of the `error` state of a profile without a running
    /// stack, keyed by profile ID. A new state clears it.
    causes: std::collections::HashMap<String, String>,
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
            causes: std::collections::HashMap::new(),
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
            enabled: true,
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

    /// Remove a profile by ID and save.
    ///
    /// The rollback of a failed join and `network remove` both use the
    /// call. The file takes the change before memory does. A failed
    /// write leaves memory unchanged. The sink gets the removal when
    /// the entry existed.
    pub fn remove_by_id(&mut self, id: &str) -> Result<(), std::io::Error> {
        let without: Vec<FileProfile> = self
            .file_profiles
            .iter()
            .filter(|fp| fp.id != id)
            .cloned()
            .collect();
        let existed = without.len() != self.file_profiles.len();
        write_registry_file(&self.data_dir, &without)?;
        self.file_profiles = without;
        self.runtime_states.remove(id);
        self.causes.remove(id);
        if existed {
            self.emit(RegistryEvent::ProfileRemoved { id: id.to_string() });
        }
        Ok(())
    }

    /// Set the enabled flag of a profile and save.
    ///
    /// The call changes the file alone. The caller sets the runtime
    /// state. An unknown ID changes nothing.
    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> Result<(), std::io::Error> {
        self.change_entry(id, |entry| entry.enabled = enabled)
    }

    /// Replace the params of a profile and save.
    ///
    /// An unknown ID changes nothing.
    pub fn update_params(
        &mut self,
        id: &str,
        params: Option<serde_json::Value>,
    ) -> Result<(), std::io::Error> {
        self.change_entry(id, |entry| entry.params = params)
    }

    /// Give a profile a new display name and save.
    ///
    /// A name that another profile holds, or the name of the Local
    /// profile, is a duplicate. An unknown ID changes nothing.
    pub fn rename(&mut self, id: &str, display_name: String) -> Result<(), RegistryError> {
        if display_name.eq_ignore_ascii_case("local")
            || self
                .file_profiles
                .iter()
                .any(|fp| fp.id != id && fp.display_name.eq_ignore_ascii_case(&display_name))
        {
            return Err(RegistryError::DuplicateName(display_name));
        }
        self.change_entry(id, |entry| entry.display_name = display_name)?;
        Ok(())
    }

    /// Change one entry of the file and save.
    ///
    /// The file takes the change before memory does. A failed write
    /// leaves memory unchanged.
    fn change_entry(
        &mut self,
        id: &str,
        change: impl FnOnce(&mut FileProfile),
    ) -> Result<(), std::io::Error> {
        let Some(index) = self.file_profiles.iter().position(|fp| fp.id == id) else {
            return Ok(());
        };
        let mut with_change = self.file_profiles.clone();
        change(&mut with_change[index]);
        write_registry_file(&self.data_dir, &with_change)?;
        self.file_profiles = with_change;
        Ok(())
    }

    /// Update the runtime state for a profile.
    ///
    /// The call clears the cause of an earlier `error` state.
    pub fn set_state(&mut self, id: &str, state: NetworkState, addr: Option<String>) {
        let word = state.to_string();
        self.causes.remove(id);
        self.runtime_states.insert(id.to_string(), (state, addr));
        self.emit(RegistryEvent::ProfileState {
            id: id.to_string(),
            state: word,
        });
    }

    /// Record the `error` state of a profile with its cause.
    ///
    /// A profile whose stack did not start keeps the cause here. The
    /// list and the show of the profile print it. The next state clears
    /// it.
    pub fn set_error(&mut self, id: &str, cause: String) {
        self.set_state(id, NetworkState::Error, None);
        self.causes.insert(id.to_string(), cause);
    }

    /// The cause of the `error` state of a profile, if the registry
    /// holds one.
    pub fn cause(&self, id: &str) -> Option<&str> {
        self.causes.get(id).map(String::as_str)
    }

    /// Return all profiles in the registry.
    ///
    /// Order: Local first, then configured profiles in add order. A
    /// profile without a runtime state reads `stopped` when its flag
    /// is off. It reads `unsupported` for an unknown type, and
    /// `joining` else. A build without the Tailcat feature does not know
    /// the Tailcat type, so such a profile reads `unsupported`.
    pub fn profiles(&self) -> Vec<NetworkProfile> {
        let mut result = vec![self.local.clone()];
        for fp in &self.file_profiles {
            let (state, addr) = self.runtime_states.get(&fp.id).cloned().unwrap_or_else(|| {
                let s = if !fp.enabled {
                    NetworkState::Stopped
                } else {
                    match &fp.profile_type {
                        NetworkType::Local | NetworkType::Tailscale | NetworkType::Easytier => {
                            NetworkState::Joining
                        }
                        NetworkType::Tailcat if cfg!(feature = "net-tailcat") => {
                            NetworkState::Joining
                        }
                        NetworkType::Tailcat | NetworkType::Unknown(_) => NetworkState::Unsupported,
                    }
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

    /// Whether the registry holds a profile of `network_type`.
    pub fn has_type(&self, network_type: &NetworkType) -> bool {
        self.file_profiles
            .iter()
            .any(|fp| fp.profile_type == *network_type)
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
                enabled: true,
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
                enabled: true,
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

    /// The registry file takes mode 0600 and lands by a rename.
    ///
    /// An add writes the file. The file then has the mode of the
    /// store, and no temporary file stays in the data directory.
    ///
    /// Falsification: write the file with `std::fs::write` in
    /// `write_registry_file`. The mode assertion then goes RED.
    #[test]
    fn the_registry_file_is_written_0600_by_rename() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut registry = Registry::new(tmp.path().to_path_buf());
        registry
            .add(
                "easytier-001".to_string(),
                NetworkType::Easytier,
                "n".to_string(),
                None,
            )
            .unwrap();
        let path = tmp.path().join("networks.json");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the registry file has the mode of the store");
        }
        let names: Vec<String> = std::fs::read_dir(tmp.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["networks.json"], "no temporary file stays");
    }

    /// An entry of an older file holds no `enabled` key and reads as
    /// enabled. The write adds the key.
    #[test]
    fn an_entry_without_enabled_reads_enabled() {
        let tmp = tempfile::TempDir::new().unwrap();
        let old = r#"{"v":1,"profiles":[{"id":"easytier-001","type":"easytier","display_name":"n","origin":"configured","params":{"network_id":"x","peer":"tcp://a:21010","address":"auto"},"added_utc":7}]}"#;
        std::fs::write(tmp.path().join("networks.json"), old).unwrap();

        let mut registry = Registry::new(tmp.path().to_path_buf());
        let entry = registry.file_profile("easytier-001").unwrap();
        assert!(entry.enabled, "an entry without the key is enabled");
        assert_eq!(registry.profiles()[1].state, NetworkState::Joining);

        registry.set_enabled("easytier-001", false).unwrap();
        assert_eq!(registry.profiles()[1].state, NetworkState::Stopped);
        let written = std::fs::read_to_string(tmp.path().join("networks.json")).unwrap();
        assert!(written.contains("\"enabled\": false"), "{written}");
        let reloaded = Registry::new(tmp.path().to_path_buf());
        assert!(!reloaded.file_profile("easytier-001").unwrap().enabled);
        assert_eq!(reloaded.profiles()[1].state, NetworkState::Stopped);
    }

    /// Each stored form gives one peer list in the order of the file.
    /// The forms are the old `peer` string, the old `peer` array, and
    /// the `peers` list.
    #[test]
    fn a_peer_string_and_a_peer_array_both_read() {
        let string = serde_json::json!({ "peer": "tcp://a:21010" });
        assert_eq!(peer_urls(&string), vec!["tcp://a:21010".to_string()]);
        let array = serde_json::json!({ "peer": ["tcp://a:21010", "tcp://b:21010"] });
        assert_eq!(
            peer_urls(&array),
            vec!["tcp://a:21010".to_string(), "tcp://b:21010".to_string()]
        );
        let list = serde_json::json!({ "peers": ["tcp://b:21010", "tcp://a:21010"] });
        assert_eq!(
            peer_urls(&list),
            vec!["tcp://b:21010".to_string(), "tcp://a:21010".to_string()]
        );
        assert!(peer_urls(&serde_json::json!({ "network_id": "x" })).is_empty());
    }

    /// A rename refuses the name of another profile and the Local
    /// name. The removal of an entry reaches the sink.
    #[test]
    fn rename_refuses_a_taken_name_and_removal_reaches_the_sink() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut registry = Registry::new(tmp.path().to_path_buf());
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = std::sync::Arc::clone(&events);
        registry.set_sink(RegistrySink::new(move |event| {
            if let RegistryEvent::ProfileRemoved { id } = event {
                seen.lock().unwrap().push(id);
            }
        }));
        for (id, name) in [("easytier-001", "n"), ("easytier-002", "taken")] {
            registry
                .add(
                    id.to_string(),
                    NetworkType::Easytier,
                    name.to_string(),
                    None,
                )
                .unwrap();
        }
        assert!(matches!(
            registry.rename("easytier-001", "Taken".to_string()),
            Err(RegistryError::DuplicateName(_))
        ));
        assert!(matches!(
            registry.rename("easytier-001", "Local".to_string()),
            Err(RegistryError::DuplicateName(_))
        ));
        registry.rename("easytier-001", "n".to_string()).unwrap();
        registry.rename("easytier-001", "m".to_string()).unwrap();
        assert_eq!(registry.find_by_name("m").unwrap().id, "easytier-001");

        registry.remove_by_id("easytier-002").unwrap();
        registry.remove_by_id("easytier-002").unwrap();
        assert_eq!(*events.lock().unwrap(), vec!["easytier-002".to_string()]);
    }

    /// An error with a cause keeps the cause until the next state. A
    /// removal drops it.
    #[test]
    fn an_error_cause_lasts_until_the_next_state() {
        let tmp = tempfile::TempDir::new().unwrap();
        let mut registry = Registry::new(tmp.path().to_path_buf());
        registry
            .add(
                "cat-01".to_string(),
                NetworkType::Tailcat,
                "c".to_string(),
                None,
            )
            .unwrap();
        registry.set_error("cat-01", "relay_map_failed".to_string());
        assert_eq!(registry.profiles()[1].state, NetworkState::Error);
        assert_eq!(registry.cause("cat-01"), Some("relay_map_failed"));
        registry.set_state("cat-01", NetworkState::Joining, None);
        assert_eq!(registry.cause("cat-01"), None, "a new state clears it");
        registry.set_error("cat-01", "relay_map_failed".to_string());
        registry.remove_by_id("cat-01").unwrap();
        assert_eq!(registry.cause("cat-01"), None, "a removal drops it");
    }

    /// A removal whose file write fails keeps the profile in memory.
    ///
    /// The data folder turns read-only after the add, so the write of
    /// the file fails. The removal answers the error. The profile, its
    /// state, and the file stay, and the sink gets no removal.
    ///
    /// Falsification: change memory before the write in
    /// `remove_by_id`. The profile then leaves the list, and the
    /// lookup assertion goes RED.
    #[cfg(unix)]
    #[test]
    fn a_failed_removal_write_keeps_the_profile_in_memory() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let mut registry = Registry::new(tmp.path().to_path_buf());
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = std::sync::Arc::clone(&events);
        registry.set_sink(RegistrySink::new(move |event| {
            if let RegistryEvent::ProfileRemoved { id } = event {
                seen.lock().unwrap().push(id);
            }
        }));
        registry
            .add(
                "easytier-001".to_string(),
                NetworkType::Easytier,
                "s".to_string(),
                None,
            )
            .unwrap();
        registry.set_state("easytier-001", NetworkState::Joined, None);
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
        let result = registry.remove_by_id("easytier-001");
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();

        assert!(result.is_err(), "the removal answers the write error");
        let profile = registry.find_by_name("s").expect("the profile stays");
        assert_eq!(profile.state, NetworkState::Joined, "the state stays");
        let written = std::fs::read_to_string(tmp.path().join("networks.json")).unwrap();
        assert!(written.contains("easytier-001"), "the file keeps it");
        assert!(events.lock().unwrap().is_empty(), "the sink got no removal");
    }
}
