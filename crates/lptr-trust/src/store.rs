//! On-disk trust store and pairing state persistence.
//!
//! `trust.json` holds the paired peer records. `pairing-state.json` holds the
//! failure counter and cooldown deadline. Both files use atomic writes (temp +
//! rename) and 0600 permissions.

use crate::TrustError;
use lptr_identity::DeviceId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Expected Unix permission mode for trust files.
const FILE_MODE: u32 = 0o600;

/// Trust store file name.
const TRUST_FILE: &str = "trust.json";

/// Pairing state file name.
const PAIRING_STATE_FILE: &str = "pairing-state.json";

/// Maximum cooldown in seconds (60 minutes).
const MAX_COOLDOWN_SECS: u64 = 3600;

/// Initial cooldown in seconds (1 minute).
const INITIAL_COOLDOWN_SECS: u64 = 60;

/// Number of consecutive failures before the first cooldown starts.
const COOLDOWN_THRESHOLD: u32 = 3;

// ---------------------------------------------------------------------------
// Trust store on-disk schema
// ---------------------------------------------------------------------------

/// On-disk trust store.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct TrustFile {
    schema_version: u32,
    peers: Vec<PeerRecordFile>,
}

/// One peer record on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PeerRecordFile {
    device_id: String,
    public_key: String,
    display_name: String,
    paired_at: u64,
    last_seen: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    control_grant: Option<ControlGrantFile>,
}

/// A control grant on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ControlGrantFile {
    controller_id: String,
    granted_at: u64,
}

// ---------------------------------------------------------------------------
// In-memory trust store
// ---------------------------------------------------------------------------

/// A paired peer record.
#[derive(Debug, Clone)]
pub struct PeerRecord {
    /// The peer's Device ID.
    pub device_id: DeviceId,
    /// The peer's X25519 static public key.
    pub public_key: [u8; 32],
    /// The peer's display name (sanitized).
    pub display_name: String,
    /// When the pairing completed (Unix timestamp).
    pub paired_at: u64,
    /// When the peer was last seen (Unix timestamp).
    pub last_seen: u64,
    /// The control grant, if this device is the controlled end.
    pub control_grant: Option<ControlGrant>,
}

/// The target's local authorization record.
#[derive(Debug, Clone)]
pub struct ControlGrant {
    /// The controller's Device ID.
    pub controller_id: DeviceId,
    /// When the grant was created (Unix timestamp).
    pub granted_at: u64,
}

/// The in-memory trust store.
pub struct TrustStore {
    /// Paired peers indexed by Device ID.
    peers: HashMap<DeviceId, PeerRecord>,
    /// Path to the data directory.
    data_dir: PathBuf,
}

impl TrustStore {
    /// Load or create the trust store from the given data directory.
    pub fn load(data_dir: PathBuf) -> Result<Self, TrustError> {
        let path = data_dir.join(TRUST_FILE);
        let peers = if path.exists() {
            #[cfg(unix)]
            check_file_permissions(&path)?;
            let content = fs::read_to_string(&path).map_err(|e| TrustError::Io {
                context: format!("read {}", path.display()),
                source: e,
            })?;
            let file: TrustFile =
                serde_json::from_str(&content).map_err(|e| TrustError::Corrupt {
                    detail: format!("{}: {e}", path.display()),
                })?;
            if file.schema_version != 1 {
                return Err(TrustError::Corrupt {
                    detail: format!("unsupported schema version {}", file.schema_version),
                });
            }
            let mut map = HashMap::new();
            for rec in file.peers {
                let id = DeviceId::parse(&rec.device_id).map_err(|e| TrustError::Corrupt {
                    detail: format!("bad device ID: {e}"),
                })?;
                let pk = hex_to_key(&rec.public_key).map_err(|e| TrustError::Corrupt {
                    detail: format!("bad public key: {e}"),
                })?;
                let grant = match rec.control_grant {
                    Some(g) => {
                        let cid =
                            DeviceId::parse(&g.controller_id).map_err(|e| TrustError::Corrupt {
                                detail: format!("bad controller ID: {e}"),
                            })?;
                        Some(ControlGrant {
                            controller_id: cid,
                            granted_at: g.granted_at,
                        })
                    }
                    None => None,
                };
                map.insert(
                    id.clone(),
                    PeerRecord {
                        device_id: id,
                        public_key: pk,
                        display_name: rec.display_name,
                        paired_at: rec.paired_at,
                        last_seen: rec.last_seen,
                        control_grant: grant,
                    },
                );
            }
            map
        } else {
            HashMap::new()
        };
        Ok(Self { peers, data_dir })
    }

    /// Save the trust store to disk with an atomic write.
    pub fn save(&self) -> Result<(), TrustError> {
        let records: Vec<PeerRecordFile> = self
            .peers
            .values()
            .map(|r| PeerRecordFile {
                device_id: r.device_id.full(),
                public_key: key_to_hex(&r.public_key),
                display_name: r.display_name.clone(),
                paired_at: r.paired_at,
                last_seen: r.last_seen,
                control_grant: r.control_grant.as_ref().map(|g| ControlGrantFile {
                    controller_id: g.controller_id.full(),
                    granted_at: g.granted_at,
                }),
            })
            .collect();
        let file = TrustFile {
            schema_version: 1,
            peers: records,
        };
        let content = serde_json::to_string_pretty(&file).map_err(|e| TrustError::Io {
            context: "serialize trust store".to_string(),
            source: std::io::Error::other(e),
        })?;
        let path = self.data_dir.join(TRUST_FILE);
        atomic_write(&content, &path, &self.data_dir)
    }

    /// Look up a peer by Device ID.
    pub fn get(&self, id: &DeviceId) -> Option<&PeerRecord> {
        self.peers.get(id)
    }

    /// Insert or update a peer record and save to disk.
    ///
    /// The record is inserted into a clone of the map first. The disk
    /// write runs against the clone. On success, the in-memory map is
    /// replaced. On failure, memory and disk stay consistent.
    pub fn insert(&mut self, record: PeerRecord) -> Result<(), TrustError> {
        let id = record.device_id.clone();
        let mut trial = self.peers.clone();
        trial.insert(id, record);
        let old = std::mem::replace(&mut self.peers, trial);
        if let Err(e) = self.save() {
            self.peers = old;
            return Err(e);
        }
        Ok(())
    }

    /// Remove a peer and save to disk.
    ///
    /// The peer is removed from a clone of the map first. On save
    /// failure, the in-memory map rolls back so memory and disk stay
    /// consistent.
    pub fn remove(&mut self, id: &DeviceId) -> Result<Option<PeerRecord>, TrustError> {
        let mut trial = self.peers.clone();
        let removed = trial.remove(id);
        if removed.is_some() {
            let old = std::mem::replace(&mut self.peers, trial);
            if let Err(e) = self.save() {
                self.peers = old;
                return Err(e);
            }
        }
        Ok(removed)
    }

    /// Return the set of paired Device IDs (as full strings).
    pub fn paired_ids(&self) -> std::collections::HashSet<String> {
        self.peers.keys().map(|id| id.full()).collect()
    }

    /// Return all peer records.
    pub fn peers(&self) -> impl Iterator<Item = &PeerRecord> {
        self.peers.values()
    }

    /// Return the number of paired peers.
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// Return `true` when no peers are paired.
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }

    /// Update the last-seen time for a peer.
    pub fn touch(&mut self, id: &DeviceId) {
        if let Some(rec) = self.peers.get_mut(id) {
            rec.last_seen = now_unix();
        }
    }
}

impl std::fmt::Debug for TrustStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustStore")
            .field("peer_count", &self.peers.len())
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Failure counter and cooldown persistence
// ---------------------------------------------------------------------------

/// On-disk pairing state (failure counter and cooldown deadline).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PairingStateFile {
    consecutive_failures: u32,
    /// Cooldown deadline as a Unix timestamp in seconds. Zero means no
    /// cooldown.
    cooldown_until_unix: u64,
}

/// The global failure counter with escalating cooldown.
pub struct FailureCounter {
    /// The number of consecutive verification failures.
    pub consecutive: u32,
    /// The cooldown deadline. `None` means no cooldown is active.
    pub cooldown_until: Option<SystemTime>,
    /// Path to the data directory.
    data_dir: PathBuf,
}

impl FailureCounter {
    /// Load the failure counter from disk. A missing or corrupt file
    /// starts at zero with a log message.
    pub fn load(data_dir: PathBuf) -> Self {
        let path = data_dir.join(PAIRING_STATE_FILE);
        if !path.exists() {
            return Self {
                consecutive: 0,
                cooldown_until: None,
                data_dir,
            };
        }

        let content = match fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("failed to read pairing state file, starting fresh: {e}");
                return Self {
                    consecutive: 0,
                    cooldown_until: None,
                    data_dir,
                };
            }
        };

        let state: PairingStateFile = match serde_json::from_str(&content) {
            Ok(s) => s,
            Err(e) => {
                // A corrupt cooldown file must not clear the cooldown.
                // Set consecutive to the threshold and cooldown to the
                // cap, then replace the file.
                tracing::warn!("corrupt pairing state file, failing closed: {e}");
                let recovered = Self {
                    consecutive: COOLDOWN_THRESHOLD,
                    cooldown_until: Some(
                        SystemTime::now() + Duration::from_secs(MAX_COOLDOWN_SECS),
                    ),
                    data_dir,
                };
                let _ = recovered.save();
                return recovered;
            }
        };

        let cooldown_until = if state.cooldown_until_unix > 0 {
            let deadline = UNIX_EPOCH + Duration::from_secs(state.cooldown_until_unix);
            // Clamp a future deadline from a clock change to the cap.
            let now = SystemTime::now();
            let max_deadline = now + Duration::from_secs(MAX_COOLDOWN_SECS);
            if deadline > max_deadline {
                Some(max_deadline)
            } else {
                Some(deadline)
            }
        } else {
            None
        };

        Self {
            consecutive: state.consecutive_failures,
            cooldown_until,
            data_dir,
        }
    }

    /// Record a verification failure and save to disk.
    pub fn record_failure(&mut self) -> Result<(), TrustError> {
        self.consecutive += 1;
        if self.consecutive >= COOLDOWN_THRESHOLD {
            let exponent = self.consecutive - COOLDOWN_THRESHOLD;
            let secs = INITIAL_COOLDOWN_SECS
                .saturating_mul(1u64.checked_shl(exponent).unwrap_or(u64::MAX));
            let capped = secs.min(MAX_COOLDOWN_SECS);
            self.cooldown_until = Some(SystemTime::now() + Duration::from_secs(capped));
        }
        self.save()
    }

    /// Reset the failure counter on a successful pairing.
    pub fn reset(&mut self) -> Result<(), TrustError> {
        self.consecutive = 0;
        self.cooldown_until = None;
        self.save()
    }

    /// Return `true` when the cooldown is currently active.
    pub fn is_in_cooldown(&self) -> bool {
        match self.cooldown_until {
            Some(deadline) => SystemTime::now() < deadline,
            None => false,
        }
    }

    /// Return the remaining cooldown duration, or `None` when not in cooldown.
    pub fn remaining_cooldown(&self) -> Option<Duration> {
        match self.cooldown_until {
            Some(deadline) => deadline.duration_since(SystemTime::now()).ok(),
            None => None,
        }
    }

    /// Save the failure counter to disk with an atomic write.
    pub fn save(&self) -> Result<(), TrustError> {
        let cooldown_unix = match self.cooldown_until {
            Some(deadline) => deadline
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            None => 0,
        };
        let state = PairingStateFile {
            consecutive_failures: self.consecutive,
            cooldown_until_unix: cooldown_unix,
        };
        let content = serde_json::to_string_pretty(&state).map_err(|e| TrustError::Io {
            context: "serialize pairing state".to_string(),
            source: std::io::Error::other(e),
        })?;
        let path = self.data_dir.join(PAIRING_STATE_FILE);
        atomic_write(&content, &path, &self.data_dir)
    }
}

impl std::fmt::Debug for FailureCounter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FailureCounter")
            .field("consecutive", &self.consecutive)
            .field("is_in_cooldown", &self.is_in_cooldown())
            .finish_non_exhaustive()
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Write content to a file atomically (temp + rename, 0600 permissions).
fn atomic_write(content: &str, target: &Path, dir: &Path) -> Result<(), TrustError> {
    let mut rand_bytes = [0u8; 4];
    getrandom::fill(&mut rand_bytes).map_err(|e| TrustError::Io {
        context: "generate random bytes for temp file name".to_string(),
        source: std::io::Error::other(e),
    })?;
    let rand_hex: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let temp_name = format!(
        ".{}.{}.{rand_hex}.tmp",
        target
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file"),
        std::process::id(),
    );
    let temp_path = dir.join(temp_name);

    // Remove a stale temp file from a previous crash.
    let _ = fs::remove_file(&temp_path);

    let mut temp = {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        opts.mode(FILE_MODE);
        opts.open(&temp_path).map_err(|e| TrustError::Io {
            context: format!("create temp file {}", temp_path.display()),
            source: e,
        })?
    };

    if let Err(e) = temp.write_all(content.as_bytes()) {
        let _ = fs::remove_file(&temp_path);
        return Err(TrustError::Io {
            context: format!("write to {}", temp_path.display()),
            source: e,
        });
    }

    if let Err(e) = temp.sync_all() {
        let _ = fs::remove_file(&temp_path);
        return Err(TrustError::Io {
            context: format!("fsync {}", temp_path.display()),
            source: e,
        });
    }
    drop(temp);

    if let Err(e) = fs::rename(&temp_path, target) {
        let _ = fs::remove_file(&temp_path);
        return Err(TrustError::Io {
            context: format!("rename {} to {}", temp_path.display(), target.display()),
            source: e,
        });
    }

    // Fsync the directory so the new entry survives a power loss.
    fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| TrustError::Io {
            context: format!("fsync directory {}", dir.display()),
            source: e,
        })?;

    Ok(())
}

/// Check that a file has 0600 permissions (no group or other access).
#[cfg(unix)]
fn check_file_permissions(path: &Path) -> Result<(), TrustError> {
    let meta = fs::metadata(path).map_err(|e| TrustError::Io {
        context: format!("read metadata of {}", path.display()),
        source: e,
    })?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(TrustError::LoosePermissions {
            path: path.display().to_string(),
            actual: mode,
        });
    }
    Ok(())
}

/// Encode a 32-byte key as a lowercase hex string.
fn key_to_hex(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode a 64-character hex string to a 32-byte key.
fn hex_to_key(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 {
        return Err(format!("expected 64 hex characters, got {}", hex.len()));
    }
    let mut key = [0u8; 32];
    for (i, byte) in key.iter_mut().enumerate() {
        let hi = hex_digit(hex.as_bytes()[i * 2])?;
        let lo = hex_digit(hex.as_bytes()[i * 2 + 1])?;
        *byte = (hi << 4) | lo;
    }
    Ok(key)
}

/// Convert a single hex ASCII byte to its numeric value.
fn hex_digit(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex digit: {}", b as char)),
    }
}

/// Return the current time as a Unix timestamp.
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn make_test_id(seed: u8) -> (DeviceId, [u8; 32]) {
        let mut pk = [0u8; 32];
        pk[0] = seed;
        let id = DeviceId::from_public_key(&pk);
        (id, pk)
    }

    #[test]
    fn trust_store_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let mut store = TrustStore::load(tmp.path().to_path_buf()).unwrap();
        assert!(store.is_empty());

        let (id, pk) = make_test_id(1);
        let rec = PeerRecord {
            device_id: id.clone(),
            public_key: pk,
            display_name: "Test Device".to_string(),
            paired_at: 1000,
            last_seen: 2000,
            control_grant: None,
        };
        store.insert(rec).unwrap();
        assert_eq!(store.len(), 1);

        // Reload from disk.
        let store2 = TrustStore::load(tmp.path().to_path_buf()).unwrap();
        assert_eq!(store2.len(), 1);
        let loaded = store2.get(&id).unwrap();
        assert_eq!(loaded.display_name, "Test Device");
        assert_eq!(loaded.public_key, pk);
    }

    #[test]
    fn trust_store_remove() {
        let tmp = TempDir::new().unwrap();
        let mut store = TrustStore::load(tmp.path().to_path_buf()).unwrap();
        let (id, pk) = make_test_id(2);
        store
            .insert(PeerRecord {
                device_id: id.clone(),
                public_key: pk,
                display_name: "Remove Me".to_string(),
                paired_at: 100,
                last_seen: 200,
                control_grant: None,
            })
            .unwrap();
        assert_eq!(store.len(), 1);

        store.remove(&id).unwrap();
        assert!(store.is_empty());

        // Verify on disk.
        let store2 = TrustStore::load(tmp.path().to_path_buf()).unwrap();
        assert!(store2.is_empty());
    }

    #[test]
    fn trust_store_with_control_grant() {
        let tmp = TempDir::new().unwrap();
        let mut store = TrustStore::load(tmp.path().to_path_buf()).unwrap();
        let (id, pk) = make_test_id(3);
        let (ctrl_id, _) = make_test_id(4);
        store
            .insert(PeerRecord {
                device_id: id.clone(),
                public_key: pk,
                display_name: "Granted".to_string(),
                paired_at: 500,
                last_seen: 600,
                control_grant: Some(ControlGrant {
                    controller_id: ctrl_id.clone(),
                    granted_at: 500,
                }),
            })
            .unwrap();

        let store2 = TrustStore::load(tmp.path().to_path_buf()).unwrap();
        let loaded = store2.get(&id).unwrap();
        let grant = loaded.control_grant.as_ref().unwrap();
        assert_eq!(grant.controller_id, ctrl_id);
    }

    #[cfg(unix)]
    #[test]
    fn trust_file_permissions() {
        let tmp = TempDir::new().unwrap();
        let mut store = TrustStore::load(tmp.path().to_path_buf()).unwrap();
        let (id, pk) = make_test_id(5);
        store
            .insert(PeerRecord {
                device_id: id,
                public_key: pk,
                display_name: "Perm Check".to_string(),
                paired_at: 1,
                last_seen: 1,
                control_grant: None,
            })
            .unwrap();

        let path = tmp.path().join(TRUST_FILE);
        let meta = fs::metadata(&path).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, FILE_MODE, "trust file must have mode 0600");
    }

    #[test]
    fn failure_counter_escalation_and_cap() {
        let tmp = TempDir::new().unwrap();
        let mut counter = FailureCounter::load(tmp.path().to_path_buf());
        assert!(!counter.is_in_cooldown());

        // First two failures: no cooldown.
        counter.record_failure().unwrap();
        counter.record_failure().unwrap();
        assert!(!counter.is_in_cooldown());
        assert_eq!(counter.consecutive, 2);

        // Third failure: 60-second cooldown.
        counter.record_failure().unwrap();
        assert!(counter.is_in_cooldown());
        assert_eq!(counter.consecutive, 3);
        let r3 = counter.remaining_cooldown().unwrap();
        assert!(
            r3.as_secs() >= INITIAL_COOLDOWN_SECS - 1 && r3.as_secs() <= INITIAL_COOLDOWN_SECS,
            "3rd failure cooldown must be near {INITIAL_COOLDOWN_SECS}s: {r3:?}"
        );

        // Fourth failure: 120-second cooldown.
        counter.record_failure().unwrap();
        assert!(counter.is_in_cooldown());
        assert_eq!(counter.consecutive, 4);
        let r4 = counter.remaining_cooldown().unwrap();
        assert!(
            r4.as_secs() >= 119 && r4.as_secs() <= 120,
            "4th failure cooldown must be near 120s: {r4:?}"
        );

        // Fifth failure: 240-second cooldown.
        counter.record_failure().unwrap();
        assert_eq!(counter.consecutive, 5);
        let r5 = counter.remaining_cooldown().unwrap();
        assert!(
            r5.as_secs() >= 239 && r5.as_secs() <= 240,
            "5th failure cooldown must be near 240s: {r5:?}"
        );

        // Reset clears the cooldown.
        counter.reset().unwrap();
        assert!(!counter.is_in_cooldown());
        assert_eq!(counter.consecutive, 0);
    }

    #[test]
    fn failure_counter_persistence() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();

        let mut counter = FailureCounter::load(dir.clone());
        counter.record_failure().unwrap();
        counter.record_failure().unwrap();
        counter.record_failure().unwrap();
        assert!(counter.is_in_cooldown());
        let remaining = counter.remaining_cooldown().unwrap();
        assert!(remaining.as_secs() > 0);

        // Reload: the cooldown must persist.
        let counter2 = FailureCounter::load(dir);
        assert!(counter2.is_in_cooldown());
        assert_eq!(counter2.consecutive, 3);
    }

    /// A corrupt pairing-state file must fail closed: set the consecutive
    /// failure count to the threshold and activate the maximum cooldown.
    /// A corrupt file must never clear the cooldown.
    #[test]
    fn failure_counter_corrupt_file_fails_closed() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(PAIRING_STATE_FILE);
        fs::write(&path, "not json").unwrap();

        let counter = FailureCounter::load(tmp.path().to_path_buf());
        assert_eq!(counter.consecutive, COOLDOWN_THRESHOLD);
        assert!(counter.is_in_cooldown());
        let remaining = counter.remaining_cooldown().unwrap();
        // The cooldown must be close to MAX_COOLDOWN_SECS (within 2s of
        // test execution jitter).
        assert!(
            remaining.as_secs() >= MAX_COOLDOWN_SECS - 2,
            "remaining cooldown must be near the cap: {remaining:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn pairing_state_file_permissions() {
        let tmp = TempDir::new().unwrap();
        let mut counter = FailureCounter::load(tmp.path().to_path_buf());
        counter.record_failure().unwrap();

        let path = tmp.path().join(PAIRING_STATE_FILE);
        let meta = fs::metadata(&path).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, FILE_MODE, "pairing state file must have mode 0600");
    }

    #[test]
    fn cooldown_cap() {
        let tmp = TempDir::new().unwrap();
        let mut counter = FailureCounter::load(tmp.path().to_path_buf());

        // Drive failures well past the cap: 3 + 6 = 9 failures.
        // Cooldowns: 60, 120, 240, 480, 960, 1920, 3600 (capped).
        for _ in 0..9 {
            counter.record_failure().unwrap();
        }
        let remaining = counter.remaining_cooldown().unwrap();
        assert!(
            remaining.as_secs() <= MAX_COOLDOWN_SECS,
            "cooldown must not exceed the cap: {remaining:?}"
        );
        // At the cap, the remaining time must be exactly MAX_COOLDOWN_SECS
        // (within 1s of test execution jitter).
        assert!(
            remaining.as_secs() >= MAX_COOLDOWN_SECS - 1,
            "cooldown at cap must be near {MAX_COOLDOWN_SECS}s: {remaining:?}"
        );
    }

    #[test]
    fn hex_roundtrip() {
        let key = [0xABu8; 32];
        let hex = key_to_hex(&key);
        let back = hex_to_key(&hex).unwrap();
        assert_eq!(key, back);
    }

    /// A persisted cooldown survives a reload. An interrupted write
    /// (stale temp file) does not corrupt the previous valid state.
    /// A successful pairing reset clears the persisted state.
    #[test]
    fn failure_counter_restart_halves() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();

        // (a) Trigger cooldown, drop, reload, assert it blocks.
        {
            let mut fc = FailureCounter::load(dir.clone());
            fc.record_failure().unwrap();
            fc.record_failure().unwrap();
            fc.record_failure().unwrap();
            assert!(fc.is_in_cooldown());
        }
        let fc2 = FailureCounter::load(dir.clone());
        assert!(fc2.is_in_cooldown(), "cooldown must survive a reload");
        assert_eq!(fc2.consecutive, 3);
        drop(fc2);

        // (b) Interrupted write: create a stale temp file next to the
        // valid state file. A reload must keep the previous state.
        let stale_name = format!(".{PAIRING_STATE_FILE}.99999.deadbeef.tmp");
        let stale_path = dir.join(stale_name);
        fs::write(&stale_path, "garbage partial write").unwrap();

        let fc3 = FailureCounter::load(dir.clone());
        assert_eq!(
            fc3.consecutive, 3,
            "stale temp file must not affect the reload"
        );
        assert!(fc3.is_in_cooldown());
        // Clean up the stale temp file.
        let _ = fs::remove_file(&stale_path);
        drop(fc3);

        // (c) A successful pairing clears the persisted state.
        {
            let mut fc = FailureCounter::load(dir.clone());
            fc.reset().unwrap();
        }
        let fc4 = FailureCounter::load(dir);
        assert_eq!(fc4.consecutive, 0, "reset must persist zero failures");
        assert!(!fc4.is_in_cooldown(), "reset must persist no cooldown");
    }

    /// Build a full-entropy 32-byte key from a seed. Every byte is
    /// non-zero so the pattern cannot match a NUL run in JSON text.
    fn make_full_entropy_key(seed: u8) -> [u8; 32] {
        let mut key = [0u8; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = seed
                .wrapping_mul(31)
                .wrapping_add((i as u8).wrapping_mul(7))
                | 1;
        }
        key
    }

    /// Write two peers, reload, compare exact. Simulate an interrupted
    /// write (stale temp + previous file intact on reload). Scan the
    /// serialized bytes for test key patterns. Assert mode 0600.
    #[test]
    fn roundtrip_atomic_no_secrets() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();

        // Use full-entropy keys so the raw-byte scan has teeth.
        let pk_a = make_full_entropy_key(100);
        let id_a = DeviceId::from_public_key(&pk_a);
        let pk_b = make_full_entropy_key(200);
        let id_b = DeviceId::from_public_key(&pk_b);

        // Write two peers.
        {
            let mut store = TrustStore::load(dir.clone()).unwrap();
            store
                .insert(PeerRecord {
                    device_id: id_a.clone(),
                    public_key: pk_a,
                    display_name: "Alpha".to_string(),
                    paired_at: 1000,
                    last_seen: 2000,
                    control_grant: None,
                })
                .unwrap();
            store
                .insert(PeerRecord {
                    device_id: id_b.clone(),
                    public_key: pk_b,
                    display_name: "Bravo".to_string(),
                    paired_at: 3000,
                    last_seen: 4000,
                    control_grant: Some(ControlGrant {
                        controller_id: id_a.clone(),
                        granted_at: 3000,
                    }),
                })
                .unwrap();
        }

        // Reload and compare exact.
        let store2 = TrustStore::load(dir.clone()).unwrap();
        assert_eq!(store2.len(), 2);
        let rec_a = store2.get(&id_a).unwrap();
        assert_eq!(rec_a.display_name, "Alpha");
        assert_eq!(rec_a.public_key, pk_a);
        assert_eq!(rec_a.paired_at, 1000);
        assert!(rec_a.control_grant.is_none());

        let rec_b = store2.get(&id_b).unwrap();
        assert_eq!(rec_b.display_name, "Bravo");
        assert_eq!(rec_b.public_key, pk_b);
        assert_eq!(rec_b.paired_at, 3000);
        let grant = rec_b.control_grant.as_ref().unwrap();
        assert_eq!(grant.controller_id, id_a);
        drop(store2);

        // Simulate interrupted write: stale temp next to valid file.
        let stale = dir.join(format!(".{TRUST_FILE}.99999.abcd1234.tmp"));
        fs::write(&stale, "partial crash").unwrap();
        let store3 = TrustStore::load(dir.clone()).unwrap();
        assert_eq!(
            store3.len(),
            2,
            "stale temp file must not affect the reload"
        );
        let _ = fs::remove_file(&stale);
        drop(store3);

        // Scan the serialized file for raw key bytes. The public keys
        // are stored as hex in the JSON, so the raw 32-byte pattern
        // must not appear.
        let trust_path = dir.join(TRUST_FILE);
        let content = fs::read(&trust_path).unwrap();
        assert!(
            !contains_pattern(&content, &pk_a),
            "raw key bytes for peer A must not appear in the trust file"
        );
        assert!(
            !contains_pattern(&content, &pk_b),
            "raw key bytes for peer B must not appear in the trust file"
        );

        // Assert mode 0600 on Unix.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(&trust_path).unwrap();
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(mode, FILE_MODE, "trust file must have mode 0600");
        }
    }

    /// Return true when `haystack` contains the exact `needle` bytes.
    fn contains_pattern(haystack: &[u8], needle: &[u8; 32]) -> bool {
        haystack
            .windows(needle.len())
            .any(|w| w == needle.as_slice())
    }
}
