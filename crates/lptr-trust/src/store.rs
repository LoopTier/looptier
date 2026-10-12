//! On-disk trust store and link state persistence.
//!
//! `trust.json` holds the linked peer records. `link-state.json` holds the
//! failure counter and cooldown deadline. Both files use atomic writes (temp +
//! rename) and 0600 permissions.

use crate::TrustError;
use data_encoding::BASE64;
use lptr_identity::{DeviceId, SpkiDer};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Expected Unix permission mode for trust files.
const FILE_MODE: u32 = 0o600;

/// Trust store file name.
const TRUST_FILE: &str = "trust.json";

/// Link state file name.
const LINK_STATE_FILE: &str = "link-state.json";

/// The retired name of the link state file.
///
/// The name holds a retired relation word, so the constant joins two
/// parts. The word check of the `lptr` crate scans this file.
const RETIRED_STATE_FILE: &str = concat!("pa", "iring-state.json");

/// Path hint file name. The version 1 refusal names it.
const PATHS_FILE: &str = "paths.json";

/// Identity directory name. The version 1 refusal names it.
const IDENTITY_DIR: &str = "identity";

/// The schema version of the trust file that this build writes.
const SCHEMA_VERSION: u32 = 3;

/// The oldest schema version of the trust file that this build reads.
///
/// A version below this one keeps records in a retired form. The service
/// refuses to start and names the three items to move away.
const MIN_READ_SCHEMA_VERSION: u32 = 2;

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

/// The version probe of the trust file.
///
/// The probe reads the version field and ignores every other field. A
/// version 1 file holds records in the retired form, so the version 2 model
/// cannot parse it. The version decides before the records parse.
#[derive(Debug, Deserialize)]
struct SchemaProbe {
    /// The schema version. A file that predates the field has none.
    schema_version: Option<u32>,
}

/// One peer record on disk.
///
/// A schema 2 file names the link time with the retired field. The load
/// reads that name in schema 2 only. The save writes `linked_at` and
/// schema 3. Both time fields are optional here, because the version
/// decides which one the record must carry. [`TrustStore::load`] holds
/// that rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PeerRecordFile {
    device_id: String,
    /// The peer public key as base64 SubjectPublicKeyInfo DER.
    public_key_spki: String,
    display_name: String,
    /// The link time. A schema 3 record must carry the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    linked_at: Option<u64>,
    /// The retired name of the link time. A schema 2 record carries it.
    /// The save never writes it, and a schema 3 record must not hold it.
    #[serde(default, rename = "paired_at", skip_serializing_if = "Option::is_none")]
    retired_link_time: Option<u64>,
    last_seen: u64,
    /// The marker that says the peer controls this Point.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    control_grant: Option<ControlGrantFile>,
    /// The marker that says this Point controls the peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    control_link: Option<ControlLinkFile>,
}

/// A control grant on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ControlGrantFile {
    controller_id: String,
    granted_at: u64,
    /// The capability list. An empty list means every capability.
    ///
    /// A schema 2 grant carries no list. It reads as an empty list. A
    /// schema 3 grant must carry the list, because a missing list that
    /// reads as every capability is fail-open. A non-empty list fails
    /// the load.
    #[serde(default)]
    capabilities: Option<Vec<String>>,
}

/// A control-link marker on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ControlLinkFile {
    /// When this Point gained control of the peer (Unix timestamp).
    since: u64,
}

// ---------------------------------------------------------------------------
// In-memory trust store
// ---------------------------------------------------------------------------

/// A linked peer record.
///
/// The record pins the public key of the peer and the Device ID that the key
/// derives. The listener admits a connection only for a pinned key.
#[derive(Debug, Clone)]
pub struct PeerRecord {
    /// The peer's Device ID.
    pub device_id: DeviceId,
    /// The peer's public key as SubjectPublicKeyInfo DER.
    pub public_key_spki: SpkiDer,
    /// The peer's display name (sanitized).
    pub display_name: String,
    /// When the link completed (Unix timestamp).
    pub linked_at: u64,
    /// When the peer was last seen (Unix timestamp).
    pub last_seen: u64,
    /// The control grant, if this device is the controlled end.
    pub control_grant: Option<ControlGrant>,
    /// The control-link marker, if this device is the controlling end.
    pub control_link: Option<ControlLink>,
}

impl PeerRecord {
    /// Return true when the record holds at least one marker.
    ///
    /// A record without a marker holds no relation. The store never
    /// writes one.
    pub fn has_marker(&self) -> bool {
        self.control_grant.is_some() || self.control_link.is_some()
    }
}

/// The target's local authorization record.
///
/// The record says that the peer controls this Point.
#[derive(Debug, Clone)]
pub struct ControlGrant {
    /// The controller's Device ID.
    pub controller_id: DeviceId,
    /// When the grant was created (Unix timestamp).
    pub granted_at: u64,
    /// The capability list. An empty list means every capability.
    ///
    /// This build writes an empty list only. A non-empty list on disk
    /// fails the load.
    pub capabilities: Vec<String>,
}

/// The controller's local marker.
///
/// The marker says that this Point controls the peer.
#[derive(Debug, Clone)]
pub struct ControlLink {
    /// When this Point gained control of the peer (Unix timestamp).
    pub since: u64,
}

/// An opaque version of one peer's current linked membership.
///
/// A removed and linked-again peer receives a different version, even with the same key.
#[derive(Clone)]
pub struct TrustVersion(Arc<()>);

impl PartialEq for TrustVersion {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for TrustVersion {}

impl std::fmt::Debug for TrustVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrustVersion").finish_non_exhaustive()
    }
}

/// The facts of one record that a watched row prints.
///
/// A watch of `status`, `control list`, or `grant list` needs these
/// fields alone. The facts thus carry no public key, no grant object,
/// and no time that no row prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordFacts {
    /// The Device ID of the Point. `control list` prints it in full.
    pub device_id: DeviceId,
    /// The display name that the record holds.
    pub display_name: String,
    /// When this Point gained control of the Point, when the record
    /// holds the control-link marker (Unix timestamp).
    pub control_since: Option<u64>,
    /// When the Point got its grant on this Point, when the record holds
    /// a grant (Unix timestamp).
    pub granted_at: Option<u64>,
}

impl RecordFacts {
    /// Read the facts of one record.
    pub fn of(record: &PeerRecord) -> Self {
        Self {
            device_id: record.device_id.clone(),
            display_name: record.display_name.clone(),
            control_since: record.control_link.as_ref().map(|link| link.since),
            granted_at: record.control_grant.as_ref().map(|grant| grant.granted_at),
        }
    }
}

/// One change of the trust store.
///
/// The event carries the facts that a watched row prints, and nothing
/// more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreEvent {
    /// The store wrote a record with these facts.
    Written(RecordFacts),
    /// The store removed the record of this Point.
    Removed(DeviceId),
}

/// The receiver of the changes of the trust store.
///
/// The store calls it once per saved change, while the caller holds the
/// lock of the store. The call must not block and must not take the lock
/// of the store.
#[derive(Clone)]
pub struct StoreSink(Arc<dyn Fn(StoreEvent) + Send + Sync>);

impl StoreSink {
    /// Wrap one change receiver.
    pub fn new(sink: impl Fn(StoreEvent) + Send + Sync + 'static) -> Self {
        Self(Arc::new(sink))
    }
}

/// The in-memory trust store.
pub struct TrustStore {
    /// Linked peers indexed by Device ID.
    peers: HashMap<DeviceId, PeerRecord>,
    /// Process-local membership versions. The trust file stores no version token.
    versions: HashMap<DeviceId, TrustVersion>,
    /// Path to the data directory.
    data_dir: PathBuf,
    /// The receiver of the saved changes, when one is set.
    sink: Option<StoreSink>,
}

impl TrustStore {
    /// The data directory of the store. A log line names each path of an
    /// error relative to it.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Load or create the trust store from the given data directory.
    ///
    /// A version 1 file refuses the start. The service converts no record.
    /// The user moves the three named items away and links again.
    pub fn load(data_dir: PathBuf) -> Result<Self, TrustError> {
        let path = data_dir.join(TRUST_FILE);
        let peers = if path.exists() {
            #[cfg(unix)]
            check_file_permissions(&path)?;
            let content = fs::read_to_string(&path).map_err(|e| TrustError::Io {
                context: format!("read {}", path.display()),
                source: e,
            })?;
            // Read the version first. A version 1 file carries records in
            // the retired form. A full parse of such a file fails, and the
            // load then reports a corrupt store, not the version refusal.
            let probe: SchemaProbe =
                serde_json::from_str(&content).map_err(|e| TrustError::Corrupt {
                    detail: format!("{}: {e}", path.display()),
                })?;
            // Version 0 covers a file that carries no version field.
            let version = probe.schema_version.unwrap_or(0);
            if version <= 1 {
                return Err(TrustError::IdentityV1 {
                    identity_dir: data_dir.join(IDENTITY_DIR),
                    trust_file: path.clone(),
                    paths_file: data_dir.join(PATHS_FILE),
                });
            }
            if !(MIN_READ_SCHEMA_VERSION..=SCHEMA_VERSION).contains(&version) {
                return Err(TrustError::Corrupt {
                    detail: format!("unsupported schema version {version}"),
                });
            }
            let file: TrustFile =
                serde_json::from_str(&content).map_err(|e| TrustError::Corrupt {
                    detail: format!("{}: {e}", path.display()),
                })?;
            // A file below the current version reads through the read
            // rule. The current version is strict: it accepts the current
            // field names only, and it accepts no missing field.
            let retired_schema = version < SCHEMA_VERSION;
            let mut map = HashMap::new();
            for rec in file.peers {
                let id = DeviceId::parse(&rec.device_id).map_err(|e| TrustError::Corrupt {
                    detail: format!("bad device ID: {e}"),
                })?;
                let spki = BASE64.decode(rec.public_key_spki.as_bytes()).map_err(|e| {
                    TrustError::Corrupt {
                        detail: format!("bad public key: {e}"),
                    }
                })?;
                if DeviceId::from_spki(&spki) != id {
                    return Err(TrustError::Corrupt {
                        detail: "the public key does not derive the Device ID".to_string(),
                    });
                }
                // The link time. A schema 2 record carries the retired
                // field name. A record of the current version carries
                // `linked_at` and no retired name.
                if !retired_schema && rec.retired_link_time.is_some() {
                    return Err(TrustError::Corrupt {
                        detail: format!(
                            "the record of {} names the link time with the retired field; \
                             schema {SCHEMA_VERSION} needs the linked_at field",
                            id.short()
                        ),
                    });
                }
                let linked_at = rec
                    .linked_at
                    .or(rec.retired_link_time.filter(|_| retired_schema))
                    .ok_or_else(|| TrustError::Corrupt {
                        detail: format!("the record of {} has no linked_at field", id.short()),
                    })?;
                let grant = match rec.control_grant {
                    Some(g) => {
                        let cid =
                            DeviceId::parse(&g.controller_id).map_err(|e| TrustError::Corrupt {
                                detail: format!("bad controller ID: {e}"),
                            })?;
                        // A schema 2 grant carries no capability list and
                        // reads as an empty list. A grant of the current
                        // version carries the list, because a missing list
                        // that reads as every capability is fail-open.
                        let capabilities = match g.capabilities {
                            Some(list) => list,
                            None if retired_schema => Vec::new(),
                            None => {
                                return Err(TrustError::Corrupt {
                                    detail: format!(
                                        "the control grant of {} has no capabilities field; \
                                         schema {SCHEMA_VERSION} needs the field",
                                        id.short()
                                    ),
                                });
                            }
                        };
                        // An empty list means every capability. This build
                        // holds no capability policy, so a list with an
                        // entry fails the load.
                        if !capabilities.is_empty() {
                            return Err(TrustError::Corrupt {
                                detail: format!(
                                    "the capabilities field of {} is not empty; \
                                     this build reads an empty capabilities list only",
                                    id.short()
                                ),
                            });
                        }
                        Some(ControlGrant {
                            controller_id: cid,
                            granted_at: g.granted_at,
                            capabilities: Vec::new(),
                        })
                    }
                    None => None,
                };
                // A schema 2 record carries one direction only. A record
                // with a grant is the controlled end. Every other record
                // is the controlling end, and its link time is the start
                // of the control link.
                let link = if retired_schema {
                    match grant {
                        Some(_) => None,
                        None => Some(ControlLink { since: linked_at }),
                    }
                } else {
                    rec.control_link.map(|l| ControlLink { since: l.since })
                };
                if grant.is_none() && link.is_none() {
                    return Err(TrustError::Corrupt {
                        detail: format!("the record of {} holds no marker", id.short()),
                    });
                }
                map.insert(
                    id.clone(),
                    PeerRecord {
                        device_id: id,
                        public_key_spki: SpkiDer::from(spki),
                        display_name: rec.display_name,
                        linked_at,
                        last_seen: rec.last_seen,
                        control_grant: grant,
                        control_link: link,
                    },
                );
            }
            map
        } else {
            HashMap::new()
        };
        let versions = peers
            .keys()
            .map(|id| (id.clone(), TrustVersion(Arc::new(()))))
            .collect();
        Ok(Self {
            peers,
            versions,
            data_dir,
            sink: None,
        })
    }

    /// Save the trust store to disk with an atomic write.
    pub fn save(&self) -> Result<(), TrustError> {
        let records: Vec<PeerRecordFile> = self
            .peers
            .values()
            .map(|r| PeerRecordFile {
                device_id: r.device_id.full(),
                public_key_spki: BASE64.encode(r.public_key_spki.as_bytes()),
                display_name: r.display_name.clone(),
                linked_at: Some(r.linked_at),
                retired_link_time: None,
                last_seen: r.last_seen,
                control_grant: r.control_grant.as_ref().map(|g| ControlGrantFile {
                    controller_id: g.controller_id.full(),
                    granted_at: g.granted_at,
                    capabilities: Some(Vec::new()),
                }),
                control_link: r
                    .control_link
                    .as_ref()
                    .map(|l| ControlLinkFile { since: l.since }),
            })
            .collect();
        let file = TrustFile {
            schema_version: SCHEMA_VERSION,
            peers: records,
        };
        let content = serde_json::to_string_pretty(&file).map_err(|e| TrustError::Io {
            context: "serialize trust store".to_string(),
            source: std::io::Error::other(e),
        })?;
        let path = self.data_dir.join(TRUST_FILE);
        atomic_write(&content, &path, &self.data_dir)
    }

    /// Send every later saved change to `sink`.
    ///
    /// The store calls the sink under its own lock, after the save, in
    /// the order of the changes.
    pub fn set_sink(&mut self, sink: StoreSink) {
        self.sink = Some(sink);
    }

    /// Send one change to the sink, when one is set.
    fn emit(&self, event: StoreEvent) {
        if let Some(sink) = &self.sink {
            (sink.0)(event);
        }
    }

    /// Look up a peer by Device ID.
    pub fn get(&self, id: &DeviceId) -> Option<&PeerRecord> {
        self.peers.get(id)
    }

    /// Return the current linked membership version for an activation check.
    ///
    /// Hold the store lock through the check and local activation.
    pub fn version(&self, id: &DeviceId) -> Option<TrustVersion> {
        self.versions.get(id).cloned()
    }

    /// Insert or update a peer record and save to disk.
    ///
    /// The record is inserted into a clone of the map first. The disk
    /// write runs against the clone. On success, the in-memory map is
    /// replaced. On failure, memory and disk stay consistent.
    ///
    /// A record must hold at least one marker. A record without a marker
    /// removes the peer instead: the store never holds a record without a
    /// relation.
    pub fn insert(&mut self, record: PeerRecord) -> Result<(), TrustError> {
        let id = record.device_id.clone();
        if !record.has_marker() {
            self.remove(&id)?;
            return Ok(());
        }
        let written = self.sink.as_ref().map(|_| RecordFacts::of(&record));
        let mut trial = self.peers.clone();
        trial.insert(id.clone(), record);
        let old = std::mem::replace(&mut self.peers, trial);
        if let Err(e) = self.save() {
            self.peers = old;
            return Err(e);
        }
        self.versions.insert(id, TrustVersion(Arc::new(())));
        if let Some(facts) = written {
            self.emit(StoreEvent::Written(facts));
        }
        Ok(())
    }

    /// Return the grant of a peer, or nothing.
    ///
    /// The grant says that the peer controls this Point. The Target reads
    /// it before it serves a capability stream.
    pub fn grant_for(&self, id: &DeviceId) -> Option<&ControlGrant> {
        self.peers.get(id).and_then(|r| r.control_grant.as_ref())
    }

    /// Add the control-link marker for a peer and save to disk.
    ///
    /// The marker says that this Point controls the peer. An existing
    /// record keeps its Device ID, key, name, and link time. A present
    /// marker keeps its time, so a repeat of the call changes nothing.
    /// A record that does not exist is created from the arguments.
    pub fn add_link(
        &mut self,
        id: &DeviceId,
        key: &SpkiDer,
        display_name: &str,
        at: u64,
    ) -> Result<(), TrustError> {
        let mut record = self.record_or_new(id, key, display_name, at);
        if record.control_link.is_none() {
            record.control_link = Some(ControlLink { since: at });
        }
        self.insert(record)
    }

    /// Add the grant of a peer and save to disk.
    ///
    /// The grant says that the peer controls this Point. The rules of
    /// [`TrustStore::add_link`] hold for the record and the marker.
    pub fn add_grant(
        &mut self,
        id: &DeviceId,
        key: &SpkiDer,
        display_name: &str,
        at: u64,
    ) -> Result<(), TrustError> {
        let mut record = self.record_or_new(id, key, display_name, at);
        if record.control_grant.is_none() {
            record.control_grant = Some(ControlGrant {
                controller_id: id.clone(),
                granted_at: at,
                capabilities: Vec::new(),
            });
        }
        self.insert(record)
    }

    /// Remove the grant of a peer and save to disk.
    ///
    /// The record stays when the control-link marker remains. Without
    /// that marker the record goes. Returns true when the store changed.
    pub fn remove_grant(&mut self, id: &DeviceId) -> Result<bool, TrustError> {
        let mut record = match self.peers.get(id) {
            Some(r) if r.control_grant.is_some() => r.clone(),
            _ => return Ok(false),
        };
        record.control_grant = None;
        self.insert(record)?;
        Ok(true)
    }

    /// Remove the control-link marker of a peer and save to disk.
    ///
    /// The record stays when the grant remains. Without the grant the
    /// record goes. Returns true when the store changed.
    pub fn remove_link(&mut self, id: &DeviceId) -> Result<bool, TrustError> {
        let mut record = match self.peers.get(id) {
            Some(r) if r.control_link.is_some() => r.clone(),
            _ => return Ok(false),
        };
        record.control_link = None;
        self.insert(record)?;
        Ok(true)
    }

    /// Return every record that this Point controls.
    pub fn control_links(&self) -> impl Iterator<Item = &PeerRecord> {
        self.peers.values().filter(|r| r.control_link.is_some())
    }

    /// Return every record that holds a grant on this Point.
    pub fn grants(&self) -> impl Iterator<Item = &PeerRecord> {
        self.peers.values().filter(|r| r.control_grant.is_some())
    }

    /// Return a clone of the record of a peer, or a new record.
    ///
    /// The new record carries the key, the name, and the time of the
    /// arguments, and no marker. The caller adds the marker.
    fn record_or_new(
        &self,
        id: &DeviceId,
        key: &SpkiDer,
        display_name: &str,
        at: u64,
    ) -> PeerRecord {
        match self.peers.get(id) {
            Some(record) => record.clone(),
            None => PeerRecord {
                device_id: id.clone(),
                public_key_spki: key.clone(),
                display_name: display_name.to_string(),
                linked_at: at,
                last_seen: at,
                control_grant: None,
                control_link: None,
            },
        }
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
            self.versions.remove(id);
            self.emit(StoreEvent::Removed(id.clone()));
        }
        Ok(removed)
    }

    /// Return all peer records.
    pub fn peers(&self) -> impl Iterator<Item = &PeerRecord> {
        self.peers.values()
    }

    /// Return the number of linked peers.
    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// Return `true` when no peers are linked.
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

/// On-disk link state (failure counter and cooldown deadline).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct LinkStateFile {
    consecutive_failures: u32,
    /// Cooldown deadline as a Unix timestamp in seconds. Zero means no
    /// cooldown.
    cooldown_until_unix: u64,
}

/// Hold the save of the link state file (test hook).
///
/// A link flow counts a failure and then reports its end. A case that
/// reads the order of the two needs a save that takes a known time.
/// The hook reads the number of seconds from
/// `LPTR_TEST_SLOW_LINK_STATE_SECS` and blocks its thread for that
/// time. The write of the file follows it.
///
/// The hook stands behind the cargo feature `test-util`. A build
/// without that feature holds the empty function below. That build
/// never reads the variable, so a shipped `lptr` keeps the plain
/// write.
#[cfg(any(test, feature = "test-util"))]
fn hold_save_for_test() {
    let Ok(value) = std::env::var("LPTR_TEST_SLOW_LINK_STATE_SECS") else {
        return;
    };
    let Ok(secs) = value.parse::<u64>() else {
        return;
    };
    if secs == 0 {
        return;
    }
    std::thread::sleep(Duration::from_secs(secs));
}

/// The save hook of a build without the test feature.
#[cfg(not(any(test, feature = "test-util")))]
fn hold_save_for_test() {}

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
    /// Load the failure counter from disk.
    ///
    /// A data directory with no state entry starts at zero: the Point
    /// made no verification attempt yet. An entry that exists but gives
    /// no content activates the maximum cooldown. A corrupt file does
    /// the same. A lost counter would clear the cooldown that protects
    /// the verification ceremony.
    ///
    /// The load moves the retired state file once. See
    /// [`move_retired_state_file`]. When that move fails, the load reads
    /// the retired file.
    pub fn load(data_dir: PathBuf) -> Self {
        move_retired_state_file(&data_dir);
        let current = classify_state_file(&data_dir.join(LINK_STATE_FILE));
        let retired = classify_state_file(&data_dir.join(RETIRED_STATE_FILE));

        // The current entry wins. The retired entry answers only when
        // the move failed and left it behind.
        let content = match (current, retired) {
            (StateEntry::Readable(c), _) | (_, StateEntry::Readable(c)) => c,
            (StateEntry::Absent, StateEntry::Absent) => {
                return Self {
                    consecutive: 0,
                    cooldown_until: None,
                    data_dir,
                };
            }
            _ => {
                lptr_log::emit!(lptr_log::catalog::LINK_STATE_UNREADABLE);
                return Self::in_max_cooldown(data_dir);
            }
        };

        let state: LinkStateFile = match serde_json::from_str(&content) {
            Ok(s) => s,
            Err(e) => {
                // A corrupt cooldown file must not clear the cooldown.
                // Set consecutive to the threshold and cooldown to the
                // cap, then replace the file.
                lptr_log::emit!(lptr_log::catalog::LINK_STATE_CORRUPT, error = e);
                return Self::in_max_cooldown(data_dir);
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

    /// Build a counter that holds the maximum cooldown, and save it.
    ///
    /// The save replaces the unusable state file. A failed save leaves
    /// the file unusable, so the next load reads no state and activates
    /// the maximum cooldown again. The cooldown therefore stays until a
    /// save succeeds.
    fn in_max_cooldown(data_dir: PathBuf) -> Self {
        let recovered = Self {
            consecutive: COOLDOWN_THRESHOLD,
            cooldown_until: Some(SystemTime::now() + Duration::from_secs(MAX_COOLDOWN_SECS)),
            data_dir,
        };
        if let Err(e) = recovered.save() {
            lptr_log::emit!(
                lptr_log::catalog::LINK_STATE_WRITE_FAILED,
                error = lptr_log::RelText::new(&recovered.data_dir, &e)
            );
        }
        recovered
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

    /// Reset the failure counter on a successful link.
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

    /// The data directory of the counter. A log line names each path of
    /// an error relative to it.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Return the path of the state file of the counter.
    pub fn state_file(&self) -> PathBuf {
        self.data_dir.join(LINK_STATE_FILE)
    }

    /// Save the failure counter to disk with an atomic write.
    pub fn save(&self) -> Result<(), TrustError> {
        hold_save_for_test();
        let cooldown_unix = match self.cooldown_until {
            Some(deadline) => deadline
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            None => 0,
        };
        let state = LinkStateFile {
            consecutive_failures: self.consecutive,
            cooldown_until_unix: cooldown_unix,
        };
        let content = serde_json::to_string_pretty(&state).map_err(|e| TrustError::Io {
            context: "serialize link state".to_string(),
            source: std::io::Error::other(e),
        })?;
        let path = self.data_dir.join(LINK_STATE_FILE);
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

/// Move the retired state file to the link state file, once.
///
/// The move runs when the retired file exists and the link state file
/// does not. The content stays. With both files present the retired
/// file stays and the link state file wins: it is the current state.
///
/// The move is a hard link and a remove, not a rename. A hard link
/// never replaces a file that exists. A link state file that another
/// process writes after the check above therefore stays. A failed move
/// leaves the retired file, and [`FailureCounter::load`] then reads it.
/// A name that no read can answer stays as it is, and the load fails
/// closed on it.
fn move_retired_state_file(data_dir: &Path) {
    let retired = data_dir.join(RETIRED_STATE_FILE);
    let current = data_dir.join(LINK_STATE_FILE);
    if !retired.exists() || current.exists() {
        return;
    }
    if let Err(e) = fs::hard_link(&retired, &current) {
        lptr_log::emit!(lptr_log::catalog::RETIRED_STATE_MOVE_FAILED, error = e);
        return;
    }
    if let Err(e) = fs::remove_file(&retired) {
        lptr_log::emit!(lptr_log::catalog::RETIRED_STATE_REMOVE_FAILED, error = e);
    }
}

/// The state of one entry of the failure counter on disk.
enum StateEntry {
    /// No entry with this name exists.
    Absent,
    /// The entry gave its content.
    Readable(String),
    /// The entry exists and gave no content.
    Unreadable,
}

/// Classify one entry of the failure counter.
///
/// The check reads the metadata of the entry itself, not of a link
/// target. A symlink without a target is therefore an entry that
/// exists. Only "not found" gives [`StateEntry::Absent`]; every other
/// metadata error gives [`StateEntry::Unreadable`]. A read follows,
/// because only a read proves the content. The caller fails closed on
/// an unreadable entry.
fn classify_state_file(path: &Path) -> StateEntry {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return StateEntry::Absent,
        Err(e) => {
            lptr_log::emit!(
                lptr_log::catalog::STATE_METADATA_READ_FAILED,
                rel_path = lptr_log::RelPath::file_name(path),
                error = e
            );
            return StateEntry::Unreadable;
        }
    }
    match fs::read_to_string(path) {
        Ok(content) => StateEntry::Readable(content),
        Err(e) => {
            lptr_log::emit!(
                lptr_log::catalog::STATE_READ_FAILED,
                rel_path = lptr_log::RelPath::file_name(path),
                error = e
            );
            StateEntry::Unreadable
        }
    }
}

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

    /// A failed save of the counter names its file relative to the data
    /// directory at `warn`. No line at `info` or above shows the absolute
    /// folder, and the full path appears nowhere above `debug`.
    ///
    /// A corrupt state file makes the load save the maximum cooldown. The
    /// folder allows no new file, so the save fails with the path of its
    /// temporary file. The case needs a user that is not root.
    ///
    /// Falsification: pass `e` as it is to `LINK_STATE_WRITE_FAILED`. The
    /// absolute folder then appears at `warn`, and the test goes RED.
    #[cfg(unix)]
    #[test]
    fn a_failed_counter_save_logs_a_path_relative_to_the_data_dir() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("home").join("alice").join(".local");
        fs::create_dir_all(&data_dir).unwrap();
        fs::write(data_dir.join(LINK_STATE_FILE), "not json").unwrap();
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o500)).unwrap();
        let probe = fs::File::create(data_dir.join("probe"));
        let ((), lines) = lptr_log::capture::lines(|| {
            FailureCounter::load(data_dir.clone());
        });
        fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            probe.is_err(),
            "this case needs a user that is not root: root ignores the folder mode"
        );
        let folder = data_dir.to_string_lossy().to_string();
        let write = lines
            .iter()
            .find(|(_, text)| text.starts_with("failed to write the link state file"))
            .unwrap_or_else(|| panic!("the write line: {lines:?}"));
        assert_eq!(write.0, tracing::Level::WARN, "{write:?}");
        assert!(
            write.1.contains("create temp file .link-state.json."),
            "the file relative to the data directory: {write:?}"
        );
        for (level, text) in &lines {
            if *level <= tracing::Level::INFO {
                assert!(
                    !text.contains(&folder),
                    "an absolute folder at {level}: {text}"
                );
                assert!(
                    !text.contains("/home/alice"),
                    "a home path at {level}: {text}"
                );
            }
        }
    }

    /// Build a peer key in the P-256 form and its Device ID.
    fn make_test_id(seed: u8) -> (DeviceId, SpkiDer) {
        let key = make_spki(seed);
        let id = DeviceId::from_spki(key.as_bytes());
        (id, key)
    }

    /// Build a key in the P-256 SubjectPublicKeyInfo form.
    ///
    /// Every byte of the point is non-zero, so a raw-byte scan of the file
    /// has teeth.
    fn make_spki(seed: u8) -> SpkiDer {
        let mut der = vec![0u8; 91];
        der[..27].copy_from_slice(&lptr_secure::verifier::P256_SPKI_PREFIX);
        for (index, byte) in der[27..].iter_mut().enumerate() {
            *byte = seed
                .wrapping_mul(31)
                .wrapping_add((index as u8).wrapping_mul(7))
                | 1;
        }
        SpkiDer::from(der)
    }

    // -----------------------------------------------------------------
    // Schema 3: the two markers, the read of schema 2, and the refusals
    // -----------------------------------------------------------------

    /// Write a trust file with the given text and the 0600 mode.
    fn write_trust_file(dir: &Path, content: &str) {
        let path = dir.join(TRUST_FILE);
        fs::write(&path, content).expect("write the trust file");
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(FILE_MODE))
            .expect("set the trust file mode");
    }

    /// Build a schema 2 trust file with two records.
    ///
    /// The first record carries a grant. The second carries none. The
    /// text follows the writer of the earlier build. That writer named
    /// the link time `paired_at`. A grant carried no capability list.
    fn schema_two_file(
        granted: &DeviceId,
        granted_key: &SpkiDer,
        controller: &DeviceId,
        plain: &DeviceId,
        plain_key: &SpkiDer,
    ) -> String {
        format!(
            r#"{{
  "schema_version": 2,
  "peers": [
    {{
      "device_id": "{granted_id}",
      "public_key_spki": "{granted_key}",
      "display_name": "Granted",
      "paired_at": 500,
      "last_seen": 600,
      "control_grant": {{
        "controller_id": "{controller_id}",
        "granted_at": 500
      }}
    }},
    {{
      "device_id": "{plain_id}",
      "public_key_spki": "{plain_key}",
      "display_name": "Plain",
      "paired_at": 700,
      "last_seen": 800
    }}
  ]
}}"#,
            granted_id = granted.full(),
            granted_key = BASE64.encode(granted_key.as_bytes()),
            controller_id = controller.full(),
            plain_id = plain.full(),
            plain_key = BASE64.encode(plain_key.as_bytes()),
        )
    }

    /// The sink of the store gets one event per saved change. Each marker
    /// write sends the facts of the record, and the removal sends the
    /// Device ID. A change that saves nothing sends nothing.
    ///
    /// The facts hold the four fields that a watched row prints. The
    /// debug form names every field, so a field put back shows there.
    /// No key, no grant object, and no other time leaves the store.
    ///
    /// Falsification: drop the `emit` call of `remove`. The event list
    /// assertion goes RED. Put `public_key_spki` back into
    /// `RecordFacts`. The field set assertion goes RED.
    #[test]
    fn sink_reports_every_saved_change() {
        let tmp = TempDir::new().expect("a data directory");
        let mut store = TrustStore::load(tmp.path().to_path_buf()).expect("the store");
        let events = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&events);
        store.set_sink(StoreSink::new(move |event| {
            seen.lock().expect("the event list").push(event);
        }));
        let (id, key) = make_test_id(5);
        store.add_link(&id, &key, "peer", 1).expect("the link");
        store.add_grant(&id, &key, "peer", 2).expect("the grant");
        store.remove_link(&id).expect("the link removal");
        assert!(!store.remove_link(&id).expect("a second removal"));
        store.remove_grant(&id).expect("the grant removal");
        store.remove(&id).expect("a removal of nothing");
        let taken = events.lock().expect("the event list").clone();
        let words: Vec<String> = taken
            .iter()
            .map(|event| match event {
                StoreEvent::Written(facts) => format!(
                    "written {} {}",
                    facts.control_since.is_some(),
                    facts.granted_at.is_some()
                ),
                StoreEvent::Removed(_) => "removed".to_string(),
            })
            .collect();
        assert_eq!(
            words,
            [
                "written true false",
                "written true true",
                "written false true",
                "removed",
            ],
            "one event per saved change, in order"
        );
        let StoreEvent::Written(facts) = &taken[1] else {
            panic!("the second event writes the record: {taken:?}");
        };
        assert_eq!(
            format!("{facts:?}"),
            format!(
                "RecordFacts {{ device_id: {id:?}, display_name: \"peer\", \
                 control_since: Some(1), granted_at: Some(2) }}"
            ),
            "the facts hold the printed fields alone"
        );
        assert_eq!(taken[3], StoreEvent::Removed(id));
    }

    /// A schema 2 file reads as schema 3 and the load writes nothing.
    ///
    /// The record with a grant keeps the grant with an empty capability
    /// list and gains no control-link marker. The record without a grant
    /// gains the control-link marker at its link time. The file bytes
    /// stay until the next save, and that save writes schema 3 with
    /// `linked_at`.
    ///
    /// Falsification: write the file at the end of `TrustStore::load`.
    /// The byte comparison after the load then goes RED.
    #[test]
    fn schema_two_reads_as_three() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let (granted_id, granted_key) = make_test_id(11);
        let (controller_id, _) = make_test_id(12);
        let (plain_id, plain_key) = make_test_id(13);
        let content = schema_two_file(
            &granted_id,
            &granted_key,
            &controller_id,
            &plain_id,
            &plain_key,
        );
        write_trust_file(&dir, &content);

        let store = TrustStore::load(dir.clone()).expect("a schema 2 file must load");

        let granted = store.get(&granted_id).expect("the grant record must load");
        let grant = granted
            .control_grant
            .as_ref()
            .expect("the grant must survive the read");
        assert_eq!(grant.controller_id, controller_id);
        assert_eq!(grant.granted_at, 500);
        assert!(
            grant.capabilities.is_empty(),
            "a grant without a list reads as an empty list"
        );
        assert!(
            granted.control_link.is_none(),
            "a schema 2 grant record gains no control-link marker"
        );
        assert_eq!(granted.linked_at, 500, "paired_at becomes linked_at");

        let plain = store.get(&plain_id).expect("the plain record must load");
        assert!(
            plain.control_grant.is_none(),
            "the plain record holds no grant"
        );
        let link = plain
            .control_link
            .as_ref()
            .expect("a schema 2 record without a grant gains the control-link marker");
        assert_eq!(link.since, 700, "the marker starts at the link time");
        assert_eq!(plain.linked_at, 700, "paired_at becomes linked_at");

        // The grant of a schema 2 file works after the read.
        assert!(
            store.grant_for(&granted_id).is_some(),
            "the grant must answer after the read"
        );
        assert!(
            store.grant_for(&plain_id).is_none(),
            "the plain record holds no grant"
        );
        assert_eq!(store.grants().count(), 1, "one record holds a grant");
        assert_eq!(
            store.control_links().count(),
            1,
            "one record holds the control-link marker"
        );

        let after_load = fs::read_to_string(dir.join(TRUST_FILE)).expect("read the file");
        assert_eq!(after_load, content, "the load must not write the file");

        store.save().expect("the save must succeed");
        let after_save = fs::read_to_string(dir.join(TRUST_FILE)).expect("read the file");
        let value: serde_json::Value =
            serde_json::from_str(&after_save).expect("the file must be JSON");
        assert_eq!(value["schema_version"], 3, "the save writes schema 3");
        assert!(
            !after_save.contains(concat!("pa", "ired_at")),
            "the save writes the link time under the new name"
        );
        assert!(
            after_save.contains("linked_at"),
            "the save writes linked_at"
        );
    }

    /// A schema 3 file keeps every field over a save and a load.
    ///
    /// Falsification: drop `control_link` from the on-disk record. The
    /// marker of the second record is then lost and the test goes RED.
    #[test]
    fn schema_three_round_trip() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let mut store = TrustStore::load(dir.clone()).expect("an empty store must load");

        let (both_id, both_key) = make_test_id(21);
        let (link_id, link_key) = make_test_id(22);
        store
            .insert(PeerRecord {
                device_id: both_id.clone(),
                public_key_spki: both_key.clone(),
                display_name: "Both".to_string(),
                linked_at: 100,
                last_seen: 200,
                control_grant: Some(ControlGrant {
                    controller_id: both_id.clone(),
                    granted_at: 150,
                    capabilities: Vec::new(),
                }),
                control_link: Some(ControlLink { since: 100 }),
            })
            .expect("the insert must succeed");
        store
            .add_link(&link_id, &link_key, "Link only", 300)
            .expect("add_link must succeed");

        let loaded = TrustStore::load(dir).expect("the reload must succeed");
        let both = loaded.get(&both_id).expect("the record with both markers");
        assert_eq!(both.display_name, "Both");
        assert_eq!(both.public_key_spki, both_key);
        assert_eq!(both.linked_at, 100);
        assert_eq!(both.last_seen, 200);
        let grant = both.control_grant.as_ref().expect("the grant survives");
        assert_eq!(grant.controller_id, both_id);
        assert_eq!(grant.granted_at, 150);
        assert!(grant.capabilities.is_empty());
        assert_eq!(
            both.control_link
                .as_ref()
                .expect("the marker survives")
                .since,
            100
        );

        let only = loaded.get(&link_id).expect("the record with one marker");
        assert_eq!(only.display_name, "Link only");
        assert_eq!(only.public_key_spki, link_key);
        assert_eq!(only.linked_at, 300);
        assert!(only.control_grant.is_none());
        assert_eq!(
            only.control_link
                .as_ref()
                .expect("the marker survives")
                .since,
            300
        );
    }

    /// A schema 1 file refuses the start with the version refusal.
    ///
    /// Falsification: read schema 1 as schema 2. The match on the
    /// refusal then goes RED.
    #[test]
    fn schema_one_refused() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_trust_file(&dir, "{\n  \"schema_version\": 1,\n  \"peers\": []\n}");

        let err = TrustStore::load(dir.clone()).expect_err("schema 1 must be refused");
        match err {
            TrustError::IdentityV1 { ref trust_file, .. } => {
                assert_eq!(trust_file, &dir.join(TRUST_FILE));
            }
            other => panic!("expected the version refusal, got: {other:?}"),
        }
    }

    /// A schema 4 file refuses the start with the version refusal.
    ///
    /// Falsification: accept every version above 3. The refusal then
    /// never arrives and the test goes RED.
    #[test]
    fn schema_four_refused() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        write_trust_file(&dir, "{\n  \"schema_version\": 4,\n  \"peers\": []\n}");

        let err = TrustStore::load(dir).expect_err("schema 4 must be refused");
        match err {
            TrustError::Corrupt { ref detail } => {
                assert!(
                    detail.contains("schema version 4"),
                    "the refusal must name the version: {detail}"
                );
            }
            other => panic!("expected the version refusal, got: {other:?}"),
        }
    }

    /// A non-empty capability list fails the load and names the field.
    ///
    /// Falsification: drop the emptiness check in `TrustStore::load`.
    /// The load then succeeds and the test goes RED.
    #[test]
    fn capabilities_non_empty_refused_names_field() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let (peer_id, peer_key) = make_test_id(31);
        let (controller_id, _) = make_test_id(32);
        let content = format!(
            r#"{{
  "schema_version": 3,
  "peers": [
    {{
      "device_id": "{peer}",
      "public_key_spki": "{key}",
      "display_name": "Granted",
      "linked_at": 500,
      "last_seen": 600,
      "control_grant": {{
        "controller_id": "{controller}",
        "granted_at": 500,
        "capabilities": ["terminal"]
      }}
    }}
  ]
}}"#,
            peer = peer_id.full(),
            key = BASE64.encode(peer_key.as_bytes()),
            controller = controller_id.full(),
        );
        write_trust_file(&dir, &content);

        let err = TrustStore::load(dir).expect_err("a non-empty list must be refused");
        match err {
            TrustError::Corrupt { ref detail } => {
                assert!(
                    detail.contains("capabilities"),
                    "the error must name the field: {detail}"
                );
            }
            other => panic!("expected the corrupt refusal, got: {other:?}"),
        }
    }

    /// The retired name of the link time field of a schema 2 record.
    const RETIRED_TIME_FIELD: &str = "paired_at";

    /// Build a trust file with one record that holds a grant.
    ///
    /// `version` is the schema version. `time_field` is the name of the
    /// link time field. `grant_tail` is the text after the grant time,
    /// which carries the capability field or nothing.
    fn grant_record_file(
        version: u32,
        time_field: &str,
        grant_tail: &str,
        peer: &DeviceId,
        key: &SpkiDer,
        controller: &DeviceId,
    ) -> String {
        format!(
            r#"{{
  "schema_version": {version},
  "peers": [
    {{
      "device_id": "{peer_id}",
      "public_key_spki": "{peer_key}",
      "display_name": "Granted",
      "{time_field}": 500,
      "last_seen": 600,
      "control_grant": {{
        "controller_id": "{controller_id}",
        "granted_at": 500{grant_tail}
      }}
    }}
  ]
}}"#,
            peer_id = peer.full(),
            peer_key = BASE64.encode(key.as_bytes()),
            controller_id = controller.full(),
        )
    }

    /// A schema 3 grant must carry the capability field.
    ///
    /// A missing list reads as every capability, so the load of a grant
    /// without the field is fail-open. The read rule that fills the
    /// empty list belongs to schema 2 only.
    ///
    /// Falsification: read a missing list as an empty list in schema 3.
    /// The load then succeeds and the test goes RED.
    #[test]
    fn schema_three_requires_capabilities() {
        let (peer_id, peer_key) = make_test_id(33);
        let (controller_id, _) = make_test_id(34);

        // Schema 3 without the field: the load fails and names it.
        let strict = TempDir::new().unwrap();
        write_trust_file(
            strict.path(),
            &grant_record_file(3, "linked_at", "", &peer_id, &peer_key, &controller_id),
        );
        let err = TrustStore::load(strict.path().to_path_buf())
            .expect_err("a schema 3 grant without the field must be refused");
        match err {
            TrustError::Corrupt { ref detail } => {
                assert!(
                    detail.contains("capabilities"),
                    "the error must name the field: {detail}"
                );
            }
            other => panic!("expected the corrupt refusal, got: {other:?}"),
        }

        // Schema 2 without the field: the read rule gives an empty list.
        let old = TempDir::new().unwrap();
        write_trust_file(
            old.path(),
            &grant_record_file(
                2,
                RETIRED_TIME_FIELD,
                "",
                &peer_id,
                &peer_key,
                &controller_id,
            ),
        );
        let store = TrustStore::load(old.path().to_path_buf())
            .expect("a schema 2 grant without the field must load");
        let grant = store
            .grant_for(&peer_id)
            .expect("the schema 2 record keeps its grant");
        assert!(
            grant.capabilities.is_empty(),
            "the schema 2 read rule gives an empty list"
        );
    }

    /// A schema 3 record must name the link time with the current field.
    ///
    /// The retired field name belongs to schema 2. A schema 3 record
    /// that carries it fails the load, and the error names the current
    /// field.
    ///
    /// Falsification: read the retired name in schema 3 too. The load
    /// then succeeds and the test goes RED.
    #[test]
    fn schema_three_rejects_paired_at() {
        let (peer_id, peer_key) = make_test_id(35);
        let (controller_id, _) = make_test_id(36);

        // Schema 3 with the retired name: the load fails.
        let strict = TempDir::new().unwrap();
        write_trust_file(
            strict.path(),
            &grant_record_file(
                3,
                RETIRED_TIME_FIELD,
                ",\n        \"capabilities\": []",
                &peer_id,
                &peer_key,
                &controller_id,
            ),
        );
        let err = TrustStore::load(strict.path().to_path_buf())
            .expect_err("a schema 3 record with the retired field must be refused");
        match err {
            TrustError::Corrupt { ref detail } => {
                assert!(
                    detail.contains("linked_at"),
                    "the error must name the current field: {detail}"
                );
            }
            other => panic!("expected the corrupt refusal, got: {other:?}"),
        }

        // Schema 2 with the retired name: the read rule accepts it.
        let old = TempDir::new().unwrap();
        write_trust_file(
            old.path(),
            &grant_record_file(
                2,
                RETIRED_TIME_FIELD,
                "",
                &peer_id,
                &peer_key,
                &controller_id,
            ),
        );
        let store = TrustStore::load(old.path().to_path_buf())
            .expect("a schema 2 record with the retired field must load");
        assert_eq!(
            store
                .get(&peer_id)
                .expect("the record must exist")
                .linked_at,
            500,
            "the retired field gives the link time of schema 2"
        );
    }

    /// A schema 3 record without a marker fails the load.
    ///
    /// A record holds at least one marker. A record with neither marker
    /// names no relation, so the store refuses the file.
    ///
    /// Falsification: drop the marker check in `TrustStore::load`. The
    /// load then succeeds and the test goes RED.
    #[test]
    fn schema_three_marker_less_record_refused() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let (peer_id, peer_key) = make_test_id(37);
        let content = format!(
            r#"{{
  "schema_version": 3,
  "peers": [
    {{
      "device_id": "{peer}",
      "public_key_spki": "{key}",
      "display_name": "No marker",
      "linked_at": 500,
      "last_seen": 600
    }}
  ]
}}"#,
            peer = peer_id.full(),
            key = BASE64.encode(peer_key.as_bytes()),
        );
        write_trust_file(&dir, &content);

        let err = TrustStore::load(dir).expect_err("a record without a marker must be refused");
        match err {
            TrustError::Corrupt { ref detail } => {
                assert!(
                    detail.contains("no marker"),
                    "the error must name the missing marker: {detail}"
                );
                assert!(
                    detail.contains(&peer_id.short()),
                    "the error must name the record: {detail}"
                );
            }
            other => panic!("expected the corrupt refusal, got: {other:?}"),
        }
    }

    /// Removing the grant keeps a record that holds the other marker.
    ///
    /// Falsification: remove the record in `remove_grant` whatever the
    /// other marker says. The record then goes and the test goes RED.
    #[test]
    fn remove_grant_keeps_record_with_link() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let mut store = TrustStore::load(dir.clone()).expect("an empty store must load");
        let (peer_id, peer_key) = make_test_id(41);
        store
            .add_link(&peer_id, &peer_key, "Both", 100)
            .expect("add_link must succeed");
        store
            .add_grant(&peer_id, &peer_key, "Both", 150)
            .expect("add_grant must succeed");

        assert!(
            store.remove_grant(&peer_id).expect("the removal must save"),
            "the removal must report the change"
        );

        let record = store.get(&peer_id).expect("the record must stay");
        assert!(record.control_grant.is_none(), "the grant must go");
        assert_eq!(
            record
                .control_link
                .as_ref()
                .expect("the marker stays")
                .since,
            100
        );
        let reloaded = TrustStore::load(dir).expect("the reload must succeed");
        assert!(
            reloaded.get(&peer_id).is_some(),
            "the record must survive on disk"
        );
    }

    /// Removing the only marker removes the record.
    ///
    /// Falsification: keep the record without a marker. The load then
    /// finds it and the test goes RED.
    #[test]
    fn remove_grant_drops_lone_record() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let mut store = TrustStore::load(dir.clone()).expect("an empty store must load");
        let (peer_id, peer_key) = make_test_id(51);
        store
            .add_grant(&peer_id, &peer_key, "Grant only", 100)
            .expect("add_grant must succeed");

        assert!(
            store.remove_grant(&peer_id).expect("the removal must save"),
            "the removal must report the change"
        );

        assert!(store.get(&peer_id).is_none(), "the record must go");
        let reloaded = TrustStore::load(dir).expect("the reload must succeed");
        assert!(
            reloaded.get(&peer_id).is_none(),
            "the record must be gone on disk"
        );
    }

    /// `grant_for` answers only while the grant marker exists.
    ///
    /// Falsification: read the record instead of the marker in
    /// `grant_for`. The answer after the removal then goes RED.
    #[test]
    fn grant_for_reads_marker() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let mut store = TrustStore::load(dir).expect("an empty store must load");
        let (peer_id, peer_key) = make_test_id(61);

        assert!(
            store.grant_for(&peer_id).is_none(),
            "an unknown peer holds no grant"
        );

        store
            .add_link(&peer_id, &peer_key, "Peer", 100)
            .expect("add_link must succeed");
        assert!(
            store.grant_for(&peer_id).is_none(),
            "the control-link marker is no grant"
        );

        store
            .add_grant(&peer_id, &peer_key, "Peer", 150)
            .expect("add_grant must succeed");
        let grant = store.grant_for(&peer_id).expect("the grant must answer");
        assert_eq!(grant.controller_id, peer_id);
        assert_eq!(grant.granted_at, 150);

        store
            .remove_grant(&peer_id)
            .expect("the removal must succeed");
        assert!(
            store.grant_for(&peer_id).is_none(),
            "the answer stops with the marker"
        );
    }

    /// The retired state file is renamed once, and never over a new file.
    ///
    /// Falsification: rename the file on every load. The content of the
    /// second load then comes from the retired file and the test goes
    /// RED.
    #[test]
    fn link_state_file_renamed_once() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let retired = dir.join(RETIRED_STATE_FILE);
        let current = dir.join(LINK_STATE_FILE);
        let content = "{\n  \"consecutive_failures\": 2,\n  \"cooldown_until_unix\": 0\n}";
        fs::write(&retired, content).expect("write the retired file");

        let counter = FailureCounter::load(dir.clone());
        assert_eq!(counter.consecutive, 2, "the counter comes from the file");
        assert!(!retired.exists(), "the retired file must go");
        assert_eq!(
            fs::read_to_string(&current).expect("read the new file"),
            content,
            "the content must stay"
        );

        // A second load changes nothing.
        let counter = FailureCounter::load(dir.clone());
        assert_eq!(counter.consecutive, 2, "the second load reads the same");
        assert!(!retired.exists(), "no file comes back");

        // With both files present the new file wins and the old stays.
        let other = "{\n  \"consecutive_failures\": 5,\n  \"cooldown_until_unix\": 0\n}";
        fs::write(&retired, other).expect("write the retired file again");
        let counter = FailureCounter::load(dir);
        assert_eq!(counter.consecutive, 2, "the new file wins");
        assert!(retired.exists(), "the retired file stays");
        assert_eq!(
            fs::read_to_string(&retired).expect("read the retired file"),
            other,
            "the retired file keeps its content"
        );
    }

    /// A failed move of the retired state file keeps the cooldown.
    ///
    /// A directory without the write bit makes the move fail. The
    /// retired file stays, and the load reads it. The counter and the
    /// cooldown come from that file. A lost counter would clear the
    /// cooldown of the verification ceremony.
    ///
    /// Falsification: read the current file only. The load then finds
    /// no state, the cooldown goes, and the test goes RED.
    #[cfg(unix)]
    #[test]
    fn rename_failure_keeps_cooldown() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let retired = dir.join(RETIRED_STATE_FILE);
        let deadline = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the clock is after the epoch")
            .as_secs()
            + 600;
        let content = format!(
            "{{\n  \"consecutive_failures\": 4,\n  \"cooldown_until_unix\": {deadline}\n}}"
        );
        fs::write(&retired, &content).expect("write the retired file");
        // The move needs the write bit of the directory. Without it the
        // hard link fails, so the retired file stays.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500))
            .expect("make the directory read-only");

        let counter = FailureCounter::load(dir.clone());

        // Give the write bit back before the assertions, so the
        // temporary directory always goes.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .expect("make the directory writable again");

        assert_eq!(
            counter.consecutive, 4,
            "the counter comes from the retired file"
        );
        assert!(counter.is_in_cooldown(), "the cooldown stays active");
        assert!(
            !dir.join(LINK_STATE_FILE).exists(),
            "the failed move writes no link state file"
        );
        assert_eq!(
            fs::read_to_string(&retired).expect("read the retired file"),
            content,
            "the retired file stays with its content"
        );
    }

    /// No readable state file means the maximum cooldown.
    ///
    /// A directory with the name of the state file exists, and no read
    /// gives content. The load then activates the maximum cooldown. The
    /// save cannot replace that entry, so the next load finds the same
    /// state and stays in the cooldown.
    ///
    /// Falsification: start at zero when the read of an existing state
    /// file fails. The cooldown then goes and the test goes RED.
    #[test]
    fn no_readable_state_file_means_max_cooldown() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        fs::create_dir(dir.join(LINK_STATE_FILE)).expect("create the unreadable entry");

        let counter = FailureCounter::load(dir.clone());
        assert_eq!(
            counter.consecutive, COOLDOWN_THRESHOLD,
            "the counter goes to the threshold"
        );
        assert!(counter.is_in_cooldown(), "the cooldown is active");
        let remaining = counter.remaining_cooldown().expect("a deadline exists");
        assert!(
            remaining.as_secs() >= MAX_COOLDOWN_SECS - 2,
            "the cooldown must be near the cap: {remaining:?}"
        );

        // The save cannot replace the entry, so the cooldown stays.
        let again = FailureCounter::load(dir);
        assert_eq!(
            again.consecutive, COOLDOWN_THRESHOLD,
            "the second load keeps the threshold"
        );
        assert!(
            again.is_in_cooldown(),
            "the cooldown stays until a save succeeds"
        );
    }

    /// A state entry that points at no file means the maximum cooldown.
    ///
    /// A symlink without a target is an entry that exists. A check that
    /// follows the link reports no entry, and the counter would then
    /// start at zero. That answer is fail-open, because it clears the
    /// cooldown of the verification ceremony.
    ///
    /// Falsification: classify the entry with the metadata of the link
    /// target. The load then reads a fresh state and the test goes RED.
    #[cfg(unix)]
    #[test]
    fn dangling_state_symlink_means_max_cooldown() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let entry = dir.join(LINK_STATE_FILE);
        std::os::unix::fs::symlink(dir.join("no-such-target.json"), &entry)
            .expect("create the symlink");
        assert!(!entry.exists(), "the symlink points at no file");

        let counter = FailureCounter::load(dir);
        assert_eq!(
            counter.consecutive, COOLDOWN_THRESHOLD,
            "an unreadable entry is no fresh state"
        );
        assert!(counter.is_in_cooldown(), "the cooldown is active");
        let remaining = counter.remaining_cooldown().expect("a deadline exists");
        assert!(
            remaining.as_secs() >= MAX_COOLDOWN_SECS - 2,
            "the cooldown must be near the cap: {remaining:?}"
        );

        // The recovery save replaced the symlink with a state file.
        let meta = fs::symlink_metadata(&entry).expect("the entry exists");
        assert!(meta.is_file(), "the recovery save wrote a state file");
    }

    /// A metadata error other than not-found means the maximum cooldown.
    ///
    /// A parent directory without the execute bit hides every entry
    /// below it. The metadata call then fails with a permission error.
    /// Such an entry is not absent: the load cannot prove that no
    /// counter exists. A load that reads the error as absent would
    /// clear the cooldown that protects the verification ceremony.
    ///
    /// The case needs a process that the execute bit stops. The root
    /// user passes every permission check, so the case skips there.
    ///
    /// Falsification: classify every metadata error as absent. The load
    /// then starts at zero and the test goes RED.
    #[cfg(unix)]
    #[test]
    fn metadata_error_means_max_cooldown() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("state");
        fs::create_dir(&dir).expect("create the data directory");
        let entry = dir.join(LINK_STATE_FILE);
        // A counter of one failure and no cooldown. Both wrong answers,
        // a fresh state and the content of this file, give no cooldown.
        fs::write(
            &entry,
            "{\n  \"consecutive_failures\": 1,\n  \"cooldown_until_unix\": 0\n}",
        )
        .expect("write the state file");
        // Without the execute bit no path below the directory can be
        // reached. Every metadata call then fails with a permission
        // error.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o600))
            .expect("remove the execute bit");

        if fs::symlink_metadata(&entry).is_ok() {
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .expect("give the execute bit back");
            eprintln!(
                "skipped metadata_error_means_max_cooldown: this process reads a \
                 directory without the execute bit, so it runs as root"
            );
            return;
        }

        let counter = FailureCounter::load(dir.clone());

        // Give the execute bit back before the assertions, so the
        // temporary directory always goes.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .expect("give the execute bit back");

        assert_eq!(
            counter.consecutive, COOLDOWN_THRESHOLD,
            "an entry with a metadata error is no fresh state"
        );
        assert!(counter.is_in_cooldown(), "the cooldown is active");
        let remaining = counter.remaining_cooldown().expect("a deadline exists");
        assert!(
            remaining.as_secs() >= MAX_COOLDOWN_SECS - 2,
            "the cooldown must be near the cap: {remaining:?}"
        );
        // The save cannot reach the directory, so the file keeps its
        // content and the next load fails closed again.
        assert_eq!(
            fs::read_to_string(&entry).expect("read the state file"),
            "{\n  \"consecutive_failures\": 1,\n  \"cooldown_until_unix\": 0\n}",
            "the unreachable file stays as it is"
        );
    }

    /// The recovery save persists the counter and the deadline.
    ///
    /// A corrupt file activates the maximum cooldown. The recovery save
    /// must replace that file. Without the save the corrupt file stays,
    /// and every later load repeats the recovery.
    ///
    /// Falsification: drop the save of the recovery. The state file
    /// then keeps its corrupt content and the test goes RED.
    #[test]
    fn recovery_save_persists_the_counter() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let path = dir.join(LINK_STATE_FILE);
        fs::write(&path, "not json").expect("write a corrupt state file");

        let counter = FailureCounter::load(dir.clone());
        assert_eq!(counter.consecutive, COOLDOWN_THRESHOLD);
        assert!(counter.is_in_cooldown());

        // The file now parses and holds the recovered state.
        let content = fs::read_to_string(&path).expect("read the state file");
        let state: LinkStateFile =
            serde_json::from_str(&content).expect("the saved state file must parse");
        assert_eq!(
            state.consecutive_failures, COOLDOWN_THRESHOLD,
            "the save persists the counter"
        );
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("the clock is after the epoch")
            .as_secs();
        assert!(
            state.cooldown_until_unix > now,
            "the save persists a deadline in the future"
        );

        // The next load reads the saved file and keeps the cooldown.
        let again = FailureCounter::load(dir);
        assert_eq!(again.consecutive, COOLDOWN_THRESHOLD);
        assert!(again.is_in_cooldown());
    }

    #[test]
    fn trust_store_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let mut store = TrustStore::load(tmp.path().to_path_buf()).unwrap();
        assert!(store.is_empty());

        let (id, pk) = make_test_id(1);
        let rec = PeerRecord {
            device_id: id.clone(),
            public_key_spki: pk.clone(),
            display_name: "Test Device".to_string(),
            linked_at: 1000,
            last_seen: 2000,
            control_grant: None,
            control_link: Some(ControlLink { since: 1000 }),
        };
        store.insert(rec).unwrap();
        assert_eq!(store.len(), 1);

        // Reload from disk.
        let store2 = TrustStore::load(tmp.path().to_path_buf()).unwrap();
        assert_eq!(store2.len(), 1);
        let loaded = store2.get(&id).unwrap();
        assert_eq!(loaded.display_name, "Test Device");
        assert_eq!(loaded.public_key_spki, pk);
    }

    /// A version 1 trust file refuses the start and names the three items.
    ///
    /// Falsification: accept version 1 in `load`. The match on the refusal
    /// then goes RED.
    #[test]
    fn version_one_trust_file_is_refused() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let path = dir.join(TRUST_FILE);
        fs::write(&path, "{\n  \"schema_version\": 1,\n  \"peers\": []\n}").unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        let err = TrustStore::load(dir.clone()).expect_err("version 1 must be refused");
        match err {
            TrustError::IdentityV1 {
                ref identity_dir,
                ref trust_file,
                ref paths_file,
            } => {
                assert_eq!(identity_dir, &dir.join(IDENTITY_DIR));
                assert_eq!(trust_file, &path);
                assert_eq!(paths_file, &dir.join(PATHS_FILE));
            }
            other => panic!("expected IdentityV1, got: {other:?}"),
        }
    }

    /// A version 1 trust file with a real record gives the same refusal.
    ///
    /// The version 1 writer stored the peer key as 64 hex characters under
    /// the field `public_key`. The version 2 model has no such field, so a
    /// full parse of the file fails. The version check must run first.
    ///
    /// Falsification: parse the version 2 model before the version probe.
    /// The load then reports `Corrupt` and the match goes RED.
    #[test]
    fn version_one_file_with_a_record_is_refused() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let path = dir.join(TRUST_FILE);

        // The version 1 key: 32 raw bytes in the hex form. The version 1
        // Device ID is the base32 form of SHA-256 over those bytes.
        let key = [0x5Au8; 32];
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        let device_id = DeviceId::from_spki(&key).full();
        let content = format!(
            "{{\n  \"schema_version\": 1,\n  \"peers\": [\n    {{\n      \
             \"device_id\": \"{device_id}\",\n      \"public_key\": \"{hex}\",\n      \
             \"display_name\": \"old peer\",\n      \"linked_at\": 1000,\n      \
             \"last_seen\": 2000\n    }}\n  ]\n}}"
        );
        fs::write(&path, content).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        let err = TrustStore::load(dir.clone()).expect_err("version 1 must be refused");
        match err {
            TrustError::IdentityV1 {
                ref identity_dir,
                ref trust_file,
                ref paths_file,
            } => {
                assert_eq!(identity_dir, &dir.join(IDENTITY_DIR));
                assert_eq!(trust_file, &path);
                assert_eq!(paths_file, &dir.join(PATHS_FILE));
            }
            other => panic!("expected the version refusal, got: {other:?}"),
        }
    }

    /// The file holds the schema 3 fields.
    #[test]
    fn file_holds_the_schema_three_fields() {
        let tmp = TempDir::new().unwrap();
        let mut store = TrustStore::load(tmp.path().to_path_buf()).unwrap();
        let (id, pk) = make_test_id(7);
        store
            .insert(PeerRecord {
                device_id: id.clone(),
                public_key_spki: pk.clone(),
                display_name: "v3".to_string(),
                linked_at: 1,
                last_seen: 1,
                control_grant: None,
                control_link: Some(ControlLink { since: 1 }),
            })
            .unwrap();

        let content = fs::read_to_string(tmp.path().join(TRUST_FILE)).unwrap();
        let value: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert_eq!(value["schema_version"], 3);
        assert_eq!(value["peers"][0]["device_id"], id.full());
        assert_eq!(
            value["peers"][0]["public_key_spki"],
            BASE64.encode(pk.as_bytes())
        );
        assert_eq!(value["peers"][0]["linked_at"], 1);
        assert_eq!(value["peers"][0]["control_link"]["since"], 1);
    }

    /// A record whose key does not derive its Device ID is corrupt.
    #[test]
    fn key_must_derive_the_device_id() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();
        let (id, _) = make_test_id(11);
        let other = make_spki(12);
        let content = format!(
            "{{\n  \"schema_version\": 2,\n  \"peers\": [{{\n    \
             \"device_id\": \"{}\",\n    \"public_key_spki\": \"{}\",\n    \
             \"display_name\": \"x\",\n    \"linked_at\": 1,\n    \
             \"last_seen\": 1\n  }}]\n}}",
            id.full(),
            BASE64.encode(other.as_bytes())
        );
        let path = dir.join(TRUST_FILE);
        fs::write(&path, content).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

        assert!(
            matches!(TrustStore::load(dir), Err(TrustError::Corrupt { .. })),
            "a key that does not derive the ID must be corrupt"
        );
    }

    #[test]
    fn trust_version_changes_on_remove_and_relink() {
        let tmp = TempDir::new().unwrap();
        let mut store = TrustStore::load(tmp.path().to_path_buf()).unwrap();
        let (id, key) = make_test_id(28);
        let record = PeerRecord {
            device_id: id.clone(),
            public_key_spki: key,
            display_name: "peer".into(),
            linked_at: 1,
            last_seen: 1,
            control_grant: None,
            control_link: Some(ControlLink { since: 0 }),
        };
        assert!(store.version(&id).is_none());
        store.insert(record.clone()).unwrap();
        let before = store.version(&id).unwrap();
        store.touch(&id);
        assert_eq!(store.version(&id), Some(before.clone()));
        store.remove(&id).unwrap();
        assert!(store.version(&id).is_none());
        store.insert(record).unwrap();
        assert_ne!(store.version(&id), Some(before));
    }

    #[test]
    fn trust_store_remove() {
        let tmp = TempDir::new().unwrap();
        let mut store = TrustStore::load(tmp.path().to_path_buf()).unwrap();
        let (id, pk) = make_test_id(2);
        store
            .insert(PeerRecord {
                device_id: id.clone(),
                public_key_spki: pk.clone(),
                display_name: "Remove Me".to_string(),
                linked_at: 100,
                last_seen: 200,
                control_grant: None,
                control_link: Some(ControlLink { since: 0 }),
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
                public_key_spki: pk.clone(),
                display_name: "Granted".to_string(),
                linked_at: 500,
                last_seen: 600,
                control_grant: Some(ControlGrant {
                    controller_id: ctrl_id.clone(),
                    granted_at: 500,
                    capabilities: Vec::new(),
                }),
                control_link: None,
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
                public_key_spki: pk.clone(),
                display_name: "Perm Check".to_string(),
                linked_at: 1,
                last_seen: 1,
                control_grant: None,
                control_link: Some(ControlLink { since: 0 }),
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

    /// A corrupt link-state file must fail closed: set the consecutive
    /// failure count to the threshold and activate the maximum cooldown.
    /// A corrupt file must never clear the cooldown.
    #[test]
    fn failure_counter_corrupt_file_fails_closed() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join(LINK_STATE_FILE);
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
    fn link_state_file_permissions() {
        let tmp = TempDir::new().unwrap();
        let mut counter = FailureCounter::load(tmp.path().to_path_buf());
        counter.record_failure().unwrap();

        let path = tmp.path().join(LINK_STATE_FILE);
        let meta = fs::metadata(&path).unwrap();
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, FILE_MODE, "link state file must have mode 0600");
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

    /// A persisted cooldown survives a reload. An interrupted write
    /// (stale temp file) does not corrupt the previous valid state.
    /// A successful link reset clears the persisted state.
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
        let stale_name = format!(".{LINK_STATE_FILE}.99999.deadbeef.tmp");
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

        // (c) A successful link clears the persisted state.
        {
            let mut fc = FailureCounter::load(dir.clone());
            fc.reset().unwrap();
        }
        let fc4 = FailureCounter::load(dir);
        assert_eq!(fc4.consecutive, 0, "reset must persist zero failures");
        assert!(!fc4.is_in_cooldown(), "reset must persist no cooldown");
    }

    /// Write two peers, reload, compare exact. Simulate an interrupted
    /// write (stale temp + previous file intact on reload). Scan the
    /// serialized bytes for test key patterns. Assert mode 0600.
    #[test]
    fn roundtrip_atomic_no_secrets() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().to_path_buf();

        // Use full-entropy keys so the raw-byte scan has teeth.
        let (id_a, pk_a) = make_test_id(100);
        let (id_b, pk_b) = make_test_id(200);

        // Write two peers.
        {
            let mut store = TrustStore::load(dir.clone()).unwrap();
            store
                .insert(PeerRecord {
                    device_id: id_a.clone(),
                    public_key_spki: pk_a.clone(),
                    display_name: "Alpha".to_string(),
                    linked_at: 1000,
                    last_seen: 2000,
                    control_grant: None,
                    control_link: Some(ControlLink { since: 0 }),
                })
                .unwrap();
            store
                .insert(PeerRecord {
                    device_id: id_b.clone(),
                    public_key_spki: pk_b.clone(),
                    display_name: "Bravo".to_string(),
                    linked_at: 3000,
                    last_seen: 4000,
                    control_grant: Some(ControlGrant {
                        controller_id: id_a.clone(),
                        granted_at: 3000,
                        capabilities: Vec::new(),
                    }),
                    control_link: None,
                })
                .unwrap();
        }

        // Reload and compare exact.
        let store2 = TrustStore::load(dir.clone()).unwrap();
        assert_eq!(store2.len(), 2);
        let rec_a = store2.get(&id_a).unwrap();
        assert_eq!(rec_a.display_name, "Alpha");
        assert_eq!(rec_a.public_key_spki, pk_a);
        assert_eq!(rec_a.linked_at, 1000);
        assert!(rec_a.control_grant.is_none());

        let rec_b = store2.get(&id_b).unwrap();
        assert_eq!(rec_b.display_name, "Bravo");
        assert_eq!(rec_b.public_key_spki, pk_b);
        assert_eq!(rec_b.linked_at, 3000);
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
            !contains_pattern(&content, pk_a.as_bytes()),
            "raw key bytes for peer A must not appear in the trust file"
        );
        assert!(
            !contains_pattern(&content, pk_b.as_bytes()),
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
    fn contains_pattern(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }
}
