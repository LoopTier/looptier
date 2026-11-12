//! The Agent registry `<data-dir>/agents.json`.
//!
//! The file holds `{ "v": 1, "agents": [...] }`. Each entry stays a raw
//! JSON object, so an entry of a type that this build does not know
//! keeps every key through a rewrite. A known entry keeps its unknown
//! keys too. A missing file reads as an empty registry.
//!
//! One lock serializes every read and every write of the file. A write
//! goes to a temporary file of mode 0600 in the same folder, flushes to
//! the disk, and renames over the file. A reader thus sees the old file
//! or the new file, never a part of one.
//!
//! A session start reads its entry with [`AgentRegistry::entry_for_start`]
//! and holds a [`StartMark`] until its session runs. A removal is refused
//! while a mark of its Agent exists. The read with its mark and the check
//! of a removal come under the lock. A removal thus sees the start, or
//! the start sees the removal. A removal reads the marks before it reads
//! the running sessions, so a start that ends between the two reads
//! still shows.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::AgentError;
use crate::model::{AgentEntry, AgentType, same_name};

/// The name of the registry file in the data folder.
pub const FILE_NAME: &str = "agents.json";

/// The schema version of the registry file.
pub const SCHEMA_VERSION: u32 = 1;

/// The mark of the next temporary file of a write.
///
/// Each write takes one value, so two writes of one process write two
/// files.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// The on-disk form of the registry.
///
/// The `Debug` form shows the version and the count of the entries
/// only. A raw entry holds names, arguments, and values.
#[derive(Clone, Serialize, Deserialize)]
struct RegistryFile {
    /// The schema version: 1.
    v: u32,
    /// The raw entries, in file order.
    agents: Vec<Map<String, Value>>,
}

impl std::fmt::Debug for RegistryFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistryFile")
            .field("v", &self.v)
            .field("agents", &self.agents.len())
            .finish()
    }
}

impl RegistryFile {
    /// The empty registry of a missing file.
    fn empty() -> Self {
        Self {
            v: SCHEMA_VERSION,
            agents: Vec::new(),
        }
    }
}

/// One entry of the registry as this build reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored {
    /// An entry of a known type.
    Known(AgentEntry),
    /// An entry of a type that this build does not know.
    ///
    /// The entry carries the values that a listing needs. The file keeps
    /// every key of it.
    Unknown(AgentEntry),
}

impl Stored {
    /// The entry with its readable values.
    pub fn entry(&self) -> &AgentEntry {
        match self {
            Stored::Known(entry) | Stored::Unknown(entry) => entry,
        }
    }
}

/// The session starts that run, as a count per Agent ID.
type Starts = Arc<Mutex<HashMap<String, usize>>>;

/// The mark of one session start that runs for an Agent.
///
/// [`AgentRegistry::entry_for_start`] gives the mark with the entry. The
/// start holds it until its session runs in the holder, or until the
/// start failed. A removal of the Agent is refused while a mark exists.
/// The drop removes the mark, also when the task of the start stops.
#[derive(Debug)]
pub struct StartMark {
    /// The starts of the registry.
    starts: Starts,
    /// The Agent ID.
    id: String,
}

impl Drop for StartMark {
    fn drop(&mut self) {
        let mut starts = self.starts.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = starts.get_mut(&self.id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                starts.remove(&self.id);
            }
        }
    }
}

/// The registry file of one Service with its lock.
#[derive(Debug)]
pub struct AgentRegistry {
    /// The path of `agents.json`.
    path: PathBuf,
    /// The lock of every read and write of the file.
    lock: Mutex<()>,
    /// The session starts that run. A change of the count for a new
    /// mark, and the read of a removal, come under `lock`.
    starts: Starts,
}

impl AgentRegistry {
    /// The registry of the file at `path`.
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
            starts: Starts::default(),
        }
    }

    /// The path of the registry file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Run `work` under the lock of the registry.
    ///
    /// A poisoned lock means a panic while a call held it. The lock
    /// guards no data, so the recovery keeps the registry usable.
    fn locked<T>(&self, work: impl FnOnce() -> T) -> T {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        work()
    }

    /// Read every entry, in file order.
    pub fn load(&self) -> Result<Vec<Stored>, AgentError> {
        self.locked(|| {
            let file = self.read()?;
            stored_entries(&self.path, &file)
        })
    }

    /// Add one entry of a known type.
    ///
    /// An ID that exists gives [`AgentError::DuplicateAgent`]. A display
    /// name that another entry holds, without case, gives
    /// [`AgentError::DuplicateName`]. The file then stays as it was.
    pub fn add(&self, entry: &AgentEntry) -> Result<(), AgentError> {
        self.locked(|| {
            let mut file = self.read()?;
            let stored = stored_entries(&self.path, &file)?;
            if stored.iter().any(|known| known.entry().id == entry.id) {
                return Err(AgentError::DuplicateAgent(entry.id.clone()));
            }
            if stored
                .iter()
                .any(|known| same_name(&known.entry().name, &entry.name))
            {
                return Err(AgentError::DuplicateName(entry.name.clone()));
            }
            file.agents.push(raw_entry(entry, Map::new())?);
            self.write(&file)
        })
    }

    /// Change one entry of a known type.
    ///
    /// `change` gets the entry and changes it in place. It answers the
    /// names of the fields that it carried. The new display name must be
    /// unique without case among the other entries. An entry of an
    /// unknown type gives [`AgentError::UnknownType`]. Every failure
    /// leaves the file as it was.
    pub fn update(
        &self,
        id: &str,
        change: impl FnOnce(&mut AgentEntry) -> Result<Vec<String>, AgentError>,
    ) -> Result<Vec<String>, AgentError> {
        self.locked(|| {
            let mut file = self.read()?;
            let stored = stored_entries(&self.path, &file)?;
            let index = position(&stored, id)?;
            let mut entry = match &stored[index] {
                Stored::Known(entry) => entry.clone(),
                Stored::Unknown(entry) => {
                    return Err(AgentError::UnknownType(
                        entry.agent_type.as_word().to_string(),
                    ));
                }
            };
            let changed = change(&mut entry)?;
            let taken = stored.iter().enumerate().any(|(other, known)| {
                other != index && same_name(&known.entry().name, &entry.name)
            });
            if taken {
                return Err(AgentError::DuplicateName(entry.name.clone()));
            }
            let raw = std::mem::take(&mut file.agents[index]);
            file.agents[index] = raw_entry(&entry, raw)?;
            self.write(&file)?;
            Ok(changed)
        })
    }

    /// Read one entry for a session start, and mark the start.
    ///
    /// The read and the new mark come under the lock, as the check of a
    /// removal does. A removal that came first gives
    /// [`AgentError::UnknownAgent`] here, and no mark stays. A removal
    /// that comes later finds the mark and gives [`AgentError::Busy`].
    /// The caller holds the mark until its session runs in the holder, or
    /// until its start failed.
    pub fn entry_for_start(&self, id: &str) -> Result<(AgentEntry, StartMark), AgentError> {
        self.locked(|| {
            let file = self.read()?;
            let mut stored = stored_entries(&self.path, &file)?;
            let index = position(&stored, id)?;
            let (Stored::Known(entry) | Stored::Unknown(entry)) = stored.swap_remove(index);
            *self
                .starts
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .entry(id.to_string())
                .or_default() += 1;
            let mark = StartMark {
                starts: Arc::clone(&self.starts),
                id: id.to_string(),
            };
            Ok((entry, mark))
        })
    }

    /// Whether a session start of the Agent runs.
    fn start_runs(&self, id: &str) -> bool {
        self.starts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(id)
    }

    /// Remove one entry.
    ///
    /// `busy` names the running sessions of the Agent. It runs under the
    /// lock, before the write. A session gives [`AgentError::Busy`], and
    /// the entry stays. So does a session start that runs (see
    /// [`AgentRegistry::entry_for_start`]). Its session has no name yet,
    /// so the error can name no session.
    ///
    /// The removal reads the start marks first, and `busy` second. A
    /// start makes its session visible to `busy` before it drops its
    /// mark. A start that ends between the two reads thus still shows:
    /// the first read saw its mark. The other order can miss it in both
    /// reads.
    pub fn remove(
        &self,
        id: &str,
        busy: impl FnOnce(&str) -> Vec<String>,
    ) -> Result<(), AgentError> {
        self.locked(|| {
            let mut file = self.read()?;
            let stored = stored_entries(&self.path, &file)?;
            let index = position(&stored, id)?;
            // The order of these two reads matters; see the text above.
            let start_runs = self.start_runs(id);
            let sessions = busy(id);
            if start_runs || !sessions.is_empty() {
                return Err(AgentError::Busy {
                    id: id.to_string(),
                    sessions,
                });
            }
            file.agents.remove(index);
            self.write(&file)
        })
    }

    /// Read the file. A missing file is the empty registry.
    fn read(&self) -> Result<RegistryFile, AgentError> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(RegistryFile::empty());
            }
            Err(error) => {
                return Err(AgentError::Io {
                    path: self.path.display().to_string(),
                    detail: error.to_string(),
                });
            }
        };
        let file: RegistryFile =
            serde_json::from_slice(&bytes).map_err(|error| self.invalid(error.to_string()))?;
        if file.v != SCHEMA_VERSION {
            return Err(self.invalid(format!("the schema version {} is unknown", file.v)));
        }
        Ok(file)
    }

    /// Write the file by a temporary file and a rename.
    fn write(&self, file: &RegistryFile) -> Result<(), AgentError> {
        let mut content = serde_json::to_vec_pretty(file).map_err(|error| AgentError::Io {
            path: self.path.display().to_string(),
            detail: error.to_string(),
        })?;
        content.push(b'\n');
        replace_file(&self.path, &content).map_err(|error| AgentError::Io {
            path: self.path.display().to_string(),
            detail: error.to_string(),
        })
    }

    /// The error of a file that does not parse.
    fn invalid(&self, detail: String) -> AgentError {
        AgentError::RegistryInvalid {
            path: self.path.display().to_string(),
            detail,
        }
    }
}

/// The index of the entry of `id`, or the unknown-agent error with the
/// known IDs.
fn position(stored: &[Stored], id: &str) -> Result<usize, AgentError> {
    stored
        .iter()
        .position(|known| known.entry().id == id)
        .ok_or_else(|| AgentError::UnknownAgent {
            id: id.to_string(),
            known: stored
                .iter()
                .map(|known| known.entry().id.clone())
                .collect(),
        })
}

/// Read the raw entries of a file.
///
/// Every entry needs the text keys `id`, `type`, and `name`. An entry of
/// a known type must read as an [`AgentEntry`]. An entry of an unknown
/// type keeps the values that read; the rest stays empty.
fn stored_entries(path: &Path, file: &RegistryFile) -> Result<Vec<Stored>, AgentError> {
    let invalid = |index: usize, detail: String| AgentError::RegistryInvalid {
        path: path.display().to_string(),
        detail: format!("entry {index}: {detail}"),
    };
    let mut stored = Vec::with_capacity(file.agents.len());
    for (index, raw) in file.agents.iter().enumerate() {
        let text = |key: &str| raw.get(key).and_then(Value::as_str).map(str::to_string);
        let (Some(id), Some(word), Some(name)) = (text("id"), text("type"), text("name")) else {
            return Err(invalid(
                index,
                "the keys id, type, and name must hold text".to_string(),
            ));
        };
        let agent_type = AgentType::from_word(&word);
        if agent_type.is_known() {
            let entry: AgentEntry = serde_json::from_value(Value::Object(raw.clone()))
                .map_err(|error| invalid(index, error.to_string()))?;
            stored.push(Stored::Known(entry));
        } else {
            let entry = serde_json::from_value(Value::Object(raw.clone())).unwrap_or(AgentEntry {
                id,
                agent_type,
                name,
                exec: None,
                fields: Default::default(),
                args: Vec::new(),
                env: Default::default(),
                created: raw.get("created").and_then(Value::as_u64).unwrap_or(0),
            });
            stored.push(Stored::Unknown(entry));
        }
    }
    Ok(stored)
}

/// The raw JSON object of an entry, over the keys of `raw`.
///
/// The keys of the entry replace their old values. Every other key of
/// `raw` stays. An unset `exec` leaves the object.
fn raw_entry(
    entry: &AgentEntry,
    mut raw: Map<String, Value>,
) -> Result<Map<String, Value>, AgentError> {
    let Value::Object(known) = serde_json::to_value(entry).map_err(|error| AgentError::Io {
        path: FILE_NAME.to_string(),
        detail: error.to_string(),
    })?
    else {
        return Err(AgentError::Io {
            path: FILE_NAME.to_string(),
            detail: "an entry is no JSON object".to_string(),
        });
    };
    if entry.exec.is_none() {
        raw.remove("exec");
    }
    raw.extend(known);
    Ok(raw)
}

/// Replace one file of the data folder with new content, mode 0600.
///
/// The write goes to a temporary file in the folder of `path`. The file
/// takes mode 0600 at its creation, so no other user reads it between
/// the two steps. The write flushes the bytes to the disk and renames
/// the file over `path`. A failed write leaves the old file and no
/// temporary file. The rename needs the same folder, because a rename
/// works inside one file system alone.
pub(crate) fn replace_file(path: &Path, content: &[u8]) -> Result<(), std::io::Error> {
    let directory = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| FILE_NAME.to_string());
    let mark = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp = directory.join(format!("{name}.{}.{mark}.tmp", std::process::id()));
    let result = write_temp(&temp, content).and_then(|()| std::fs::rename(&temp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

/// Write the bytes of the registry into one temporary file of mode
/// 0600, and flush them to the disk.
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
    // A file that existed before keeps its own mode. The call sets the
    // mode of the registry on every path.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    /// One codex entry with the ID `id`.
    fn entry(id: &str) -> AgentEntry {
        AgentEntry {
            id: id.to_string(),
            agent_type: AgentType::Codex,
            name: format!("name of {id}"),
            exec: None,
            fields: BTreeMap::from([("profile".to_string(), "work".to_string())]),
            args: vec!["--model".to_string(), "gpt-5".to_string()],
            env: BTreeMap::from([("K".to_string(), "v".to_string())]),
            created: 1_761_955_200,
        }
    }

    /// The names of the files in one folder.
    fn listing(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .expect("the folder reads")
            .map(|item| {
                item.expect("one item")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// The registry is written with mode 0600, by a rename.
    ///
    /// The folder holds the file alone after the write: no temporary
    /// file stays. The file holds `v: 1` and the entry schema.
    ///
    /// Falsification: write with `std::fs::write` in `replace_file`. The
    /// file then takes the mode of the umask (0644), and the mode
    /// assertion goes RED.
    #[test]
    fn the_registry_is_written_0600_by_rename() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().expect("a folder");
        let registry = AgentRegistry::new(dir.path().join(FILE_NAME));
        registry.add(&entry("codex-work")).expect("the add");
        registry.add(&entry("codex-home")).expect("the second add");
        let mode = std::fs::metadata(registry.path())
            .expect("the file exists")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the mode is {mode:o}");
        assert_eq!(listing(dir.path()), [FILE_NAME], "no temporary file stays");
        let text = std::fs::read_to_string(registry.path()).expect("the file reads");
        let file: Value = serde_json::from_str(&text).expect("the file is JSON");
        assert_eq!(file["v"], 1);
        let first = &file["agents"][0];
        assert_eq!(first["id"], "codex-work");
        assert_eq!(first["type"], "codex");
        assert_eq!(first["fields"]["profile"], "work");
        assert_eq!(first["args"][1], "gpt-5");
        assert_eq!(first["env"]["K"], "v");
        assert_eq!(first["created"], 1_761_955_200u64);
        assert!(first.get("exec").is_none(), "an unset exec is absent");
    }

    /// The `Debug` form of the file shows its version and its count of
    /// entries only.
    #[test]
    fn the_debug_form_of_the_file_shows_no_entry() {
        let mut raw = Map::new();
        raw.insert("name".to_string(), Value::from("Secret Name"));
        raw.insert("args".to_string(), serde_json::json!(["secret-arg"]));
        let file = RegistryFile {
            v: SCHEMA_VERSION,
            agents: vec![raw],
        };
        let text = format!("{file:?}");
        assert!(
            !text.contains("Secret") && !text.contains("secret"),
            "{text}"
        );
        assert!(text.contains("agents: 1"), "{text}");
    }

    /// A folder without the file reads as an empty registry.
    #[test]
    fn a_missing_file_reads_empty() {
        let dir = tempfile::TempDir::new().expect("a folder");
        let registry = AgentRegistry::new(dir.path().join(FILE_NAME));
        assert_eq!(registry.load().expect("the load"), Vec::new());
        assert!(listing(dir.path()).is_empty(), "a read writes nothing");
    }

    /// An entry of an unknown type keeps its type and its extra key.
    ///
    /// The list of the service reads its availability `unsupported`.
    ///
    /// Falsification: let `add` write the parsed entries in place of the
    /// raw ones. The extra key `wheels` then goes, and the test goes RED.
    #[tokio::test]
    async fn an_unknown_type_survives_a_rewrite() {
        let dir = tempfile::TempDir::new().expect("a folder");
        let path = dir.path().join(FILE_NAME);
        let planted = r#"{ "v": 1, "agents": [ { "id": "future-1", "type": "future",
            "name": "Future", "wheels": 4, "created": 5 } ] }"#;
        std::fs::write(&path, planted).expect("the plant");
        let registry = AgentRegistry::new(path.clone());
        registry.add(&entry("codex-work")).expect("the add");
        let file: Value =
            serde_json::from_slice(&std::fs::read(&path).expect("the read")).expect("JSON");
        assert_eq!(file["agents"][0]["type"], "future");
        assert_eq!(file["agents"][0]["wheels"], 4);
        assert_eq!(file["agents"][0]["name"], "Future");
        assert_eq!(file["agents"][1]["id"], "codex-work");
        let stored = registry.load().expect("the load");
        assert!(matches!(&stored[0], Stored::Unknown(entry) if entry.id == "future-1"));
        assert!(matches!(&stored[1], Stored::Known(entry) if entry.id == "codex-work"));
        assert_eq!(
            registry.update("future-1", |_| Ok(Vec::new())),
            Err(AgentError::UnknownType("future".to_string()))
        );
        let service = crate::AgentService::new(path, Arc::new(|_: &str| Vec::new()));
        service.set_search(crate::probe::SearchEnv::default());
        let rows = service.list().await.expect("the list");
        assert_eq!(rows[0].id, "future-1");
        assert_eq!(rows[0].agent_type, "future");
        assert_eq!(rows[0].availability.state, crate::probe::STATE_UNSUPPORTED);
    }

    /// A file that does not parse gives the registry error and stays.
    ///
    /// Falsification: let `read` answer the empty registry on a parse
    /// error. The load then succeeds, and the test goes RED.
    #[test]
    fn a_broken_file_gives_the_registry_error() {
        let dir = tempfile::TempDir::new().expect("a folder");
        let path = dir.path().join(FILE_NAME);
        let broken = b"{ \"v\": 1, \"agents\": [ }";
        std::fs::write(&path, broken).expect("the plant");
        let registry = AgentRegistry::new(path.clone());
        let is_invalid = |result: Result<(), AgentError>| {
            matches!(result, Err(AgentError::RegistryInvalid { ref path, ref detail })
                if path.ends_with(FILE_NAME) && !detail.is_empty())
        };
        assert!(is_invalid(registry.load().map(|_| ())));
        assert!(is_invalid(registry.add(&entry("x"))));
        assert!(is_invalid(
            registry.update("x", |_| Ok(Vec::new())).map(|_| ())
        ));
        assert!(is_invalid(registry.remove("x", |_| Vec::new())));
        assert_eq!(std::fs::read(&path).expect("the read"), broken);
        assert_eq!(listing(dir.path()), [FILE_NAME]);
        let error = registry.load().expect_err("the error");
        assert_eq!(error.code(), "agent_registry_invalid");
    }

    /// Two adds at the same time keep both entries.
    ///
    /// Two threads add one entry each, 200 times over fresh files. Each
    /// file holds both entries.
    ///
    /// Falsification: drop the lock in `locked`. Both threads then read
    /// the old file, one write replaces the other, and an entry is lost.
    #[test]
    fn two_adds_at_once_keep_both_entries() {
        for _ in 0..200 {
            let dir = tempfile::TempDir::new().expect("a folder");
            let registry = Arc::new(AgentRegistry::new(dir.path().join(FILE_NAME)));
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let threads: Vec<_> = ["a-1", "b-1"]
                .into_iter()
                .map(|id| {
                    let registry = Arc::clone(&registry);
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        barrier.wait();
                        registry.add(&entry(id))
                    })
                })
                .collect();
            for thread in threads {
                thread.join().expect("the thread ends").expect("the add");
            }
            let ids: Vec<String> = registry
                .load()
                .expect("the load")
                .iter()
                .map(|stored| stored.entry().id.clone())
                .collect();
            assert_eq!(ids.len(), 2, "both entries stay: {ids:?}");
            assert!(ids.contains(&"a-1".to_string()) && ids.contains(&"b-1".to_string()));
        }
    }

    /// Two adds of one ID give one entry and one duplicate.
    #[test]
    fn two_adds_of_one_id_give_one_duplicate() {
        for _ in 0..200 {
            let dir = tempfile::TempDir::new().expect("a folder");
            let registry = Arc::new(AgentRegistry::new(dir.path().join(FILE_NAME)));
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let threads: Vec<_> = (0..2)
                .map(|_| {
                    let registry = Arc::clone(&registry);
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        barrier.wait();
                        registry.add(&entry("c-1"))
                    })
                })
                .collect();
            let results: Vec<_> = threads
                .into_iter()
                .map(|thread| thread.join().expect("the thread ends"))
                .collect();
            assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
            assert!(
                results
                    .iter()
                    .any(|result| *result == Err(AgentError::DuplicateAgent("c-1".into())))
            );
            assert_eq!(registry.load().expect("the load").len(), 1);
        }
    }

    /// A removal asks the busy check under the lock and keeps a busy
    /// entry. An unknown ID lists the known IDs.
    #[test]
    fn a_busy_entry_stays_and_an_unknown_id_lists_the_ids() {
        let dir = tempfile::TempDir::new().expect("a folder");
        let registry = AgentRegistry::new(dir.path().join(FILE_NAME));
        registry.add(&entry("codex-work")).expect("the add");
        assert_eq!(
            registry.remove("codex-work", |_| vec!["task-1".to_string()]),
            Err(AgentError::Busy {
                id: "codex-work".to_string(),
                sessions: vec!["task-1".to_string()]
            })
        );
        assert_eq!(registry.load().expect("the load").len(), 1);
        assert_eq!(
            registry.remove("nothing", |_| Vec::new()),
            Err(AgentError::UnknownAgent {
                id: "nothing".to_string(),
                known: vec!["codex-work".to_string()]
            })
        );
        registry
            .remove("codex-work", |_| Vec::new())
            .expect("the removal");
        assert!(registry.load().expect("the load").is_empty());
    }

    /// A removal is refused while a start mark of its Agent exists.
    ///
    /// Two starts read the entry of `codex-work`, and each holds a mark.
    /// The removal gives the busy error with no session name: no session
    /// runs yet. The entry stays. A mark of another Agent blocks nothing.
    /// After the drop of one mark the removal is still refused. After the
    /// drop of the second mark it passes. A start then gets the unknown
    /// Agent error, and it leaves no mark. An Agent of the same ID thus
    /// comes back and goes again.
    ///
    /// Falsification: drop the mark check of `remove`. The first removal
    /// then passes, and the test goes RED.
    #[test]
    fn a_start_mark_refuses_a_removal() {
        let dir = tempfile::TempDir::new().expect("a folder");
        let registry = AgentRegistry::new(dir.path().join(FILE_NAME));
        registry.add(&entry("codex-work")).expect("the add");
        registry.add(&entry("other-1")).expect("the second add");
        let busy = Err(AgentError::Busy {
            id: "codex-work".to_string(),
            sessions: Vec::new(),
        });

        let (read, first) = registry
            .entry_for_start("codex-work")
            .expect("the first start");
        assert_eq!(read, entry("codex-work"), "the start gets the entry");
        let (_, second) = registry
            .entry_for_start("codex-work")
            .expect("the second start");
        assert_eq!(registry.remove("codex-work", |_| Vec::new()), busy);
        assert_eq!(
            registry.load().expect("the load").len(),
            2,
            "the entry stays"
        );
        registry
            .remove("other-1", |_| Vec::new())
            .expect("the removal of another Agent");

        drop(first);
        assert_eq!(
            registry.remove("codex-work", |_| Vec::new()),
            busy,
            "one start still runs"
        );
        drop(second);
        registry
            .remove("codex-work", |_| Vec::new())
            .expect("the removal after both starts");

        let late = registry.entry_for_start("codex-work").map(|_| ());
        assert_eq!(
            late,
            Err(AgentError::UnknownAgent {
                id: "codex-work".to_string(),
                known: Vec::new()
            }),
            "the start sees the removal"
        );
        registry.add(&entry("codex-work")).expect("the add again");
        registry
            .remove("codex-work", |_| Vec::new())
            .expect("a failed start leaves no mark");
    }

    /// A start that ends inside the session read of a removal refuses
    /// that removal.
    ///
    /// A start holds the mark of `codex-work`. The session source of the
    /// removal drops that mark inside its call, and it answers no
    /// session. This is a start that ended after the source read its
    /// sessions. The removal gives the busy error with no session name,
    /// and the entry stays. The source ran one time. The next removal
    /// finds no mark and no session, and it passes.
    ///
    /// Falsification: read the session source before the start marks in
    /// `remove`. The first removal then sees no session and no mark. It
    /// passes, and the test goes RED.
    #[test]
    fn a_start_that_ends_inside_the_session_read_refuses_the_removal() {
        let dir = tempfile::TempDir::new().expect("a folder");
        let registry = AgentRegistry::new(dir.path().join(FILE_NAME));
        registry.add(&entry("codex-work")).expect("the add");
        let (_, mark) = registry.entry_for_start("codex-work").expect("the start");
        let mut mark = Some(mark);
        let mut reads = 0;

        let refused = registry.remove("codex-work", |id| {
            assert_eq!(id, "codex-work", "the source gets the Agent ID");
            reads += 1;
            drop(mark.take());
            Vec::new()
        });
        assert_eq!(
            refused,
            Err(AgentError::Busy {
                id: "codex-work".to_string(),
                sessions: Vec::new()
            }),
            "the removal saw the mark before the source ran"
        );
        assert_eq!(reads, 1, "the source ran one time");
        assert!(mark.is_none(), "the source dropped the mark");
        assert!(
            !registry.start_runs("codex-work"),
            "no mark stays after the drop"
        );
        let ids: Vec<String> = registry
            .load()
            .expect("the load")
            .iter()
            .map(|stored| stored.entry().id.clone())
            .collect();
        assert_eq!(ids, ["codex-work"], "the entry stays");

        registry
            .remove("codex-work", |_| Vec::new())
            .expect("the removal after the start");
        assert!(registry.load().expect("the load").is_empty());
    }
}
