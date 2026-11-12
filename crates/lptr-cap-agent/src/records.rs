//! The Agent session records `<data-dir>/agent-sessions.json`.
//!
//! The Service of a Point keeps one record per Agent session that it
//! started. The file holds `{ "v": 1, "sessions": [...] }`. A record names
//! the session, its Agent, its directory, its branch, its native session
//! ID, its creator, its state, and its current process. A record holds
//! no prompt, no key, no argument, and no variable value.
//!
//! One lock serializes every read and every write of the file. A write
//! goes to a temporary file of mode 0600 in the same folder and renames
//! over the file, the rule of `agents.json`. A missing file reads as no
//! record. After each write the store calls its change hook once, under
//! the lock, with the records of the file. A watch thus sees one change
//! per write, in the order of the writes.

use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use serde::{Deserialize, Serialize};

use crate::registry::replace_file;

/// The name of the record file in the data folder.
pub const FILE_NAME: &str = "agent-sessions.json";

/// The schema version of the record file.
pub const SCHEMA_VERSION: u32 = 1;

/// The state word of a session whose process runs.
pub const STATE_RUNNING: &str = "running";

/// The state word of a session whose process ended by itself.
pub const STATE_ENDED: &str = "ended";

/// The most attempts at a free LoopTier ID.
const ID_ATTEMPTS: usize = 64;

/// The Controller that started a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Creator {
    /// The full Device ID.
    pub id: String,
    /// The short Device ID.
    pub short_id: String,
    /// The display name that the record of the Controller holds.
    pub name: String,
}

/// The current process of a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessRef {
    /// The holder session ID of the process.
    pub session: String,
    /// The process ID.
    pub pid: u32,
    /// The start time, in milliseconds since the Unix epoch.
    pub started: u64,
    /// The pane ID of the process in the holder.
    #[serde(default)]
    pub pane: u32,
}

/// One Agent session record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRecord {
    /// The LoopTier ID: 8 hex characters, unique in the file.
    pub id: String,
    /// The LoopTier name. It shares the name space of the holder.
    pub name: String,
    /// The Agent ID.
    pub agent: String,
    /// The type word of the Agent at the start.
    #[serde(rename = "type")]
    pub agent_type: String,
    /// The absolute session directory.
    pub directory: String,
    /// The branch of the directory at the start, when git named one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    /// The native session ID of the agent, once known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_id: Option<String>,
    /// The creation time, in milliseconds since the Unix epoch.
    pub created: u64,
    /// The Controller that started the session.
    pub creator: Creator,
    /// The state word: [`STATE_RUNNING`] or [`STATE_ENDED`].
    pub state: String,
    /// The current process; none for an ended session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessRef>,
}

impl SessionRecord {
    /// Whether the session reads `ended`.
    pub fn is_ended(&self) -> bool {
        self.state == STATE_ENDED
    }

    /// Mark the process as ended: the state `ended`, and no process.
    pub fn end(&mut self) {
        self.state = STATE_ENDED.to_string();
        self.process = None;
    }
}

/// The on-disk form of the record file.
#[derive(Debug, Clone, Deserialize)]
struct RecordsFile {
    /// The schema version: 1.
    v: u32,
    /// The records, in the order of creation.
    sessions: Vec<SessionRecord>,
}

/// The on-disk form of the record file, for a write.
#[derive(Debug, Serialize)]
struct RecordsFileRef<'a> {
    /// The schema version: 1.
    v: u32,
    /// The records, in the order of creation.
    sessions: &'a [SessionRecord],
}

/// Why a read or a write of the record file failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    /// The file does not parse, or names another schema version.
    #[error("the session records {path} do not parse: {detail}")]
    Invalid {
        /// The path of the file.
        path: String,
        /// What the parser reported.
        detail: String,
    },
    /// A read or a write of the file failed.
    #[error("the session records {path} failed: {detail}")]
    Io {
        /// The path of the file.
        path: String,
        /// What the system reported.
        detail: String,
    },
    /// No free LoopTier ID came from the random source.
    #[error("no free session ID came from the random source")]
    NoId,
}

/// The hook that a store calls after each write, with the records of
/// the file after that write.
pub type ChangeHook = Box<dyn Fn(&[SessionRecord]) + Send + Sync>;

/// The record file of one Service with its lock.
pub struct RecordStore {
    /// The path of `agent-sessions.json`.
    path: PathBuf,
    /// The lock of every read and write of the file.
    lock: Mutex<()>,
    /// The hook of each write.
    on_change: Mutex<Option<ChangeHook>>,
}

impl std::fmt::Debug for RecordStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl RecordStore {
    /// The store of the file at `path`.
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            lock: Mutex::new(()),
            on_change: Mutex::new(None),
        }
    }

    /// The path of the record file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Set the hook that the store calls after each write.
    pub fn set_on_change(&self, hook: ChangeHook) {
        *self
            .on_change
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(hook);
    }

    /// Read every record, in file order. A missing file holds none.
    pub fn load(&self) -> Result<Vec<SessionRecord>, RecordError> {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        self.read()
    }

    /// Read every record, then run `after_read` under the lock.
    ///
    /// No write comes between the read and the call. A watch reads the
    /// mark of its snapshot there.
    pub fn load_then<T>(
        &self,
        after_read: impl FnOnce() -> T,
    ) -> Result<(Vec<SessionRecord>, T), RecordError> {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let records = self.read()?;
        Ok((records, after_read()))
    }

    /// Change the records under the lock.
    ///
    /// `work` gets the records and answers a value and whether it changed
    /// them. A change writes the file and calls the hook once. An error of
    /// `work` writes nothing.
    pub fn update<T, E>(
        &self,
        work: impl FnOnce(&mut Vec<SessionRecord>) -> Result<(T, bool), E>,
    ) -> Result<T, E>
    where
        E: From<RecordError>,
    {
        let _guard = self.lock.lock().unwrap_or_else(PoisonError::into_inner);
        let mut records = self.read()?;
        let (value, changed) = work(&mut records)?;
        if changed {
            self.write(&records)?;
            if let Some(hook) = self
                .on_change
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_ref()
            {
                hook(&records);
            }
        }
        Ok(value)
    }

    /// Read the file. A missing file holds no record.
    fn read(&self) -> Result<Vec<SessionRecord>, RecordError> {
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(self.io(error.to_string())),
        };
        let file: RecordsFile =
            serde_json::from_slice(&bytes).map_err(|error| RecordError::Invalid {
                path: self.path.display().to_string(),
                detail: error.to_string(),
            })?;
        if file.v != SCHEMA_VERSION {
            return Err(RecordError::Invalid {
                path: self.path.display().to_string(),
                detail: format!("the schema version {} is unknown", file.v),
            });
        }
        Ok(file.sessions)
    }

    /// Write the file by a temporary file and a rename, mode 0600.
    fn write(&self, sessions: &[SessionRecord]) -> Result<(), RecordError> {
        let file = RecordsFileRef {
            v: SCHEMA_VERSION,
            sessions,
        };
        let mut content =
            serde_json::to_vec_pretty(&file).map_err(|error| self.io(error.to_string()))?;
        content.push(b'\n');
        replace_file(&self.path, &content).map_err(|error| self.io(error.to_string()))
    }

    /// The error of a failed read or write.
    fn io(&self, detail: String) -> RecordError {
        RecordError::Io {
            path: self.path.display().to_string(),
            detail,
        }
    }
}

/// A LoopTier ID that no record of `records` holds: 8 hex characters.
pub fn new_id(records: &[SessionRecord]) -> Result<String, RecordError> {
    for _ in 0..ID_ATTEMPTS {
        let mut bytes = [0u8; 4];
        getrandom::fill(&mut bytes).map_err(|_| RecordError::NoId)?;
        let id: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        if !records.iter().any(|record| record.id == id) {
            return Ok(id);
        }
    }
    Err(RecordError::NoId)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// One running record of the name `name`.
    fn record(id: &str, name: &str) -> SessionRecord {
        SessionRecord {
            id: id.to_string(),
            name: name.to_string(),
            agent: "codex-work".to_string(),
            agent_type: "codex".to_string(),
            directory: "/work".to_string(),
            branch: Some("main".to_string()),
            native_id: None,
            created: 1_794_000_000_000,
            creator: Creator {
                id: "c".repeat(52),
                short_id: "cccccccc".to_string(),
                name: "desk".to_string(),
            },
            state: STATE_RUNNING.to_string(),
            process: Some(ProcessRef {
                session: "5e551010".to_string(),
                pid: 4242,
                started: 1_794_000_000_000,
                pane: 1,
            }),
        }
    }

    /// A record round-trips through the file with mode 0600.
    ///
    /// A missing file reads as no record. Two writes give two records in
    /// order, and each write calls the hook once, with the records after
    /// it. The file has mode 0600,
    /// the keys of the spec, and no temporary file stays. An update that
    /// changes nothing writes nothing and calls no hook. An `ended` record
    /// keeps no process.
    ///
    /// Falsification: drop the `changed` check of `RecordStore::update`.
    /// The read-only update then calls the hook, and the test goes RED.
    #[test]
    fn a_record_round_trips_with_mode_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().expect("a folder");
        let store = RecordStore::new(dir.path().join(FILE_NAME));
        let writes = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&writes);
        let names = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&names);
        store.set_on_change(Box::new(move |records| {
            counter.fetch_add(1, Ordering::SeqCst);
            let last: Vec<String> = records.iter().map(|record| record.name.clone()).collect();
            *seen.lock().expect("the names") = last;
        }));
        assert_eq!(store.load(), Ok(Vec::new()), "no file holds no record");
        for (id, name) in [("0a1b2c3d", "task-1"), ("4e5f6071", "task-2")] {
            store
                .update(|records| {
                    records.push(record(id, name));
                    Ok::<_, RecordError>(((), true))
                })
                .expect("the write");
        }
        let loaded = store.load().expect("the read");
        assert_eq!(
            loaded,
            vec![record("0a1b2c3d", "task-1"), record("4e5f6071", "task-2")]
        );
        assert_eq!(writes.load(Ordering::SeqCst), 2, "one hook per write");
        assert_eq!(
            *names.lock().expect("the names"),
            ["task-1", "task-2"],
            "the hook gets the records after the write"
        );
        let (again, marked) = store.load_then(|| 7).expect("the read with a call");
        assert_eq!((again, marked), (loaded.clone(), 7));
        let mode = std::fs::metadata(store.path())
            .expect("the file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(store.path()).expect("the file")).expect("JSON");
        assert_eq!(json["v"], 1);
        let first = &json["sessions"][0];
        for key in [
            "id",
            "name",
            "agent",
            "type",
            "directory",
            "branch",
            "created",
            "creator",
            "state",
            "process",
        ] {
            assert!(first.get(key).is_some(), "the record holds {key}: {first}");
        }
        assert_eq!(first["process"]["session"], "5e551010");
        assert_eq!(first["creator"]["short_id"], "cccccccc");
        let leftovers: Vec<String> = std::fs::read_dir(dir.path())
            .expect("the folder")
            .filter_map(Result::ok)
            .map(|item| item.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");

        let before = std::fs::read(store.path()).expect("the file");
        let seen = store
            .update(|records| Ok::<_, RecordError>((records.len(), false)))
            .expect("the read-only update");
        assert_eq!(seen, 2);
        assert_eq!(writes.load(Ordering::SeqCst), 2, "no write calls no hook");
        assert_eq!(std::fs::read(store.path()).expect("the file"), before);

        store
            .update(|records| {
                records[0].end();
                Ok::<_, RecordError>(((), true))
            })
            .expect("the end");
        let ended = &store.load().expect("the read")[0];
        assert!(ended.is_ended());
        assert_eq!(ended.process, None);
    }

    /// A file that does not parse gives the invalid error, and no update
    /// writes over it.
    ///
    /// Falsification: let `read` answer no record for a file that does
    /// not parse. The update then writes over the file, and the test goes
    /// RED.
    #[test]
    fn a_file_that_does_not_parse_is_kept() {
        let dir = tempfile::TempDir::new().expect("a folder");
        let path = dir.path().join(FILE_NAME);
        for content in [&b"{ not json"[..], br#"{"v": 2, "sessions": []}"#] {
            std::fs::write(&path, content).expect("the file");
            let store = RecordStore::new(path.clone());
            assert!(
                matches!(store.load(), Err(RecordError::Invalid { .. })),
                "{}",
                String::from_utf8_lossy(content)
            );
            let written = store.update(|records| {
                records.push(record("0a1b2c3d", "task-1"));
                Ok::<_, RecordError>(((), true))
            });
            assert!(matches!(written, Err(RecordError::Invalid { .. })));
            assert_eq!(std::fs::read(&path).expect("the file"), content);
        }
    }

    /// A new ID is 8 hex characters that no record holds.
    #[test]
    fn a_new_id_is_free() {
        let records = vec![record("0a1b2c3d", "task-1")];
        let id = new_id(&records).expect("an ID");
        assert_eq!(id.len(), 8);
        assert!(id.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert_ne!(id, "0a1b2c3d");
    }

    /// Writers on many threads lose no record.
    ///
    /// Eight threads each add 25 records through `update` at the same
    /// time. Every one of the 200 records is in the file at the end, once.
    ///
    /// Falsification: drop the lock of `RecordStore::update`. Two writers
    /// then read the same file, the later write drops a record, and the
    /// test goes RED.
    #[test]
    fn writers_on_many_threads_keep_every_record() {
        let dir = tempfile::TempDir::new().expect("a folder");
        let store = Arc::new(RecordStore::new(dir.path().join(FILE_NAME)));
        let threads: Vec<_> = (0..8u32)
            .map(|thread| {
                let store = Arc::clone(&store);
                std::thread::spawn(move || {
                    for index in 0..25u32 {
                        let number = thread * 1_000 + index;
                        let id = format!("{number:08x}");
                        let name = format!("task-{number}");
                        store
                            .update(|records| {
                                records.push(record(&id, &name));
                                Ok::<_, RecordError>(((), true))
                            })
                            .expect("the write");
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("the writer ends");
        }
        let loaded = store.load().expect("the read");
        let ids: std::collections::BTreeSet<&str> =
            loaded.iter().map(|record| record.id.as_str()).collect();
        assert_eq!(loaded.len(), 200, "every record is in the file");
        assert_eq!(ids.len(), 200, "each record is there once");
    }
}
