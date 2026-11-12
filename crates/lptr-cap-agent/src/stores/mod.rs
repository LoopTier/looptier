//! The store readers: the saved sessions of an agent on its Point.
//!
//! Each agent keeps its own sessions in a store of its own. One reader
//! per Agent type reads that store. A reader never writes a file of the
//! store. [`read`] finds the store of one Agent entry and runs its
//! reader:
//!
//! - Codex keeps one rollout file per session below `<home>/sessions`
//!   (see [`codex`]).
//! - Claude Code keeps one transcript per session below
//!   `<config-dir>/projects` (see [`claude`]).
//! - Pi keeps one session file per session in its session folder, or
//!   below `<agent-dir>/sessions` (see [`pi`]).
//! - OpenCode lists its sessions itself. The reader runs its list
//!   command (see [`opencode`]).
//!
//! A custom Agent has no store.
//!
//! Four rules hold for every reader. A reader reads at most
//! [`MAX_ENTRIES`] entries. It then stops, and its answer names the
//! bound. A reader never follows a symbolic link out of the store root.
//! A reader takes a folder and a regular file alone: a FIFO, a socket,
//! and a device are no items of a store. A reader of files runs on the
//! blocking pool.
//!
//! A store that is absent or does not read gives
//! [`StoreError::Unreadable`]. Its detail is the path, or the command of
//! the OpenCode reader. A file that reads and does not parse is no
//! session: the reader skips it.

pub mod claude;
pub mod codex;
pub mod opencode;
pub mod pi;

use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};

use crate::launch;
use crate::model::{AgentEntry, AgentType, MAX_PATH_BYTES};

/// The most entries that one reader reads.
pub const MAX_ENTRIES: usize = 10_000;

/// The cause word of a read that stopped at [`MAX_ENTRIES`].
pub const CAUSE_ENTRY_BOUND: &str = "entry_bound";

/// The cause word of an OpenCode read that left record directories out.
pub const CAUSE_DIRECTORY_BOUND: &str = "directory_bound";

/// The longest native session ID, in bytes: the bound of the stream.
const MAX_ID_BYTES: usize = crate::agent_msg::MAX_TEXT_BYTES;

/// The first character of an option on a command line. No native
/// session ID starts with it.
const ID_OPTION_PREFIX: char = '-';

/// The separator of a path. No native session ID holds it.
const ID_PATH_SEPARATOR: char = '/';

/// The most bytes of one line that a reader parses.
const MAX_LINE_BYTES: u64 = 1_048_576;

/// The default home of Codex, below the home of the Service user.
const CODEX_DEFAULT_HOME: &str = ".codex";

/// The default config folder of Claude Code, below the home of the
/// Service user.
const CLAUDE_DEFAULT_DIR: &str = ".claude";

/// The default agent folder of Pi, below the home of the Service user.
const PI_DEFAULT_DIR: &str = ".pi/agent";

/// One saved session of the store of an agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SavedSession {
    /// The native session ID.
    pub native_id: String,
    /// The directory of the session, when the store names one.
    pub directory: Option<String>,
    /// The time of the session, in milliseconds since the Unix epoch,
    /// when the store names one.
    pub created: Option<u64>,
}

impl SavedSession {
    /// One saved session, when its ID fits the bounds of the stream.
    ///
    /// An ID is 1 to 256 bytes with no control character. It does not
    /// start with `-`, and it holds no `/`. The resume form puts the ID
    /// on the command line of the agent. An ID with a leading `-` would
    /// read there as an option. An ID with a `/` would read as a path. A
    /// directory that is empty or over the path bound reads as no
    /// directory.
    fn checked(native_id: &str, directory: Option<&str>, created: Option<u64>) -> Option<Self> {
        if native_id.is_empty()
            || native_id.len() > MAX_ID_BYTES
            || native_id.chars().any(char::is_control)
            || native_id.starts_with(ID_OPTION_PREFIX)
            || native_id.contains(ID_PATH_SEPARATOR)
        {
            return None;
        }
        let directory = directory
            .filter(|directory| !directory.is_empty() && directory.len() <= MAX_PATH_BYTES)
            .map(str::to_string);
        Some(Self {
            native_id: native_id.to_string(),
            directory,
            created,
        })
    }
}

/// What one read of a store gave.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoreRead {
    /// The saved sessions, newest first. A session without a time comes
    /// last.
    pub sessions: Vec<SavedSession>,
    /// The detail of the reader bound, when the read stopped at one. It
    /// is the path or the command, and one cause word in parentheses.
    pub bound: Option<String>,
}

/// Why a store gave no saved session.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The store is absent, or it did not read. The value is the path,
    /// or the command of the OpenCode reader.
    #[error("the store did not read: {0}")]
    Unreadable(String),
    /// The Agent type has no store: a custom Agent, or an unknown type.
    #[error("the Agent type {0} has no store")]
    NoStore(String),
}

impl StoreError {
    /// The stable code of the failure. The IPC and the wire carry it
    /// unchanged.
    pub fn code(&self) -> &'static str {
        lptr_ipc::ERR_STORE_UNREADABLE
    }

    /// The detail of the failure: the path, the command, or the type.
    pub fn detail(&self) -> &str {
        match self {
            StoreError::Unreadable(detail) | StoreError::NoStore(detail) => detail,
        }
    }
}

/// What a read of the store of one Agent needs from its Service.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoreEnv {
    /// The home of the Service user. The default store of a type is
    /// below it.
    pub home: Option<PathBuf>,
    /// The executable of the Agent. The OpenCode reader runs it.
    pub exec: Option<PathBuf>,
    /// The data folder of the Service. The OpenCode reader makes its
    /// empty folder there.
    pub data_dir: PathBuf,
    /// The directories of the session records of the Agent, newest
    /// record first. The OpenCode reader lists each of them. For a read
    /// of the native session IDs, they are the directories of the
    /// sessions that miss their ID.
    pub record_dirs: Vec<String>,
}

/// Whether an Agent type has a store of saved sessions.
pub fn has_store(agent_type: &AgentType) -> bool {
    matches!(
        agent_type,
        AgentType::Codex | AgentType::Claude | AgentType::Pi | AgentType::Opencode
    )
}

/// The store of one entry that is a folder of files.
#[derive(Debug, Clone, PartialEq, Eq)]
enum FileStore {
    /// The `sessions` folder of a Codex home.
    Codex(PathBuf),
    /// The `projects` folder of a Claude Code config folder.
    Claude(PathBuf),
    /// A Pi session folder: the files sit directly in it.
    PiSessionDir(PathBuf),
    /// The `sessions` folder of a Pi agent folder.
    PiDefault(PathBuf),
}

impl FileStore {
    /// Run the reader of the store.
    fn read(&self) -> Result<StoreRead, StoreError> {
        match self {
            FileStore::Codex(root) => codex::read(root),
            FileStore::Claude(root) => claude::read(root),
            FileStore::PiSessionDir(root) => pi::read_session_dir(root),
            FileStore::PiDefault(root) => pi::read_default(root),
        }
    }
}

/// The last value of one variable of a launch.
fn variable<'a>(env: &'a [(String, String)], name: &str) -> Option<&'a str> {
    env.iter()
        .rev()
        .find(|(found, _)| found == name)
        .map(|(_, value)| value.as_str())
}

/// The folder that one variable of the launch names, else a default
/// folder below the home of the Service user.
///
/// Without the variable and without a home, the error names the default
/// folder with `~`.
fn folder_of(
    env: &[(String, String)],
    name: &str,
    home: Option<&Path>,
    default: &str,
) -> Result<PathBuf, StoreError> {
    match (variable(env, name), home) {
        (Some(value), _) => Ok(PathBuf::from(value)),
        (None, Some(home)) => Ok(home.join(default)),
        (None, None) => Err(StoreError::Unreadable(format!("~/{default}"))),
    }
}

/// The file store of one entry of the types Codex, Claude Code, and Pi.
///
/// The folder of a type comes from the variable of its launch. That is
/// the typed field, else the Advanced variable of that name. Without one, the
/// folder is the default of the type below `home`. A Pi entry with a
/// session folder reads that folder alone.
fn file_store(entry: &AgentEntry, home: Option<&Path>) -> Result<FileStore, StoreError> {
    let env = launch::environment(entry);
    match entry.agent_type {
        AgentType::Codex => {
            let folder = folder_of(&env, launch::CODEX_HOME_VAR, home, CODEX_DEFAULT_HOME)?;
            Ok(FileStore::Codex(folder.join("sessions")))
        }
        AgentType::Claude => {
            let folder = folder_of(
                &env,
                launch::CLAUDE_CONFIG_DIR_VAR,
                home,
                CLAUDE_DEFAULT_DIR,
            )?;
            Ok(FileStore::Claude(folder.join("projects")))
        }
        AgentType::Pi => {
            let session_dir = entry
                .fields
                .get(launch::PI_SESSION_DIR_FIELD)
                .filter(|value| !value.is_empty());
            if let Some(session_dir) = session_dir {
                return Ok(FileStore::PiSessionDir(PathBuf::from(session_dir)));
            }
            let folder = folder_of(&env, launch::PI_AGENT_DIR_VAR, home, PI_DEFAULT_DIR)?;
            Ok(FileStore::PiDefault(folder.join("sessions")))
        }
        _ => Err(StoreError::NoStore(entry.agent_type.as_word().to_string())),
    }
}

/// Read the saved sessions of the store of one Agent entry.
///
/// The answer holds the sessions newest first. A reader of files runs
/// on the blocking pool. The OpenCode reader runs the list command of
/// the agent with the variables of its launch. A custom Agent gives
/// [`StoreError::NoStore`].
pub async fn read(entry: &AgentEntry, env: &StoreEnv) -> Result<StoreRead, StoreError> {
    read_scope(entry, env, Scope::Store).await
}

/// Read the store of one Agent entry for the native session IDs of its
/// new sessions.
///
/// `env.record_dirs` holds the directories of the sessions that miss
/// their ID, newest first. The OpenCode reader lists those directories
/// alone, one call each. A reader of files reads its store as [`read`]
/// does.
pub async fn read_for_native_ids(
    entry: &AgentEntry,
    env: &StoreEnv,
) -> Result<StoreRead, StoreError> {
    read_scope(entry, env, Scope::SessionDirs).await
}

/// How much of a store one read covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// The whole store: the read of the saved sessions.
    Store,
    /// The lists of the session directories alone: the read of a native
    /// session ID.
    SessionDirs,
}

/// Read the store of one Agent entry in one scope.
async fn read_scope(
    entry: &AgentEntry,
    env: &StoreEnv,
    scope: Scope,
) -> Result<StoreRead, StoreError> {
    let mut read = match entry.agent_type {
        AgentType::Opencode => {
            let variables = launch::environment(entry);
            match scope {
                Scope::Store => {
                    opencode::read(
                        env.exec.as_deref(),
                        &variables,
                        &env.data_dir,
                        &env.record_dirs,
                    )
                    .await?
                }
                Scope::SessionDirs => {
                    opencode::read_session_dirs(env.exec.as_deref(), &variables, &env.record_dirs)
                        .await?
                }
            }
        }
        _ => {
            let store = file_store(entry, env.home.as_deref())?;
            tokio::task::spawn_blocking(move || store.read())
                .await
                .map_err(|error| StoreError::Unreadable(error.to_string()))??
        }
    };
    newest_first(&mut read.sessions);
    Ok(read)
}

/// Sort saved sessions newest first, and keep each native ID once.
///
/// A session without a time comes last. Sessions of one time keep their
/// order. A link inside a store can show one file twice.
fn newest_first(sessions: &mut Vec<SavedSession>) {
    sessions.sort_by_key(|session| std::cmp::Reverse(session.created));
    let mut seen = std::collections::HashSet::new();
    sessions.retain(|session| seen.insert(session.native_id.clone()));
}

/// The count of the entries that one reader still reads.
#[derive(Debug)]
struct Budget {
    /// The entries left.
    left: usize,
    /// Whether the reader met an entry past the bound.
    spent: bool,
}

impl Budget {
    /// The budget of one read: [`MAX_ENTRIES`] entries.
    fn new() -> Self {
        Self {
            left: MAX_ENTRIES,
            spent: false,
        }
    }

    /// Take one entry. The answer is false at the bound: the reader then
    /// stops.
    fn take(&mut self) -> bool {
        if self.left == 0 {
            self.spent = true;
            return false;
        }
        self.left -= 1;
        true
    }

    /// The answer of a read over the store `root`.
    fn finish(self, root: &Path, sessions: Vec<SavedSession>) -> StoreRead {
        StoreRead {
            sessions,
            bound: self
                .spent
                .then(|| format!("{} ({CAUSE_ENTRY_BOUND})", root.display())),
        }
    }
}

/// The error of one path of a store that did not read.
fn unreadable(path: &Path) -> StoreError {
    StoreError::Unreadable(path.display().to_string())
}

/// The canonical form of a store root. An absent root, and a root that
/// is no folder, do not read.
fn open_root(root: &Path) -> Result<PathBuf, StoreError> {
    let canonical = root.canonicalize().map_err(|_| unreadable(root))?;
    if !canonical.is_dir() {
        return Err(unreadable(root));
    }
    Ok(canonical)
}

/// One item of a folder of a store.
#[derive(Debug)]
struct Item {
    /// The file name, as the folder holds it.
    name: String,
    /// The path of the item, inside the store root.
    path: PathBuf,
    /// Whether the item is a folder.
    is_dir: bool,
}

/// The items of one folder of a store, by name, last name first.
///
/// `root` is the canonical store root, and `folder` is inside it. A
/// symbolic link counts only when its target is inside the root. The
/// reader never follows a link out of the store. A link without a
/// target, and a name that is no UTF-8, are no items. An item is a
/// folder or a regular file. A FIFO, a socket, and a device are no
/// items: an open of a FIFO would wait for its writer. For a link, the
/// kind of its target counts. A folder that does not read gives the
/// error of its path.
fn items(root: &Path, folder: &Path) -> Result<Vec<Item>, StoreError> {
    let entries = std::fs::read_dir(folder).map_err(|_| unreadable(folder))?;
    let mut items = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| unreadable(folder))?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        let (path, is_dir, is_file) = if file_type.is_symlink() {
            let Ok(target) = entry.path().canonicalize() else {
                continue;
            };
            if !target.starts_with(root) {
                continue;
            }
            let (is_dir, is_file) = (target.is_dir(), target.is_file());
            (target, is_dir, is_file)
        } else {
            (entry.path(), file_type.is_dir(), file_type.is_file())
        };
        if !is_dir && !is_file {
            continue;
        }
        items.push(Item { name, path, is_dir });
    }
    items.sort_by(|a, b| b.name.cmp(&a.name));
    Ok(items)
}

/// Open one regular file of a store for a read.
///
/// The open never waits. An item can change between the folder scan and
/// the open. A FIFO in the place of the file would hold a plain open
/// until a writer comes. The open is thus non-blocking, and the kind of
/// the open file is checked again. A file that does not open, and an
/// item that is no regular file, give the error of the path.
fn open_regular(path: &Path) -> Result<std::fs::File, StoreError> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| unreadable(path))?;
    let regular = file.metadata().is_ok_and(|metadata| metadata.is_file());
    if regular {
        Ok(file)
    } else {
        Err(unreadable(path))
    }
}

/// The first line of one file of a store, as JSON.
///
/// A file that does not open or read gives the error of its path. A
/// first line over 1 MiB, and a line that is no JSON, give nothing. The
/// line feed at the end of a line does not count.
///
/// The read takes one byte more than the bound. A longer line thus
/// shows before the parse, and the reader refuses it. A cut at the bound
/// alone would pass a JSON value that only spaces follow.
fn first_json_line(path: &Path) -> Result<Option<serde_json::Value>, StoreError> {
    let file = open_regular(path)?;
    let mut line = Vec::new();
    std::io::BufReader::new(file.take(MAX_LINE_BYTES + 1))
        .read_until(b'\n', &mut line)
        .map_err(|_| unreadable(path))?;
    let text = line.strip_suffix(b"\n").unwrap_or(&line);
    let over = u64::try_from(text.len()).is_ok_and(|bytes| bytes > MAX_LINE_BYTES);
    if over {
        return Ok(None);
    }
    Ok(serde_json::from_slice(text).ok())
}

/// The name of a session file without its `.jsonl` ending.
fn jsonl_stem(name: &str) -> Option<&str> {
    name.strip_suffix(".jsonl").filter(|stem| !stem.is_empty())
}

/// The number of days from 1970-01-01 to a date of the civil calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let month_index = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * month_index + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The milliseconds since the Unix epoch of one RFC 3339 time.
///
/// The text is `YYYY-MM-DDThh:mm:ss`, an optional fraction, and `Z` or
/// an offset `±hh:mm`. A fraction past the milliseconds is cut. Any
/// other text, and a time before the epoch, give nothing.
pub(crate) fn rfc3339_millis(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    if !text.is_ascii() || bytes.len() < 20 {
        return None;
    }
    let number = |from: usize, to: usize| -> Option<i64> {
        let digits = &text[from..to];
        digits
            .bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| digits.parse().ok())
            .flatten()
    };
    let marks = bytes[4] == b'-'
        && bytes[7] == b'-'
        && matches!(bytes[10], b'T' | b't' | b' ')
        && bytes[13] == b':'
        && bytes[16] == b':';
    if !marks {
        return None;
    }
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    let in_range = (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 60;
    if !in_range {
        return None;
    }
    let mut rest = &text[19..];
    let mut millis = 0i64;
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction
            .bytes()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if digits == 0 {
            return None;
        }
        let mut scale = 100;
        for byte in fraction.bytes().take(digits.min(3)) {
            millis += i64::from(byte - b'0') * scale;
            scale /= 10;
        }
        rest = &fraction[digits..];
    }
    let offset_minutes = match rest {
        "Z" | "z" => 0,
        _ => {
            let offset = rest.as_bytes();
            if offset.len() != 6 || offset[3] != b':' {
                return None;
            }
            let sign = match offset[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let hours: i64 = rest[1..3].parse().ok()?;
            let minutes: i64 = rest[4..6].parse().ok()?;
            sign * (hours * 60 + minutes)
        }
    };
    let seconds = days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second
        - offset_minutes * 60;
    u64::try_from(seconds * 1_000 + millis).ok()
}

/// The time of one JSON value that holds an RFC 3339 text.
fn json_time(value: &serde_json::Value) -> Option<u64> {
    value.as_str().and_then(rfc3339_millis)
}

#[cfg(test)]
pub(crate) mod testing {
    //! The helpers of the reader tests.

    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    /// What a tree holds: each path below the root with its kind, its
    /// content, and its modification time.
    pub(crate) type Tree = BTreeMap<PathBuf, (String, Vec<u8>, Option<std::time::SystemTime>)>;

    /// Read a whole tree. A link is one item with its target text; the
    /// read never follows it.
    pub(crate) fn tree(root: &Path) -> Tree {
        let mut found = Tree::new();
        let mut folders = vec![root.to_path_buf()];
        while let Some(folder) = folders.pop() {
            let Ok(entries) = std::fs::read_dir(&folder) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                let relative = path.strip_prefix(root).expect("a path of the tree");
                let metadata = std::fs::symlink_metadata(&path).expect("the item");
                let modified = metadata.modified().ok();
                let item = if metadata.file_type().is_symlink() {
                    let target = std::fs::read_link(&path).expect("the link");
                    (
                        "link".to_string(),
                        target.display().to_string().into_bytes(),
                        None,
                    )
                } else if metadata.is_dir() {
                    folders.push(path.clone());
                    ("folder".to_string(), Vec::new(), None)
                } else {
                    (
                        "file".to_string(),
                        std::fs::read(&path).unwrap_or_default(),
                        modified,
                    )
                };
                found.insert(relative.to_path_buf(), item);
            }
        }
        found
    }

    /// Write one file and the folders above it.
    pub(crate) fn write(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("the folders");
        std::fs::write(path, text).expect("the file writes");
    }

    /// A temporary root with its canonical path.
    pub(crate) fn root() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::TempDir::new().expect("a temporary root");
        let path = dir.path().canonicalize().expect("the root resolves");
        (dir, path)
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{root, tree, write};
    use super::*;
    use std::collections::BTreeMap;

    /// One entry of a type with typed fields and Advanced variables.
    fn entry(agent_type: AgentType, fields: &[(&str, &str)], env: &[(&str, &str)]) -> AgentEntry {
        AgentEntry {
            id: format!("{}-work", agent_type.as_word()),
            agent_type,
            name: "Work".to_string(),
            exec: None,
            fields: fields
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect(),
            args: Vec::new(),
            env: env
                .iter()
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect::<BTreeMap<_, _>>(),
            created: 1_794_000_000,
        }
    }

    /// The header line of one Pi session file.
    fn pi_header(id: &str, cwd: &str) -> String {
        format!(
            "{{\"type\":\"session\",\"version\":3,\"id\":\"{id}\",\"timestamp\":\"2026-11-10T03:10:48.116Z\",\"cwd\":\"{cwd}\"}}\n"
        )
    }

    /// The first line of one Codex rollout.
    fn codex_meta(id: &str, cwd: &str) -> String {
        format!(
            "{{\"timestamp\":\"2026-11-10T03:00:28.700Z\",\"type\":\"session_meta\",\"payload\":{{\"id\":\"{id}\",\"cwd\":\"{cwd}\",\"timestamp\":\"2026-11-10T03:00:28.611Z\"}}}}\n"
        )
    }

    /// An RFC 3339 time reads as milliseconds since the epoch.
    ///
    /// The fraction is optional, and digits past the milliseconds are
    /// cut. An offset moves the time to UTC. A text of another form, and
    /// a local time without a zone, give nothing.
    ///
    /// Falsification: add the offset in `rfc3339_millis` in place of the
    /// subtraction. The time with `+08:00` then reads 16 hours late, and
    /// the test goes RED.
    #[test]
    fn an_rfc3339_time_reads_as_milliseconds() {
        assert_eq!(rfc3339_millis("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            rfc3339_millis("2026-11-10T03:00:28.611Z"),
            Some(1_794_279_628_611)
        );
        assert_eq!(
            rfc3339_millis("2026-11-10T03:00:28Z"),
            Some(1_794_279_628_000)
        );
        assert_eq!(
            rfc3339_millis("2026-11-10T03:00:28.6119999Z"),
            Some(1_794_279_628_611)
        );
        assert_eq!(
            rfc3339_millis("2026-11-10T03:00:28.6Z"),
            Some(1_794_279_628_600)
        );
        assert_eq!(
            rfc3339_millis("2026-11-10T11:00:28.611+08:00"),
            Some(1_794_279_628_611)
        );
        assert_eq!(
            rfc3339_millis("2026-11-09T19:00:28.611-08:00"),
            Some(1_794_279_628_611)
        );
        assert_eq!(
            rfc3339_millis("2024-02-29T00:00:00Z"),
            Some(1_709_164_800_000)
        );
        for bad in [
            "",
            "2026-11-10T03:00:28",
            "2026-11-09T19-00-25",
            "2026-13-10T03:00:28Z",
            "2026-11-10T03:00:28.Z",
            "2026-11-10T03:00:28+0800",
            "1969-12-31T23:59:59Z",
            "2026-11-10T03:00:2٨Z",
        ] {
            assert_eq!(rfc3339_millis(bad), None, "{bad}");
        }
    }

    /// The store of each type comes from its launch variable, else from
    /// the home of the Service user.
    ///
    /// A typed field names the folder. Without it, the Advanced variable
    /// of that name does. Without both, the folder is the default below
    /// the home. A Pi session folder is the store by itself. A custom
    /// Agent has no store, and neither has an unknown type.
    ///
    /// Falsification: let `file_store` read the Pi agent folder also
    /// when a session folder is set. The Pi store then names the
    /// `sessions` folder, and the test goes RED.
    #[test]
    fn the_store_of_each_type() {
        let home = Path::new("/home/u");
        let store =
            |agent_type, fields: &[(&str, &str)], env: &[(&str, &str)], home: Option<&Path>| {
                file_store(&entry(agent_type, fields, env), home)
            };
        assert_eq!(
            store(AgentType::Codex, &[("home", "/c")], &[], Some(home)),
            Ok(FileStore::Codex(PathBuf::from("/c/sessions")))
        );
        assert_eq!(
            store(AgentType::Codex, &[], &[("CODEX_HOME", "/adv")], Some(home)),
            Ok(FileStore::Codex(PathBuf::from("/adv/sessions")))
        );
        assert_eq!(
            store(
                AgentType::Codex,
                &[("home", "/c")],
                &[("CODEX_HOME", "/adv")],
                Some(home)
            ),
            Ok(FileStore::Codex(PathBuf::from("/c/sessions"))),
            "the typed field wins"
        );
        assert_eq!(
            store(AgentType::Codex, &[], &[], Some(home)),
            Ok(FileStore::Codex(PathBuf::from("/home/u/.codex/sessions")))
        );
        assert_eq!(
            store(AgentType::Codex, &[], &[], None),
            Err(StoreError::Unreadable("~/.codex".to_string()))
        );
        assert_eq!(
            store(AgentType::Claude, &[("config_dir", "/k")], &[], Some(home)),
            Ok(FileStore::Claude(PathBuf::from("/k/projects")))
        );
        assert_eq!(
            store(AgentType::Claude, &[], &[], Some(home)),
            Ok(FileStore::Claude(PathBuf::from("/home/u/.claude/projects")))
        );
        assert_eq!(
            store(
                AgentType::Pi,
                &[("agent_dir", "/p"), ("session_dir", "/s")],
                &[],
                Some(home)
            ),
            Ok(FileStore::PiSessionDir(PathBuf::from("/s")))
        );
        assert_eq!(
            store(AgentType::Pi, &[("agent_dir", "/p")], &[], Some(home)),
            Ok(FileStore::PiDefault(PathBuf::from("/p/sessions")))
        );
        assert_eq!(
            store(AgentType::Pi, &[], &[], Some(home)),
            Ok(FileStore::PiDefault(PathBuf::from(
                "/home/u/.pi/agent/sessions"
            )))
        );
        assert_eq!(
            store(AgentType::Custom, &[], &[], Some(home)),
            Err(StoreError::NoStore("custom".to_string()))
        );
        assert!(has_store(&AgentType::Opencode));
        assert!(!has_store(&AgentType::Custom));
        assert!(!has_store(&AgentType::Unknown("next".to_string())));
    }

    /// A read of an entry gives its sessions newest first.
    ///
    /// The entry names a Pi session folder with three files. The answer
    /// holds the three sessions in the order of their times, and a
    /// session without a time comes last. A custom entry gives the
    /// no-store error.
    ///
    /// Falsification: drop the `newest_first` call of `read`. The
    /// sessions then come by file name, and the test goes RED.
    #[tokio::test]
    async fn a_read_gives_the_sessions_newest_first() {
        let (_dir, root) = root();
        let header = |id: &str, time: &str| {
            format!(
                "{{\"type\":\"session\",\"id\":\"{id}\",\"timestamp\":\"{time}\",\"cwd\":\"/w\"}}\n"
            )
        };
        write(
            &root.join("c_old.jsonl"),
            &header("old", "2026-11-01T00:00:00Z"),
        );
        write(
            &root.join("a_new.jsonl"),
            &header("new", "2026-11-03T00:00:00Z"),
        );
        write(&root.join("b_none.jsonl"), &header("none", "no time"));
        let pi = entry(
            AgentType::Pi,
            &[("session_dir", &root.display().to_string())],
            &[],
        );
        let read = super::read(&pi, &StoreEnv::default())
            .await
            .expect("the read");
        let ids: Vec<&str> = read
            .sessions
            .iter()
            .map(|session| session.native_id.as_str())
            .collect();
        assert_eq!(ids, ["new", "old", "none"]);
        assert_eq!(read.bound, None);
        let custom = entry(AgentType::Custom, &[], &[]);
        assert_eq!(
            super::read(&custom, &StoreEnv::default()).await,
            Err(StoreError::NoStore("custom".to_string()))
        );
    }

    /// An absent root and an unreadable file do not read.
    ///
    /// Each reader names the absent root in its error. A session file of
    /// mode 0000 gives the error of its path. So does a folder of mode
    /// 0000. Each error has the code `store_unreadable`.
    ///
    /// Falsification: let `first_json_line` answer nothing for a file
    /// that does not open. The read then succeeds without the file, and
    /// the test goes RED.
    #[test]
    fn an_absent_root_and_an_unreadable_file_do_not_read() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, root) = root();
        let absent = root.join("absent");
        for read in [
            codex::read as fn(&Path) -> Result<StoreRead, StoreError>,
            claude::read,
            pi::read_session_dir,
            pi::read_default,
        ] {
            let error = read(&absent).expect_err("an absent root");
            assert_eq!(error, StoreError::Unreadable(absent.display().to_string()));
            assert_eq!(error.code(), "store_unreadable");
        }
        // A file is no store root.
        write(&root.join("plain"), "x");
        assert_eq!(
            pi::read_session_dir(&root.join("plain")),
            Err(StoreError::Unreadable(
                root.join("plain").display().to_string()
            ))
        );

        let sessions = root.join("pi");
        let locked = sessions.join("2026_locked.jsonl");
        write(&locked, &pi_header("locked", "/w"));
        write(&sessions.join("2026_open.jsonl"), &pi_header("open", "/w"));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).expect("mode");
        // A test that runs as root reads every file: it proves nothing.
        if std::fs::File::open(&locked).is_ok() {
            return;
        }
        assert_eq!(
            pi::read_session_dir(&sessions),
            Err(StoreError::Unreadable(locked.display().to_string()))
        );
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o600)).expect("mode");
        std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o000)).expect("mode");
        let folder = pi::read_session_dir(&sessions);
        std::fs::set_permissions(&sessions, std::fs::Permissions::from_mode(0o700)).expect("mode");
        assert_eq!(
            folder,
            Err(StoreError::Unreadable(sessions.display().to_string()))
        );
    }

    /// A link out of the root is not followed.
    ///
    /// A folder outside each store holds one valid session of the
    /// layout. The store holds a link to that folder, a link to that
    /// file, and a link to `/`. Each reader gives the one session of the
    /// store itself. A link that stays inside the root is followed. No
    /// reader changes the store or the outside folder.
    ///
    /// Falsification: drop the `starts_with` check of `items`. Each
    /// reader then gives the outside session too, and the test goes RED.
    #[test]
    fn a_link_out_of_the_root_is_not_followed() {
        use std::os::unix::fs::symlink;
        let (_dir, root) = root();
        let outside = root.join("outside");

        // Codex: a year folder, and a rollout file, are links.
        let codex_root = root.join("codex/sessions");
        let rollout = "rollout-2026-11-09T19-00-25-inside.jsonl";
        write(
            &codex_root.join("2026/11/09").join(rollout),
            &codex_meta("inside", "/w"),
        );
        let outside_rollout = outside.join("codex/11/09/rollout-2026-11-09T19-00-26-outside.jsonl");
        write(&outside_rollout, &codex_meta("outside", "/w"));
        symlink(outside.join("codex"), codex_root.join("2025")).expect("the folder link");
        symlink("/", codex_root.join("2024")).expect("the link to the root folder");
        symlink(
            &outside_rollout,
            codex_root.join("2026/11/09/rollout-2026-11-09T19-00-27-linked.jsonl"),
        )
        .expect("the file link");

        // Claude Code: a project folder, and a transcript, are links.
        let claude_root = root.join("claude/projects");
        write(&claude_root.join("-w/inside.jsonl"), "{\"cwd\":\"/w\"}\n");
        let outside_transcript = outside.join("claude/-o/outside.jsonl");
        write(&outside_transcript, "{\"cwd\":\"/o\"}\n");
        symlink(outside.join("claude/-o"), claude_root.join("-o")).expect("the folder link");
        symlink("/", claude_root.join("-root")).expect("the link to the root folder");
        symlink(&outside_transcript, claude_root.join("-w/linked.jsonl")).expect("the file link");

        // Pi: a path folder, and a session file, are links.
        let pi_root = root.join("pi/sessions");
        write(
            &pi_root.join("--w--/2026_inside.jsonl"),
            &pi_header("inside", "/w"),
        );
        let outside_session = outside.join("pi/2026_outside.jsonl");
        write(&outside_session, &pi_header("outside", "/o"));
        symlink(outside.join("pi"), pi_root.join("--o--")).expect("the folder link");
        symlink("/", pi_root.join("--root--")).expect("the link to the root folder");
        symlink(&outside_session, pi_root.join("--w--/2026_linked.jsonl")).expect("the file link");
        // A link inside the root is a part of the store.
        symlink(pi_root.join("--w--"), pi_root.join("--again--")).expect("the inner link");

        let before = tree(&root);
        let ids = |read: StoreRead| -> Vec<String> {
            read.sessions
                .into_iter()
                .map(|session| session.native_id)
                .collect()
        };
        assert_eq!(ids(codex::read(&codex_root).expect("codex")), ["inside"]);
        assert_eq!(ids(claude::read(&claude_root).expect("claude")), ["inside"]);
        assert_eq!(
            ids(pi::read_default(&pi_root).expect("pi")),
            ["inside", "inside"],
            "the store folder and the link to it"
        );
        assert_eq!(
            ids(pi::read_session_dir(&pi_root.join("--w--")).expect("pi")),
            ["inside"]
        );
        assert_eq!(tree(&root), before, "no reader writes a file");
    }

    /// The entry bound gives 10 000 entries and one warning.
    ///
    /// A Pi session folder holds 10 001 session files. The reader gives
    /// 10 000 sessions, and its answer names the folder with the cause
    /// `entry_bound`. A folder of exactly 10 000 files gives no bound.
    ///
    /// Falsification: let `Budget::take` always answer true. The reader
    /// then gives 10 001 sessions and no bound, and the test goes RED.
    #[test]
    fn the_entry_bound_gives_a_warning() {
        let (_dir, root) = root();
        std::fs::create_dir_all(&root).expect("the folder");
        for index in 0..=MAX_ENTRIES {
            std::fs::write(
                root.join(format!("{index:05}_s{index}.jsonl")),
                pi_header(&format!("s{index}"), "/w"),
            )
            .expect("the file writes");
        }
        let read = pi::read_session_dir(&root).expect("the read");
        assert_eq!(read.sessions.len(), MAX_ENTRIES);
        assert_eq!(
            read.bound,
            Some(format!("{} (entry_bound)", root.display()))
        );
        // The reader takes the last names first: the oldest file is out.
        assert!(
            read.sessions
                .iter()
                .all(|session| session.native_id != "s0")
        );
        std::fs::remove_file(root.join("00000_s0.jsonl")).expect("the removal");
        let read = pi::read_session_dir(&root).expect("the read");
        assert_eq!(read.sessions.len(), MAX_ENTRIES);
        assert_eq!(read.bound, None);
    }

    /// A reader parses at most 1 MiB of the first line of a file.
    ///
    /// The bound is 1 048 576 bytes. A Pi session file holds a valid
    /// header line of more than 1 MiB.
    /// The reader refuses the line, so it is no session. A header line
    /// just under the bound still reads. So does the small file beside
    /// them.
    ///
    /// Falsification: read the first line with no bound in
    /// `first_json_line`. The long header then reads as a session, and
    /// the test goes RED.
    #[test]
    fn a_first_line_over_the_bound_is_no_session() {
        let (_dir, root) = root();
        let header = |id: &str, pad: usize| {
            format!(
                "{{\"type\":\"session\",\"version\":3,\"id\":\"{id}\",\"timestamp\":\"2026-11-10T03:10:48.116Z\",\"cwd\":\"/w\",\"pad\":\"{}\"}}\n",
                "a".repeat(pad)
            )
        };
        assert_eq!(MAX_LINE_BYTES, 1_048_576);
        let bound = usize::try_from(MAX_LINE_BYTES).expect("the bound fits");
        write(&root.join("2026_small.jsonl"), &header("small", 0));
        write(&root.join("2027_long.jsonl"), &header("long", bound));
        write(
            &root.join("2028_near.jsonl"),
            &header("near", bound - 1_024),
        );
        let read = pi::read_session_dir(&root).expect("the read");
        let ids: Vec<&str> = read
            .sessions
            .iter()
            .map(|session| session.native_id.as_str())
            .collect();
        assert_eq!(ids, ["near", "small"], "the long header is no session");
    }

    /// A first line that spaces carry over the bound is no session.
    ///
    /// Each Pi session file holds a valid header, then spaces, then a
    /// line feed. The line of the file `at` is 1 048 576 bytes without
    /// its line feed: it reads. So does a line of that length at the end
    /// of a file, with no line feed. The line of the file `over` is one
    /// byte longer: it is no session. Neither is a line that more than
    /// 1 MiB of spaces follow. A cut of these lines at the bound leaves a
    /// valid JSON value. The parse alone thus does not refuse them.
    ///
    /// Falsification: read no byte past the bound in `first_json_line`.
    /// The cut lines then parse, and the test goes RED.
    #[test]
    fn a_first_line_that_spaces_carry_over_the_bound_is_no_session() {
        let (_dir, root) = root();
        let bound = usize::try_from(MAX_LINE_BYTES).expect("the bound fits");
        let header = |id: &str| {
            format!(
                "{{\"type\":\"session\",\"version\":3,\"id\":\"{id}\",\"timestamp\":\"2026-11-10T03:10:48.116Z\",\"cwd\":\"/w\"}}"
            )
        };
        // A header with spaces up to `length` bytes, and then `end`.
        let padded = |id: &str, length: usize, end: &str| {
            let head = header(id);
            format!("{head}{}{end}", " ".repeat(length - head.len()))
        };
        write(&root.join("2026_at.jsonl"), &padded("at", bound, "\n"));
        write(&root.join("2027_end.jsonl"), &padded("end", bound, ""));
        write(
            &root.join("2028_over.jsonl"),
            &padded("over", bound + 1, "\n"),
        );
        write(
            &root.join("2029_last.jsonl"),
            &padded("last", bound + 1, ""),
        );
        write(
            &root.join("2030_far.jsonl"),
            &padded("far", 2 * bound + 4_096, "\n"),
        );
        let read = pi::read_session_dir(&root).expect("the read");
        let ids: Vec<&str> = read
            .sessions
            .iter()
            .map(|session| session.native_id.as_str())
            .collect();
        assert_eq!(ids, ["end", "at"], "a line over the bound is no session");
    }

    /// A FIFO, a link to it, and a socket in a store block no reader. The
    /// good entries still show.
    ///
    /// Each of the three file stores holds one good session and one FIFO
    /// with a session file name. The Codex store also holds a link to
    /// its FIFO and a socket with a rollout name. No process writes to a
    /// FIFO, so a plain open of it would wait for ever. Each reader
    /// answers within the bound of the case with its one good session.
    /// The open of a FIFO itself gives the error of its path at once.
    ///
    /// Falsification: take every item that is no folder as a file in
    /// `items`. The readers then open the FIFO, and the test goes RED.
    #[test]
    fn a_fifo_and_a_socket_in_a_store_are_no_items() {
        let (_dir, root) = root();
        let mkfifo = |path: &Path| {
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("the folders");
            let made = std::process::Command::new("mkfifo")
                .arg(path)
                .status()
                .expect("mkfifo runs");
            assert!(made.success(), "the FIFO {}", path.display());
        };

        let codex_root = root.join("codex/sessions");
        let day = codex_root.join("2026/11/01");
        write(
            &day.join("rollout-2026-11-01T02-00-00-good.jsonl"),
            &codex_meta("good", "/w"),
        );
        let fifo = day.join("rollout-2026-11-01T02-00-09-fifo.jsonl");
        mkfifo(&fifo);
        std::os::unix::fs::symlink(&fifo, day.join("rollout-2026-11-01T02-00-10-link.jsonl"))
            .expect("the link to the FIFO");
        // A socket path has a short bound, so the socket gets its long
        // name by a rename.
        let short = root.join("s");
        let _listener = std::os::unix::net::UnixListener::bind(&short).expect("the socket");
        std::fs::rename(&short, day.join("rollout-2026-11-01T02-00-11-sock.jsonl"))
            .expect("the socket moves");

        let claude_root = root.join("claude/projects");
        write(&claude_root.join("-w/good.jsonl"), "{\"cwd\":\"/w\"}\n");
        mkfifo(&claude_root.join("-w/fifo.jsonl"));

        let pi_root = root.join("pi/sessions");
        write(
            &pi_root.join("--w--/2026_good.jsonl"),
            &pi_header("good", "/w"),
        );
        mkfifo(&pi_root.join("--w--/2027_fifo.jsonl"));

        let (answer, answers) = std::sync::mpsc::channel();
        let roots = (codex_root, claude_root, pi_root);
        std::thread::spawn(move || {
            let reads = [
                codex::read(&roots.0),
                claude::read(&roots.1),
                pi::read_default(&roots.2),
            ];
            let _ = answer.send(reads);
        });
        let reads = answers
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("no reader waits for a FIFO");
        for (read, id) in reads.into_iter().zip(["good", "good", "good"]) {
            let read = read.expect("the store reads");
            let ids: Vec<&str> = read
                .sessions
                .iter()
                .map(|session| session.native_id.as_str())
                .collect();
            assert_eq!(ids, [id], "the good session alone");
            assert_eq!(read.bound, None);
        }

        let (opened, opens) = std::sync::mpsc::channel();
        let path = fifo.clone();
        std::thread::spawn(move || {
            let _ = opened.send(open_regular(&path).map(|_| ()));
        });
        assert_eq!(
            opens
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("the open of a FIFO does not wait"),
            Err(StoreError::Unreadable(fifo.display().to_string()))
        );
    }

    /// A saved session keeps only an ID inside the bounds of the stream.
    /// An ID that reads as an option or as a path is refused too.
    ///
    /// A rollout whose name gives an ID with a leading `-` is no saved
    /// session. Neither is a Pi header whose `id` is a path. The good
    /// session of each store still shows. An ID with a `-` inside it
    /// stays.
    ///
    /// Falsification: drop the two checks of `SavedSession::checked`. The
    /// two readers then give the option and the path as IDs, and the test
    /// goes RED.
    #[test]
    fn a_saved_session_checks_its_id() {
        assert!(SavedSession::checked("", None, None).is_none());
        assert!(SavedSession::checked("a\u{7}b", None, None).is_none());
        assert!(SavedSession::checked(&"a".repeat(257), None, None).is_none());
        assert!(SavedSession::checked("-x", None, None).is_none());
        assert!(SavedSession::checked("a/b", None, None).is_none());
        assert!(SavedSession::checked("/etc/hostname", None, None).is_none());
        assert!(SavedSession::checked("0a1b-2c3d", None, None).is_some());

        let (_dir, root) = root();
        let codex_root = root.join("codex/sessions");
        let day = codex_root.join("2026/11/01");
        write(
            &day.join("rollout-2026-11-01T02-00-00-good.jsonl"),
            &codex_meta("good", "/w"),
        );
        write(
            &day.join(
                "rollout-2026-11-01T02-00-00---dangerously-bypass-approvals-and-sandbox.jsonl",
            ),
            &codex_meta("option", "/w"),
        );
        let ids = |read: StoreRead| -> Vec<String> {
            read.sessions
                .into_iter()
                .map(|session| session.native_id)
                .collect()
        };
        assert_eq!(ids(codex::read(&codex_root).expect("the read")), ["good"]);

        let pi_root = root.join("pi");
        write(&pi_root.join("2026_good.jsonl"), &pi_header("good", "/w"));
        write(
            &pi_root.join("2027_path.jsonl"),
            &pi_header("/etc/hostname", "/w"),
        );
        assert_eq!(
            ids(pi::read_session_dir(&pi_root).expect("the read")),
            ["good"]
        );

        let long = "/".repeat(MAX_PATH_BYTES + 1);
        let kept = SavedSession::checked("id", Some(&long), Some(5)).expect("the session");
        assert_eq!(kept.directory, None);
        assert_eq!(kept.created, Some(5));
    }
}
