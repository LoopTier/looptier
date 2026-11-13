//! The reader of the OpenCode store.
//!
//! OpenCode keeps its sessions in a database of its own. The reader
//! does not read that database. It runs the list command of the agent:
//! `<exec> session list --format json -n 10000`, with the variables of
//! the launch of the Agent. The answer is a JSON list. Each entry gives
//! its `id`, its `directory`, and its `created` time in milliseconds
//! since the Unix epoch.
//!
//! One list holds one project of OpenCode. A git tree is one project.
//! Every folder outside a git tree belongs to one shared project. The
//! reader thus runs the command in several folders, in this order:
//!
//! 1. A new empty folder of the Service data folder. It has no git
//!    parent, so the answer is the shared project.
//! 2. Each distinct directory of the session records of the Agent,
//!    newest record first. At most [`MAX_RECORD_DIRS`] directories get a
//!    call.
//!
//! Each call ends within [`LIST_BOUND`]. The entries merge by `id`. A
//! directory past the bound gets no call, and the answer names the
//! bound. A record directory that is no folder now gets no call.
//!
//! A call that fails gives [`StoreError::Unreadable`] with the command:
//! a start that fails, an exit code other than 0, a call past its bound,
//! and an answer that is no JSON list.
//!
//! The read for the native session ID of a new session is shorter (see
//! [`read_session_dirs`]). It runs the command in the directories of the
//! sessions that miss their ID, and in no other folder. One session thus
//! costs one call.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;

use crate::probe::RunningGroup;

use super::{
    CAUSE_DIRECTORY_BOUND, CAUSE_ENTRY_BOUND, MAX_ENTRIES, SavedSession, StoreError, StoreRead,
};

/// The arguments of the list command.
pub const LIST_ARGS: [&str; 6] = ["session", "list", "--format", "json", "-n", "10000"];

/// The bound of one call of the list command.
pub const LIST_BOUND: Duration = Duration::from_secs(10);

/// The most record directories that get a call.
pub const MAX_RECORD_DIRS: usize = 16;

/// The name of the executable in the command text, when no path is
/// known.
const PROGRAM_NAME: &str = "opencode";

/// The start of the name of the empty folder of a read.
const EMPTY_FOLDER_PREFIX: &str = "opencode-list-";

/// The most bytes of one answer that the reader keeps.
const MAX_ANSWER_BYTES: u64 = 16 * 1_048_576;

/// The longest wait for the end of a killed call.
const REAP_BOUND: Duration = Duration::from_secs(1);

/// The text of the list command of one executable.
fn command_text(exec: Option<&Path>) -> String {
    let program = exec.map_or_else(
        || PROGRAM_NAME.to_string(),
        |exec| exec.display().to_string(),
    );
    format!("{program} {}", LIST_ARGS.join(" "))
}

/// A new empty folder of the data folder. The drop removes it.
#[derive(Debug)]
struct EmptyFolder(PathBuf);

impl EmptyFolder {
    /// Make a folder of mode 0700 with a random name in `data_dir`.
    fn new(data_dir: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let mut bytes = [0u8; 4];
        getrandom::fill(&mut bytes).map_err(|error| std::io::Error::other(error.to_string()))?;
        let name: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = data_dir.join(format!("{EMPTY_FOLDER_PREFIX}{name}"));
        std::fs::DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self(path))
    }
}

impl Drop for EmptyFolder {
    fn drop(&mut self) {
        // The folder is the one that `new` made. The agent can leave a
        // file in it, so the removal takes its content too.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run the list command once in `folder`, and parse its answer.
///
/// The process gets the environment of the Service and the variables of
/// the launch. It runs in a process group of its own. At `bound` the
/// call ends that group with SIGKILL. So does a drop of the call before
/// its end. Every failure answers nothing.
async fn list_in(
    exec: &Path,
    variables: &[(String, String)],
    folder: &Path,
    bound: Duration,
) -> Option<Vec<SavedSession>> {
    let mut command = tokio::process::Command::new(exec);
    command
        .args(LIST_ARGS)
        .envs(variables.iter().map(|(name, value)| (name, value)))
        .current_dir(folder)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .kill_on_drop(true);
    let mut child = command.spawn().ok()?;
    // The guard comes after the child, so it drops first. The child is
    // then not reaped yet, and its ID still names its group.
    let mut group = RunningGroup::of(&child, libc::SIGKILL);
    let stdout = child.stdout.take()?;
    let ended = tokio::time::timeout(bound, async {
        let mut answer = Vec::new();
        let read = stdout
            .take(MAX_ANSWER_BYTES + 1)
            .read_to_end(&mut answer)
            .await;
        (read, answer, child.wait().await)
    })
    .await;
    let (read, answer, status) = match ended {
        Ok(ended) => {
            group.reaped();
            ended
        }
        Err(_) => {
            group.end();
            let _ = tokio::time::timeout(REAP_BOUND, child.wait()).await;
            return None;
        }
    };
    let over = u64::try_from(answer.len()).is_ok_and(|len| len > MAX_ANSWER_BYTES);
    if read.is_err() || over || !status.ok()?.success() {
        return None;
    }
    parse(&answer)
}

/// The saved sessions of one answer of the list command.
///
/// The answer is a JSON list of objects. An entry without a usable `id`
/// is left out. An answer of another form gives nothing.
fn parse(answer: &[u8]) -> Option<Vec<SavedSession>> {
    let entries: Vec<serde_json::Value> = serde_json::from_slice(answer).ok()?;
    Some(
        entries
            .iter()
            .filter_map(|entry| {
                SavedSession::checked(
                    entry["id"].as_str()?,
                    entry["directory"].as_str(),
                    entry["created"].as_u64(),
                )
            })
            .collect(),
    )
}

/// Read the saved sessions of the OpenCode store of one Agent.
///
/// `exec` is the executable of the Agent, and `variables` are the
/// variables of its launch. `record_dirs` holds the directories of the
/// session records of the Agent, newest record first. An Agent without
/// an executable does not read.
pub async fn read(
    exec: Option<&Path>,
    variables: &[(String, String)],
    data_dir: &Path,
    record_dirs: &[String],
) -> Result<StoreRead, StoreError> {
    read_within(exec, variables, Some(data_dir), record_dirs, LIST_BOUND).await
}

/// Read the list of the session directories alone.
///
/// The read serves the native session ID of a new session. `dirs` holds
/// the directories of the sessions that miss their ID, newest first.
/// Each distinct directory gets one call, at most [`MAX_RECORD_DIRS`] of
/// them. No call runs in an empty folder: the entry of a session is in
/// the list of its own directory.
pub async fn read_session_dirs(
    exec: Option<&Path>,
    variables: &[(String, String)],
    dirs: &[String],
) -> Result<StoreRead, StoreError> {
    read_within(exec, variables, None, dirs, LIST_BOUND).await
}

/// Read the store with one bound per call. A test sets a short bound.
///
/// With a data folder the first call runs in a new empty folder of it.
/// Without one the calls run in `record_dirs` alone.
async fn read_within(
    exec: Option<&Path>,
    variables: &[(String, String)],
    data_dir: Option<&Path>,
    record_dirs: &[String],
    bound: Duration,
) -> Result<StoreRead, StoreError> {
    let command = command_text(exec);
    let failed = || StoreError::Unreadable(command.clone());
    let exec = exec.ok_or_else(failed)?;
    let mut sessions: Vec<SavedSession> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut cause = None;
    let mut merge = |listed: Vec<SavedSession>, cause: &mut Option<&'static str>| {
        for session in listed {
            if seen.contains(&session.native_id) {
                continue;
            }
            if sessions.len() == MAX_ENTRIES {
                cause.get_or_insert(CAUSE_ENTRY_BOUND);
                return;
            }
            seen.insert(session.native_id.clone());
            sessions.push(session);
        }
    };
    if let Some(data_dir) = data_dir {
        let empty = EmptyFolder::new(data_dir).map_err(|_| failed())?;
        let listed = list_in(exec, variables, &empty.0, bound)
            .await
            .ok_or_else(failed)?;
        merge(listed, &mut cause);
    }
    let mut called: Vec<&str> = Vec::new();
    for directory in record_dirs {
        if called.contains(&directory.as_str()) || !Path::new(directory).is_dir() {
            continue;
        }
        if called.len() == MAX_RECORD_DIRS {
            cause.get_or_insert(CAUSE_DIRECTORY_BOUND);
            break;
        }
        called.push(directory);
        let listed = list_in(exec, variables, Path::new(directory), bound)
            .await
            .ok_or_else(failed)?;
        merge(listed, &mut cause);
    }
    Ok(StoreRead {
        sessions,
        bound: cause.map(|cause| format!("{command} ({cause})")),
    })
}

#[cfg(test)]
mod tests {
    use super::super::testing::{root, tree, write};
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The variable that makes the fake exit at once.
    const WARM_VAR: &str = "LPTR_TEST_WARM";

    /// A fake OpenCode that answers its list per working folder.
    ///
    /// Each call adds one line to the file `calls` of its folder. The
    /// line holds the working folder and the count of the items in it.
    /// The arguments and the variable of the launch follow. The answer is the file
    /// `answers/<name>.json`, where `<name>` is the last part of the
    /// working folder. A folder without such a file gets `global.json`.
    /// The file `exit` holds another exit code, and the file `sleep`
    /// holds a wait in seconds before the answer. Each call adds its
    /// process ID to the file `pids`. That ID is also its process group.
    /// With the variable [`WARM_VAR`] set, the fake exits 0 at once and
    /// records nothing.
    const FAKE: &str = r#"#!/bin/sh
here='@HERE@'
[ -n "${LPTR_TEST_WARM-}" ] && exit 0
count=$(ls -A | wc -l)
printf '%s|%s|%s|%s\n' "$PWD" "$((count))" "$*" "${OPENCODE_CONFIG-}" >> "$here/calls"
echo $$ >> "$here/pids"
if [ -f "$here/keep-term" ]; then trap '' TERM; fi
if [ -f "$here/sleep" ]; then sleep "$(cat "$here/sleep")"; fi
if [ -f "$here/exit" ]; then exit "$(cat "$here/exit")"; fi
name=$(basename "$PWD")
if [ -f "$here/answers/$name.json" ]; then cat "$here/answers/$name.json"; else cat "$here/answers/global.json"; fi
"#;

    /// One case: the fake, the data folder, and the work folders.
    struct Case {
        /// The temporary root.
        _dir: tempfile::TempDir,
        /// The canonical root.
        root: PathBuf,
        /// The fake executable.
        exec: PathBuf,
    }

    impl Case {
        /// Write the fake and an empty data folder.
        fn new() -> Self {
            let (dir, root) = root();
            let here = root.join("fake");
            let exec = here.join("opencode");
            let text = here.display().to_string();
            assert!(!text.contains('\''), "the test path holds no quote: {text}");
            write(&exec, &FAKE.replace("@HERE@", &text));
            std::fs::set_permissions(&exec, std::fs::Permissions::from_mode(0o755))
                .expect("the mode");
            // macOS checks a new script at its first start, and those
            // checks wait in one queue. The fake thus starts once here,
            // before the bound of a case runs.
            let warm = std::process::Command::new(&exec)
                .env(WARM_VAR, "1")
                .stdin(std::process::Stdio::null())
                .status()
                .expect("the fake starts");
            assert!(warm.success(), "the first start of the fake: {warm}");
            std::fs::create_dir_all(root.join("data")).expect("the data folder");
            Self {
                _dir: dir,
                root,
                exec,
            }
        }

        /// Write the answer of one working folder name.
        fn answer(&self, name: &str, json: &str) {
            write(&self.root.join(format!("fake/answers/{name}.json")), json);
        }

        /// Write one control file of the fake.
        fn control(&self, name: &str, text: &str) {
            write(&self.root.join("fake").join(name), text);
        }

        /// One work folder, made on first use.
        fn work(&self, name: &str) -> String {
            let path = self.root.join("work").join(name);
            std::fs::create_dir_all(&path).expect("the work folder");
            path.display().to_string()
        }

        /// The calls of the fake: the folder, the item count, the
        /// arguments, and the variable.
        fn calls(&self) -> Vec<Vec<String>> {
            std::fs::read_to_string(self.root.join("fake/calls"))
                .unwrap_or_default()
                .lines()
                .map(|line| line.split('|').map(str::to_string).collect())
                .collect()
        }

        /// Run the reader with the variable of the launch.
        async fn read(&self, dirs: &[String], bound: Duration) -> Result<StoreRead, StoreError> {
            let variables = vec![("OPENCODE_CONFIG".to_string(), "/etc/oc.json".to_string())];
            read_within(
                Some(&self.exec),
                &variables,
                Some(&self.root.join("data")),
                dirs,
                bound,
            )
            .await
        }

        /// The text of the list command of the fake.
        fn command(&self) -> String {
            format!(
                "{} session list --format json -n 10000",
                self.exec.display()
            )
        }
    }

    /// One entry of an answer, with the fields of the real list.
    fn entry(id: &str, directory: &str, created: u64) -> String {
        format!(
            "{{\"id\":\"{id}\",\"title\":\"t\",\"updated\":{},\"created\":{created},\"projectId\":\"global\",\"directory\":\"{directory}\"}}",
            created + 5
        )
    }

    /// The reader gives the ID, the directory, and the time of each
    /// entry of the JSON answer.
    ///
    /// The answer holds two entries with the fields of the real list.
    /// The ID is `id`, the directory is `directory`, and the time is
    /// `created` in milliseconds, not `updated`. An entry without an ID
    /// is left out. The read changes no file of the data folder: its
    /// empty folder is gone at the end.
    ///
    /// Falsification: read `updated` in place of `created` in `parse`.
    /// Each time then reads 5 ms late, and the test goes RED.
    #[tokio::test]
    async fn reads_the_json() {
        let case = Case::new();
        case.answer(
            "global",
            &format!(
                "[{},{},{{\"directory\":\"/no-id\",\"created\":1}}]",
                entry("ses_a", "/work/a", 1_794_279_628_611),
                entry("ses_b", "/work/b", 1_794_000_000_000)
            ),
        );
        let before = tree(&case.root.join("data"));
        let read = case.read(&[], LIST_BOUND).await.expect("the read");
        assert_eq!(
            read.sessions,
            vec![
                SavedSession {
                    native_id: "ses_a".to_string(),
                    directory: Some("/work/a".to_string()),
                    created: Some(1_794_279_628_611),
                },
                SavedSession {
                    native_id: "ses_b".to_string(),
                    directory: Some("/work/b".to_string()),
                    created: Some(1_794_000_000_000),
                },
            ]
        );
        assert_eq!(read.bound, None);
        assert_eq!(
            tree(&case.root.join("data")),
            before,
            "the read leaves no file"
        );
    }

    /// The reader calls an empty folder first, then the record
    /// directories.
    ///
    /// The Agent has 17 record directories, and one of them comes twice.
    /// The first call runs in a new folder of the data folder. That
    /// folder is empty, and no folder of the case above it holds `.git`.
    /// The next 16
    /// calls run in the first 16 distinct record directories, in the
    /// given order. Each call has the arguments `session list --format
    /// json -n 10000` and the variable of the launch. The seventeenth
    /// directory gets no call, and the answer names the directory bound.
    /// A record directory that is no folder gets no call and takes no
    /// place of the 16. One entry comes in two answers, and the result
    /// holds it once. The empty folder is gone after the read.
    ///
    /// Falsification: run the record directories before the empty
    /// folder in `read_within`. The first call then runs in a record
    /// directory, and the test goes RED.
    #[tokio::test]
    async fn calls_the_empty_folder_then_the_record_folders() {
        let case = Case::new();
        case.answer(
            "global",
            &format!(
                "[{},{}]",
                entry("ses_shared", "/plain", 30),
                entry("ses_global", "/plain", 20)
            ),
        );
        case.answer(
            "d01",
            &format!(
                "[{},{}]",
                entry("ses_shared", "/plain", 30),
                entry("ses_d01", "/work/d01", 10)
            ),
        );
        case.answer("d16", &format!("[{}]", entry("ses_d16", "/work/d16", 5)));
        case.answer("d17", &format!("[{}]", entry("ses_d17", "/work/d17", 4)));
        let mut dirs: Vec<String> = vec![case.work("d01"), case.work("d02")];
        // A directory that comes again, and one that is no folder now.
        dirs.push(case.work("d01"));
        dirs.push(case.root.join("work/gone").display().to_string());
        for index in 3..=17 {
            dirs.push(case.work(&format!("d{index:02}")));
        }
        let before = tree(&case.root.join("data"));
        let read = case.read(&dirs, LIST_BOUND).await.expect("the read");

        let calls = case.calls();
        assert_eq!(calls.len(), 17, "one empty folder and 16 directories");
        let first = Path::new(&calls[0][0]);
        assert_eq!(
            first.parent(),
            Some(case.root.join("data").as_path()),
            "the first call runs in a folder of the data folder"
        );
        assert_eq!(calls[0][1], "0", "the folder of the first call is empty");
        // The folders above the root of the case belong to the host.
        assert!(
            first
                .ancestors()
                .take_while(|folder| folder.starts_with(&case.root))
                .all(|folder| !folder.join(".git").exists()),
            "no folder from the first call up to the root is a git tree"
        );
        assert!(!first.exists(), "the empty folder is gone");
        let expected: Vec<String> = (1..=16)
            .map(|index| case.work(&format!("d{index:02}")))
            .collect();
        let called: Vec<String> = calls[1..].iter().map(|call| call[0].clone()).collect();
        assert_eq!(called, expected, "16 directories, in the given order");
        for call in &calls {
            assert_eq!(call[2], "session list --format json -n 10000");
            assert_eq!(call[3], "/etc/oc.json", "the variable of the launch");
        }
        let ids: Vec<&str> = read
            .sessions
            .iter()
            .map(|session| session.native_id.as_str())
            .collect();
        assert_eq!(
            ids,
            ["ses_shared", "ses_global", "ses_d01", "ses_d16"],
            "the shared entry comes once, and the seventeenth directory gives none"
        );
        assert_eq!(
            read.bound,
            Some(format!("{} (directory_bound)", case.command()))
        );
        assert_eq!(
            tree(&case.root.join("data")),
            before,
            "the read leaves no file"
        );
    }

    /// The read for a native session ID calls the session directories
    /// alone.
    ///
    /// Two sessions miss their ID, in two directories. One directory
    /// comes twice. The read runs two calls: one in each directory, in
    /// the given order. No call runs in a folder of the data folder, and
    /// the data folder stays empty. Each call has the list arguments and
    /// the variable of the launch. The entries of both answers come back.
    /// A call that fails gives the command as the unreadable store.
    ///
    /// Falsification: let `read_session_dirs` call the empty folder too.
    /// The read then runs three calls, and the test goes RED.
    #[tokio::test]
    async fn the_native_id_read_calls_the_session_directories_alone() {
        let case = Case::new();
        case.answer("global", &format!("[{}]", entry("ses_global", "/plain", 9)));
        case.answer("s1", &format!("[{}]", entry("ses_one", "/work/s1", 30)));
        case.answer("s2", &format!("[{}]", entry("ses_two", "/work/s2", 20)));
        let dirs = vec![case.work("s1"), case.work("s2"), case.work("s1")];
        let variables = vec![("OPENCODE_CONFIG".to_string(), "/etc/oc.json".to_string())];
        let read = read_session_dirs(Some(&case.exec), &variables, &dirs)
            .await
            .expect("the read");

        let calls = case.calls();
        let called: Vec<&str> = calls.iter().map(|call| call[0].as_str()).collect();
        assert_eq!(called, [case.work("s1"), case.work("s2")]);
        for call in &calls {
            assert_eq!(call[2], "session list --format json -n 10000");
            assert_eq!(call[3], "/etc/oc.json", "the variable of the launch");
        }
        let ids: Vec<&str> = read
            .sessions
            .iter()
            .map(|session| session.native_id.as_str())
            .collect();
        assert_eq!(ids, ["ses_one", "ses_two"]);
        assert_eq!(read.bound, None);
        let left: Vec<_> = std::fs::read_dir(case.root.join("data"))
            .expect("the data folder")
            .flatten()
            .collect();
        assert!(left.is_empty(), "{left:?}");

        case.control("exit", "1");
        assert_eq!(
            read_session_dirs(Some(&case.exec), &variables, &dirs).await,
            Err(StoreError::Unreadable(case.command()))
        );
    }

    /// A list call that fails gives the command as the unreadable store.
    ///
    /// Three failures each give the error with the command text. They
    /// are an exit code 1, an answer that is no JSON list, and a call
    /// past its bound. So does an
    /// Agent without an executable. A failed call in a record directory
    /// fails the read too. The call past its bound ends within that
    /// bound, and its empty folder is gone.
    ///
    /// Falsification: let `list_in` take a failed exit as an empty
    /// list. The read with exit 1 then succeeds, and the test goes RED.
    #[tokio::test]
    async fn a_failed_list_is_unreadable() {
        let case = Case::new();
        let unreadable = Err(StoreError::Unreadable(case.command()));
        case.answer("global", "[]");
        case.control("exit", "1");
        assert_eq!(case.read(&[], LIST_BOUND).await, unreadable);
        std::fs::remove_file(case.root.join("fake/exit")).expect("the removal");

        case.answer("global", "{\"sessions\":[]}");
        assert_eq!(case.read(&[], LIST_BOUND).await, unreadable);

        case.answer("global", "[]");
        case.answer("bad", "not json");
        assert_eq!(case.read(&[case.work("bad")], LIST_BOUND).await, unreadable);

        case.control("sleep", "5");
        let started = std::time::Instant::now();
        assert_eq!(case.read(&[], Duration::from_millis(300)).await, unreadable);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        let left: Vec<_> = std::fs::read_dir(case.root.join("data"))
            .expect("the data folder")
            .flatten()
            .collect();
        assert!(left.is_empty(), "{left:?}");

        let variables: Vec<(String, String)> = Vec::new();
        assert_eq!(
            read(None, &variables, &case.root.join("data"), &[]).await,
            Err(StoreError::Unreadable(
                "opencode session list --format json -n 10000".to_string()
            ))
        );
    }

    /// An answer of the list command over 16 MiB is refused.
    ///
    /// The answer is a valid JSON list with one entry, and line feeds
    /// after it. Its length is a few bytes over the bound. The read keeps
    /// the bound and one byte, and that part alone is valid JSON. The
    /// reader still gives the command as the unreadable store. The same
    /// answer with fewer line feeds, just under the bound, reads its
    /// entry.
    ///
    /// Falsification: drop the length check of `list_in`. The long answer
    /// then reads as one entry, and the test goes RED.
    #[tokio::test]
    async fn an_answer_over_the_bound_is_unreadable() {
        let case = Case::new();
        let bound = usize::try_from(MAX_ANSWER_BYTES).expect("the bound fits");
        let list = format!("[{}]", entry("ses_a", "/work/a", 5));
        let answer = |length: usize| {
            let mut bytes = list.clone().into_bytes();
            bytes.resize(length, b'\n');
            bytes
        };
        let path = case.root.join("fake/answers/global.json");
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("the folders");

        std::fs::write(&path, answer(bound + 16)).expect("the long answer");
        assert_eq!(
            case.read(&[], LIST_BOUND).await,
            Err(StoreError::Unreadable(case.command()))
        );

        std::fs::write(&path, answer(bound - 16)).expect("the answer under the bound");
        let read = case.read(&[], LIST_BOUND).await.expect("the read");
        assert_eq!(read.sessions.len(), 1);
        assert_eq!(read.sessions[0].native_id, "ses_a");
    }

    /// The list call of the product ends at its bound of 10 s.
    ///
    /// The fake waits 30 s before its answer. The read of the product
    /// gives the command as the unreadable store after 10 s, and well
    /// before 30 s. So does the read of the session directories.
    ///
    /// Falsification: give `read` a bound of one hour. The read then ends
    /// with the fake after 30 s, and the test goes RED.
    #[tokio::test]
    async fn the_list_call_of_the_product_ends_at_ten_seconds() {
        let case = Case::new();
        case.answer("global", "[]");
        case.control("sleep", "30");
        assert_eq!(LIST_BOUND, Duration::from_secs(10));
        let variables: Vec<(String, String)> = Vec::new();
        let data_dir = case.root.join("data");
        let dirs = vec![case.work("s1")];

        let started = std::time::Instant::now();
        let (whole, session_dirs) = tokio::join!(
            read(Some(&case.exec), &variables, &data_dir, &[]),
            read_session_dirs(Some(&case.exec), &variables, &dirs),
        );
        let elapsed = started.elapsed();
        assert_eq!(whole, Err(StoreError::Unreadable(case.command())));
        assert_eq!(session_dirs, Err(StoreError::Unreadable(case.command())));
        assert!(elapsed >= Duration::from_secs(10), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
    }

    /// The processes of one process group, as `pgrep` lists them.
    fn group_members(group: &str) -> Vec<String> {
        let output = std::process::Command::new("pgrep")
            .args(["-g", group])
            .output()
            .expect("pgrep runs");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// A list call past its bound leaves no process.
    ///
    /// The fake waits 300 s in a child process. The fake and its child
    /// ignore SIGTERM. The bound of the call is 2 s. The read gives the
    /// command as the unreadable store. The process group of the call
    /// then holds no process: SIGKILL ended the fake and its child.
    ///
    /// Falsification: let `list_in` end no process group at its bound.
    /// The child of the fake then runs on, and the test goes RED. So
    /// does a guard that sends SIGTERM.
    #[tokio::test]
    async fn a_list_call_past_its_bound_ends_its_process_group() {
        let case = Case::new();
        case.answer("global", "[]");
        case.control("sleep", "300");
        case.control("keep-term", "");
        assert_eq!(
            case.read(&[], Duration::from_secs(2)).await,
            Err(StoreError::Unreadable(case.command()))
        );
        let pids = std::fs::read_to_string(case.root.join("fake/pids")).unwrap_or_default();
        let group = pids.lines().next().expect("the call started").to_string();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut left = group_members(&group);
        while !left.is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
            left = group_members(&group);
        }
        // A process that is left gets SIGKILL here, so the case leaves none.
        for pid in &left {
            let _ = std::process::Command::new("kill")
                .args(["-KILL", pid])
                .status();
        }
        assert!(left.is_empty(), "the group holds {left:?}");
    }

    /// A list call that is dropped before its end leaves no process.
    ///
    /// The fake waits 300 s in a child process. The read runs as a task.
    /// The case stops that task after the call started, as a stop of the
    /// Service does. The process group of the call then holds no process:
    /// the fake and its child are gone.
    ///
    /// Falsification: drop the guard of the process group in `list_in`.
    /// The child of the fake then runs on, and the test goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_list_call_ends_its_process_group() {
        let case = Case::new();
        case.answer("global", "[]");
        case.control("sleep", "300");
        let exec = case.exec.clone();
        let data_dir = case.root.join("data");
        let task = tokio::spawn(async move {
            let variables: Vec<(String, String)> = Vec::new();
            read(Some(&exec), &variables, &data_dir, &[]).await
        });
        let pids = case.root.join("fake/pids");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let group = loop {
            let text = std::fs::read_to_string(&pids).unwrap_or_default();
            if let Some(pid) = text.lines().next() {
                break pid.to_string();
            }
            assert!(std::time::Instant::now() < deadline, "the call starts");
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        // The fake starts its child a moment after it wrote its ID.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while group_members(&group).len() < 2 {
            assert!(std::time::Instant::now() < deadline, "the child starts");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        task.abort();
        assert!(task.await.is_err(), "the task is stopped");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut left = group_members(&group);
        while !left.is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
            left = group_members(&group);
        }
        // A process that is left gets SIGKILL here, so the case leaves none.
        for pid in &left {
            let _ = std::process::Command::new("kill")
                .args(["-KILL", pid])
                .status();
        }
        assert!(left.is_empty(), "the group holds {left:?}");
    }
}
