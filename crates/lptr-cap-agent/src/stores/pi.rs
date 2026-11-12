//! The reader of the Pi store.
//!
//! Pi keeps one session file per session. With a session folder, the
//! files sit directly in that folder. Without one, they sit in the
//! default store: `<agent-dir>/sessions/--<path>--/<time>_<id>.jsonl`.
//! The `--<path>--` folders exist in the default store alone.
//!
//! The first line of a session file is its header:
//! `{type: "session", id, version, timestamp, cwd}`. The reader takes
//! the ID, the directory, and the time from it. A file whose first line
//! is no such header is no session.

use std::path::Path;

use super::{
    Budget, Item, SavedSession, StoreError, StoreRead, first_json_line, items, json_time,
    jsonl_stem, open_root,
};

/// The `type` of the header line of a session file.
const HEADER_TYPE: &str = "session";

/// The start and the end of the name of a path folder of the default
/// store.
const PATH_FOLDER_MARK: &str = "--";

/// Whether a name is a path folder of the default store: `--<path>--`.
fn is_path_folder(name: &str) -> bool {
    name.len() > 2 * PATH_FOLDER_MARK.len()
        && name.starts_with(PATH_FOLDER_MARK)
        && name.ends_with(PATH_FOLDER_MARK)
}

/// Read the session files among the items of one folder.
///
/// The answer is false when the budget stopped the read.
fn read_files(
    files: Vec<Item>,
    budget: &mut Budget,
    sessions: &mut Vec<SavedSession>,
) -> Result<bool, StoreError> {
    for item in files {
        if item.is_dir || jsonl_stem(&item.name).is_none() {
            continue;
        }
        if !budget.take() {
            return Ok(false);
        }
        let Some(header) = first_json_line(&item.path)? else {
            continue;
        };
        if header["type"] != HEADER_TYPE {
            continue;
        }
        let Some(id) = header["id"].as_str() else {
            continue;
        };
        sessions.extend(SavedSession::checked(
            id,
            header["cwd"].as_str(),
            json_time(&header["timestamp"]),
        ));
    }
    Ok(true)
}

/// Read the saved sessions of a Pi session folder.
///
/// The session files sit directly in `root`. The reader reads no folder
/// below it.
pub fn read_session_dir(root: &Path) -> Result<StoreRead, StoreError> {
    let canonical = open_root(root)?;
    let mut budget = Budget::new();
    let mut sessions = Vec::new();
    read_files(items(&canonical, &canonical)?, &mut budget, &mut sessions)?;
    Ok(budget.finish(root, sessions))
}

/// Read the saved sessions of the default Pi store.
///
/// `root` is the `sessions` folder of the agent folder. The session
/// files sit in its `--<path>--` folders.
pub fn read_default(root: &Path) -> Result<StoreRead, StoreError> {
    let canonical = open_root(root)?;
    let mut budget = Budget::new();
    let mut sessions = Vec::new();
    for folder in items(&canonical, &canonical)? {
        if !folder.is_dir || !is_path_folder(&folder.name) {
            continue;
        }
        if !read_files(items(&canonical, &folder.path)?, &mut budget, &mut sessions)? {
            break;
        }
    }
    Ok(budget.finish(root, sessions))
}

#[cfg(test)]
mod tests {
    use super::super::testing::{root, tree, write};
    use super::*;

    /// The header line of one session file of version 3.
    fn header(id: &str, time: &str, cwd: &str) -> String {
        format!(
            "{{\"type\":\"session\",\"version\":3,\"id\":\"{id}\",\"timestamp\":\"{time}\",\"cwd\":\"{cwd}\"}}\n{{\"type\":\"message\"}}\n"
        )
    }

    /// The reader of the default store gives the ID, the directory, and
    /// the time of each header.
    ///
    /// The store holds two `--<path>--` folders with one session each.
    /// The ID, the directory, and the time come from the header line of
    /// version 3, not from the file name. A file whose first line has
    /// another `type` is skipped, and so is a header without an ID. A
    /// folder of another name is not read, and neither is a file
    /// directly in `sessions`. The read changes no file.
    ///
    /// Falsification: drop the `type` check of `read_files`. The file of
    /// the other type then gives a session, and the test goes RED.
    #[test]
    fn reads_the_headers() {
        let (_dir, root) = root();
        let sessions = root.join("agent/sessions");
        write(
            &sessions.join("--work-a--/2026-11-10T03-10-48-116Z_name-id-a.jsonl"),
            &header("01a1c36f-a", "2026-11-10T03:10:48.116Z", "/work/a"),
        );
        write(
            &sessions.join("--work-b--/2026-11-09T01-00-00-000Z_name-id-b.jsonl"),
            &header("01a1c36f-b", "2026-11-09T01:00:00.000Z", "/work/b"),
        );
        write(
            &sessions.join("--work-a--/2026-11-10T04-00-00-000Z_other.jsonl"),
            "{\"type\":\"message\",\"id\":\"no\",\"cwd\":\"/no\"}\n",
        );
        write(
            &sessions.join("--work-a--/2026-11-10T05-00-00-000Z_no-id.jsonl"),
            "{\"type\":\"session\",\"cwd\":\"/no\"}\n",
        );
        write(
            &sessions.join("plain/2026-11-10T06-00-00-000Z_plain.jsonl"),
            &header("plain", "2026-11-10T06:00:00.000Z", "/no"),
        );
        write(
            &sessions.join("2026-11-10T07-00-00-000Z_top.jsonl"),
            &header("top", "2026-11-10T07:00:00.000Z", "/no"),
        );
        let before = tree(&root);
        let read = read_default(&sessions).expect("the read");
        assert_eq!(
            read.sessions,
            vec![
                SavedSession {
                    native_id: "01a1c36f-b".to_string(),
                    directory: Some("/work/b".to_string()),
                    created: Some(1_794_186_000_000),
                },
                SavedSession {
                    native_id: "01a1c36f-a".to_string(),
                    directory: Some("/work/a".to_string()),
                    created: Some(1_794_280_248_116),
                },
            ]
        );
        assert_eq!(read.bound, None);
        assert_eq!(tree(&root), before, "the read writes no file");
    }

    /// A session folder holds its files directly, without path folders.
    ///
    /// The folder holds two session files. The reader gives both, the
    /// later file name first. A session file inside a `--<path>--`
    /// folder of the session folder is not read. That layout belongs to
    /// the default store. The default reader on the same folder gives
    /// that one session alone. The read changes no file.
    ///
    /// Falsification: let `read_session_dir` call the default reader.
    /// It then gives the session of the path folder alone, and the test
    /// goes RED.
    #[test]
    fn reads_a_session_dir_without_path_folders() {
        let (_dir, root) = root();
        let folder = root.join("pi-sessions");
        write(
            &folder.join("2026-11-10T03-10-48-116Z_a.jsonl"),
            &header("direct-a", "2026-11-10T03:10:48.116Z", "/work/a"),
        );
        write(
            &folder.join("2026-11-10T03-10-49-000Z_b.jsonl"),
            &header("direct-b", "2026-11-10T03:10:49.000Z", "/work/b"),
        );
        write(
            &folder.join("--work-c--/2026-11-10T03-10-50-000Z_c.jsonl"),
            &header("nested-c", "2026-11-10T03:10:50.000Z", "/work/c"),
        );
        let before = tree(&root);
        let ids = |read: StoreRead| -> Vec<String> {
            read.sessions
                .into_iter()
                .map(|session| session.native_id)
                .collect()
        };
        let direct = read_session_dir(&folder).expect("the read");
        assert_eq!(direct.sessions[0].directory.as_deref(), Some("/work/b"));
        assert_eq!(direct.sessions[0].created, Some(1_794_280_249_000));
        assert_eq!(ids(direct), ["direct-b", "direct-a"]);
        assert_eq!(
            ids(read_default(&folder).expect("the default read")),
            ["nested-c"]
        );
        assert_eq!(tree(&root), before, "the read writes no file");
    }
}
