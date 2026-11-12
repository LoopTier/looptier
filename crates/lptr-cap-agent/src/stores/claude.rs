//! The reader of the Claude Code store.
//!
//! Claude Code keeps one transcript per session:
//! `<config-dir>/projects/<project>/<session-id>.jsonl`. The reader
//! reads the transcripts at the first level of each project folder.
//!
//! The native session ID is the file name. The directory is the `cwd`
//! field of the first line that carries one. The format of a transcript
//! is internal to Claude Code, so that read is a best effort. It scans
//! at most [`CWD_SCAN_BYTES`] of a transcript, and it skips a line that
//! does not parse. Without a `cwd`, the directory is the name of the
//! project folder. The time is the modification time of the file.

use std::io::{BufRead, Read};
use std::path::Path;
use std::time::UNIX_EPOCH;

use super::{
    Budget, SavedSession, StoreError, StoreRead, items, jsonl_stem, open_regular, open_root,
    unreadable,
};

/// The most bytes of one transcript that the reader scans for a `cwd`.
pub const CWD_SCAN_BYTES: u64 = 1_048_576;

/// The `cwd` of the first line of a transcript that carries one.
///
/// A transcript that does not open or read gives the error of its path.
fn first_cwd(path: &Path) -> Result<Option<String>, StoreError> {
    let file = open_regular(path)?;
    let mut reader = std::io::BufReader::new(file.take(CWD_SCAN_BYTES));
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = reader
            .read_until(b'\n', &mut line)
            .map_err(|_| unreadable(path))?;
        if read == 0 {
            return Ok(None);
        }
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&line) else {
            continue;
        };
        if let Some(cwd) = value["cwd"].as_str().filter(|cwd| !cwd.is_empty()) {
            return Ok(Some(cwd.to_string()));
        }
    }
}

/// The modification time of a file, in milliseconds since the Unix
/// epoch.
fn modified_millis(path: &Path) -> Option<u64> {
    let modified = std::fs::metadata(path).ok()?.modified().ok()?;
    let elapsed = modified.duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(elapsed.as_millis()).ok()
}

/// Read the saved sessions of the Claude Code store `root`.
///
/// `root` is the `projects` folder of the config folder. An absent
/// root, a folder that does not read, and a transcript that does not
/// open give [`StoreError::Unreadable`].
pub fn read(root: &Path) -> Result<StoreRead, StoreError> {
    let canonical = open_root(root)?;
    let mut budget = Budget::new();
    let mut sessions = Vec::new();
    'projects: for project in items(&canonical, &canonical)? {
        if !project.is_dir {
            continue;
        }
        for item in items(&canonical, &project.path)? {
            let Some(id) = jsonl_stem(&item.name).filter(|_| !item.is_dir) else {
                continue;
            };
            if !budget.take() {
                break 'projects;
            }
            let directory = first_cwd(&item.path)?.unwrap_or_else(|| project.name.clone());
            sessions.extend(SavedSession::checked(
                id,
                Some(&directory),
                modified_millis(&item.path),
            ));
        }
    }
    Ok(budget.finish(root, sessions))
}

#[cfg(test)]
mod tests {
    use super::super::testing::{root, tree, write};
    use super::*;
    use std::time::Duration;

    /// The reader gives the ID, the directory, and the time of each
    /// transcript.
    ///
    /// One transcript carries `cwd` on its third line, after a line that
    /// is no JSON. Its directory is that `cwd`. One transcript carries
    /// no `cwd`: its directory is the name of its project folder. The ID
    /// of each is its file name, and the time is the modification time
    /// of the file. A file of another ending is no transcript. A
    /// transcript below a folder of a project is not read. The read
    /// changes no file.
    ///
    /// Falsification: let `first_cwd` stop at the first line that does
    /// not parse. The first directory then reads as the folder name, and
    /// the test goes RED.
    #[test]
    fn reads_the_transcripts() {
        let (_dir, root) = root();
        let projects = root.join("config/projects");
        let with_cwd = projects.join("-work-a/33333333-0000-4000-8000-000000000001.jsonl");
        write(
            &with_cwd,
            concat!(
                "{\"type\":\"summary\"}\n",
                "not json\n",
                "{\"type\":\"user\",\"cwd\":\"/work/a\",\"sessionId\":\"x\"}\n",
                "{\"type\":\"user\",\"cwd\":\"/work/later\"}\n",
            ),
        );
        let without = projects.join("-work-b/44444444-0000-4000-8000-000000000002.jsonl");
        write(
            &without,
            "{\"type\":\"summary\"}\n{\"type\":\"user\",\"cwd\":\"\"}\n",
        );
        write(&projects.join("-work-a/notes.txt"), "{\"cwd\":\"/no\"}\n");
        write(
            &projects.join("-work-a/sub/55555555.jsonl"),
            "{\"cwd\":\"/no\"}\n",
        );
        write(&projects.join("top.jsonl"), "{\"cwd\":\"/no\"}\n");
        for (path, seconds) in [(&with_cwd, 1_794_279_628u64), (&without, 1_794_000_000)] {
            std::fs::File::options()
                .write(true)
                .open(path)
                .expect("the file opens")
                .set_modified(UNIX_EPOCH + Duration::from_millis(seconds * 1_000 + 250))
                .expect("the time sets");
        }
        let before = tree(&root);
        let mut read = read(&projects).expect("the read");
        read.sessions.sort_by(|a, b| a.native_id.cmp(&b.native_id));
        assert_eq!(
            read.sessions,
            vec![
                SavedSession {
                    native_id: "33333333-0000-4000-8000-000000000001".to_string(),
                    directory: Some("/work/a".to_string()),
                    created: Some(1_794_279_628_250),
                },
                SavedSession {
                    native_id: "44444444-0000-4000-8000-000000000002".to_string(),
                    directory: Some("-work-b".to_string()),
                    created: Some(1_794_000_000_250),
                },
            ]
        );
        assert_eq!(read.bound, None);
        assert_eq!(tree(&root), before, "the read writes no file");
    }

    /// The reader scans at most 1 MiB of a transcript for a `cwd`.
    ///
    /// The first line of one transcript holds more than 1 MiB and no
    /// `cwd`. Its second line carries `cwd`. The scan ends at the bound,
    /// so the directory is the name of the project folder. A transcript
    /// whose `cwd` line starts inside the bound gives that `cwd`.
    ///
    /// Falsification: scan with no bound in `first_cwd`. The first
    /// directory then reads `/late`, and the test goes RED.
    #[test]
    fn the_cwd_scan_stops_at_its_bound() {
        let (_dir, root) = root();
        let projects = root.join("config/projects");
        let bound = usize::try_from(CWD_SCAN_BYTES).expect("the bound fits");
        let filler = |bytes: usize| format!("{{\"pad\":\"{}\"}}\n", "a".repeat(bytes));
        write(
            &projects.join("-far/late.jsonl"),
            &format!("{}{{\"cwd\":\"/late\"}}\n", filler(bound)),
        );
        write(
            &projects.join("-near/early.jsonl"),
            &format!("{}{{\"cwd\":\"/early\"}}\n", filler(bound / 2)),
        );
        let mut read = read(&projects).expect("the read");
        read.sessions.sort_by(|a, b| a.native_id.cmp(&b.native_id));
        let found: Vec<(&str, Option<&str>)> = read
            .sessions
            .iter()
            .map(|session| (session.native_id.as_str(), session.directory.as_deref()))
            .collect();
        assert_eq!(found, [("early", Some("/early")), ("late", Some("-far"))]);
    }
}
