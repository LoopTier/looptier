//! The reader of the Codex store.
//!
//! Codex keeps one rollout file per session:
//! `<home>/sessions/YYYY/MM/DD/rollout-<time>-<id>.jsonl`. The reader
//! walks the three folder levels below `sessions` and reads the first
//! line of each rollout.
//!
//! The native session ID is the part of the file name after the time.
//! The first line is the `session_meta` line. Its `payload.cwd` is the
//! directory, and its `payload.timestamp` is the time, in UTC. The time
//! of the file name and the date folders are local time without a zone,
//! so the reader does not read them as the time.
//!
//! A rollout whose first line is no `session_meta` line is no session.

use std::path::Path;

use super::{
    Budget, SavedSession, StoreError, StoreRead, first_json_line, items, json_time, jsonl_stem,
    open_root,
};

/// The start of the name of a rollout file.
const ROLLOUT_PREFIX: &str = "rollout-";

/// The length of the time in a rollout name: `YYYY-MM-DDThh-mm-ss`.
const NAME_TIME_LEN: usize = 19;

/// The `type` of the first line of a rollout.
const SESSION_META: &str = "session_meta";

/// The number of folder levels between `sessions` and the rollouts.
const DATE_LEVELS: usize = 3;

/// The native session ID of one rollout file name.
///
/// The name is `rollout-<time>-<id>.jsonl`, and the time has a fixed
/// length. Any other name gives nothing.
fn rollout_id(name: &str) -> Option<&str> {
    let rest = jsonl_stem(name)?.strip_prefix(ROLLOUT_PREFIX)?;
    let id = rest.get(NAME_TIME_LEN + 1..)?;
    (rest.as_bytes()[NAME_TIME_LEN] == b'-' && !id.is_empty()).then_some(id)
}

/// Read the saved sessions of the Codex store `root`.
///
/// `root` is the `sessions` folder of the Codex home. The later date
/// folders come first. An absent root, a folder that does not read, and
/// a rollout that does not open give [`StoreError::Unreadable`].
pub fn read(root: &Path) -> Result<StoreRead, StoreError> {
    let canonical = open_root(root)?;
    let mut budget = Budget::new();
    let mut sessions = Vec::new();
    let mut folders = vec![canonical.clone()];
    for _ in 0..DATE_LEVELS {
        let mut next = Vec::new();
        for folder in &folders {
            next.extend(
                items(&canonical, folder)?
                    .into_iter()
                    .filter(|item| item.is_dir)
                    .map(|item| item.path),
            );
        }
        folders = next;
    }
    'days: for folder in &folders {
        for item in items(&canonical, folder)? {
            let Some(id) = rollout_id(&item.name).filter(|_| !item.is_dir) else {
                continue;
            };
            if !budget.take() {
                break 'days;
            }
            let Some(meta) = first_json_line(&item.path)? else {
                continue;
            };
            if meta["type"] != SESSION_META {
                continue;
            }
            let payload = &meta["payload"];
            sessions.extend(SavedSession::checked(
                id,
                payload["cwd"].as_str(),
                json_time(&payload["timestamp"]),
            ));
        }
    }
    Ok(budget.finish(root, sessions))
}

#[cfg(test)]
mod tests {
    use super::super::testing::{root, tree, write};
    use super::*;

    /// The reader gives the ID, the directory, and the time of each
    /// rollout.
    ///
    /// The store holds two rollouts in two date folders. The ID of each
    /// is the part of its file name after the time. The directory is
    /// `payload.cwd` of the first line. The time is the UTC
    /// `payload.timestamp` of that line. It is not the time of the file
    /// name, which is eight hours earlier here. It is not the time of
    /// the line itself. A rollout without a payload time has no time. A file
    /// of another name is no rollout, and neither is a rollout whose
    /// first line is no `session_meta` line. A file one level too high
    /// is not read. The read changes no file.
    ///
    /// Falsification: read the top-level `timestamp` of the line in
    /// place of `payload.timestamp`. The first time then reads 89 ms
    /// late, and the test goes RED.
    #[test]
    fn reads_the_rollouts() {
        let (_dir, root) = root();
        let sessions = root.join("home/sessions");
        let id_a = "01a1c366-5183-75f0-b546-6992f0adec7a";
        let id_b = "01a1c367-de22-7b01-b8d3-beac3e3a7b49";
        write(
            &sessions.join(format!(
                "2026/11/09/rollout-2026-11-09T19-00-25-{id_a}.jsonl"
            )),
            concat!(
                r#"{"timestamp":"2026-11-10T03:00:28.700Z","type":"session_meta","#,
                r#""payload":{"id":"other","cwd":"/work/a","timestamp":"2026-11-10T03:00:28.611Z"}}"#,
                "\n",
                r#"{"type":"event_msg"}"#,
                "\n"
            ),
        );
        write(
            &sessions.join(format!(
                "2026/08/28/rollout-2026-08-28T06-48-47-{id_b}.jsonl"
            )),
            "{\"type\":\"session_meta\",\"payload\":{\"cwd\":\"/work/b\"}}\n",
        );
        write(
            &sessions.join("2026/11/09/notes-2026-11-09T19-00-25-x.jsonl"),
            "{\"type\":\"session_meta\",\"payload\":{\"cwd\":\"/no\"}}\n",
        );
        write(
            &sessions.join("2026/11/09/rollout-2026-11-09T19-00-30-not-meta.jsonl"),
            "{\"type\":\"event_msg\",\"payload\":{\"cwd\":\"/no\"}}\n",
        );
        write(
            &sessions.join("2026/11/09/rollout-2026-11-09T19-00-31-no-json.jsonl"),
            "not json\n",
        );
        write(
            &sessions.join("2026/11/rollout-2026-11-09T19-00-32-too-high.jsonl"),
            "{\"type\":\"session_meta\",\"payload\":{\"cwd\":\"/no\"}}\n",
        );
        let before = tree(&root);
        let read = read(&sessions).expect("the read");
        assert_eq!(
            read.sessions,
            vec![
                SavedSession {
                    native_id: id_a.to_string(),
                    directory: Some("/work/a".to_string()),
                    created: Some(1_794_279_628_611),
                },
                SavedSession {
                    native_id: id_b.to_string(),
                    directory: Some("/work/b".to_string()),
                    created: None,
                },
            ]
        );
        assert_eq!(read.bound, None);
        assert_eq!(tree(&root), before, "the read writes no file");
    }

    /// The ID of a rollout name is the part after the time.
    #[test]
    fn the_id_of_a_rollout_name() {
        assert_eq!(
            rollout_id("rollout-2026-11-09T19-00-25-01a1-b2.jsonl"),
            Some("01a1-b2")
        );
        assert_eq!(rollout_id("rollout-2026-11-09T19-00-25-.jsonl"), None);
        assert_eq!(rollout_id("rollout-2026-11-09T19-00-25.jsonl"), None);
        assert_eq!(rollout_id("rollout-2026-11-09T19-00-25-a.json"), None);
        assert_eq!(rollout_id("rollout-short.jsonl"), None);
        assert_eq!(rollout_id("other-2026-11-09T19-00-25-a.jsonl"), None);
    }
}
