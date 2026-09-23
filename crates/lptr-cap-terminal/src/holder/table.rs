//! The session table of the holder.
//!
//! The table holds every terminal session of the holder, keyed by its
//! ID. It hands out the IDs, the default names, and the pane IDs. An ID
//! is 8 hex characters and unique while the holder runs. A pane ID is a
//! number that the holder never gives twice. A name without a request
//! is the first free number from 0, as tmux does.

use std::collections::BTreeMap;

use tokio::sync::{mpsc, watch};

use crate::holder::pane::{PaneCmd, PaneEnd};
use crate::session_msg::{ERR_NAME_IN_USE, SessionSummary};

/// The number of random draws for one free session ID.
const ID_ATTEMPTS: usize = 16;

/// The length of a session ID in hex characters.
pub const SESSION_ID_LEN: usize = 8;

/// One terminal session of the table.
#[derive(Debug)]
pub(crate) struct SessionEntry {
    /// The fields that a list answer shows.
    pub summary: SessionSummary,
    /// The pane ID.
    pub pane_id: u32,
    /// The command channel of the pane task.
    pub pane: mpsc::Sender<PaneCmd>,
    /// The end of the pane, once the pane task publishes it.
    pub ended: watch::Receiver<Option<PaneEnd>>,
}

/// The terminal sessions of one holder.
#[derive(Debug, Default)]
pub(crate) struct SessionTable {
    /// The sessions, keyed by ID.
    sessions: BTreeMap<String, SessionEntry>,
    /// The last pane ID that the table gave.
    last_pane: u32,
}

impl SessionTable {
    /// Build an empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of sessions.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Pick the name of a new session.
    ///
    /// A requested name must be free, else the answer is the code
    /// `name_in_use`. Without a request the name is the first free number
    /// from 0. The caller checked the name rules before.
    pub fn pick_name(&self, requested: Option<&str>) -> Result<String, &'static str> {
        match requested {
            Some(name) if self.name_in_use(name) => Err(ERR_NAME_IN_USE),
            Some(name) => Ok(name.to_string()),
            None => Ok((0u64..)
                .map(|number| number.to_string())
                .find(|name| !self.name_in_use(name))
                .unwrap_or_default()),
        }
    }

    /// Report whether a session holds a name.
    fn name_in_use(&self, name: &str) -> bool {
        self.sessions
            .values()
            .any(|entry| entry.summary.name == name)
    }

    /// Pick a free session ID.
    ///
    /// The ID holds four random bytes as lowercase hex. The answer is
    /// nothing when no free ID came from the random source.
    pub fn free_id(&self) -> Option<String> {
        for _ in 0..ID_ATTEMPTS {
            let mut bytes = [0u8; SESSION_ID_LEN / 2];
            getrandom::fill(&mut bytes).ok()?;
            let id: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            if !self.sessions.contains_key(&id) {
                return Some(id);
            }
        }
        None
    }

    /// Give the next pane ID. No ID comes twice while the holder runs.
    pub fn next_pane_id(&mut self) -> u32 {
        self.last_pane = self.last_pane.wrapping_add(1);
        self.last_pane
    }

    /// Add one session.
    pub fn insert(&mut self, entry: SessionEntry) {
        self.sessions.insert(entry.summary.id.clone(), entry);
    }

    /// Remove one session by ID.
    pub fn remove(&mut self, id: &str) -> Option<SessionEntry> {
        self.sessions.remove(id)
    }

    /// Find one session by ID, then by name.
    pub fn find(&self, session: &str) -> Option<&SessionEntry> {
        self.sessions.get(session).or_else(|| {
            self.sessions
                .values()
                .find(|entry| entry.summary.name == session)
        })
    }

    /// Find one session by ID, for a change.
    pub fn get_mut(&mut self, id: &str) -> Option<&mut SessionEntry> {
        self.sessions.get_mut(id)
    }

    /// The summaries of every session, in the order of creation.
    pub fn summaries(&self) -> Vec<SessionSummary> {
        let mut entries: Vec<&SessionEntry> = self.sessions.values().collect();
        entries.sort_by_key(|entry| entry.pane_id);
        entries
            .into_iter()
            .map(|entry| entry.summary.clone())
            .collect()
    }

    /// The command channels of every pane.
    pub fn pane_channels(&self) -> Vec<mpsc::Sender<PaneCmd>> {
        self.sessions
            .values()
            .map(|entry| entry.pane.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_msg::ControllerInfo;

    /// Add a session of one name to a table, with a pane that is no
    /// process.
    fn add(table: &mut SessionTable, name: &str) -> String {
        let id = table.free_id().expect("a free ID must come");
        let pane_id = table.next_pane_id();
        let (pane, _) = mpsc::channel(1);
        let (_, ended) = watch::channel(None);
        table.insert(SessionEntry {
            summary: SessionSummary {
                id: id.clone(),
                name: name.to_string(),
                shell: "/bin/sh".to_string(),
                start_dir: "/".to_string(),
                created: 0,
                creator: ControllerInfo {
                    id: String::new(),
                    short_id: String::new(),
                    name: String::new(),
                },
                shell_pid: 1,
                attached: 0,
                state: "running".to_string(),
            },
            pane_id,
            pane,
            ended,
        });
        id
    }

    /// Default names are the first free number from 0.
    ///
    /// Three unnamed sessions get `0`, `1`, and `2`. After the stop of
    /// `1`, the next unnamed session gets `1`. A requested name in use
    /// gives `name_in_use`. IDs are 8 hex characters, and pane IDs never
    /// come twice.
    ///
    /// Falsification: let `pick_name` count from the number of sessions.
    /// The fourth session then gets `3`, and the name assertion goes RED.
    #[test]
    fn first_free_number() {
        let mut table = SessionTable::new();
        let mut ids = Vec::new();
        for expected in ["0", "1", "2"] {
            let name = table.pick_name(None).expect("a default name must come");
            assert_eq!(name, expected);
            ids.push(add(&mut table, &name));
        }
        table.remove(&ids[1]).expect("session 1 must leave");
        assert_eq!(table.pick_name(None), Ok("1".to_string()));
        let again = add(&mut table, "1");
        assert_eq!(table.pick_name(None), Ok("3".to_string()));

        assert_eq!(table.pick_name(Some("2")), Err(ERR_NAME_IN_USE));
        assert_eq!(table.pick_name(Some("build")), Ok("build".to_string()));

        for id in ids.iter().chain(std::iter::once(&again)) {
            assert_eq!(id.len(), SESSION_ID_LEN);
            assert!(
                id.bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            );
        }
        let panes: Vec<u32> = table
            .summaries()
            .iter()
            .map(|summary| {
                table
                    .find(&summary.id)
                    .expect("the session must be found")
                    .pane_id
            })
            .collect();
        assert_eq!(
            panes,
            vec![1, 3, 4],
            "pane IDs keep their order and never repeat"
        );
        assert_eq!(
            table.find("1").map(|entry| entry.summary.id.clone()),
            Some(again.clone()),
            "a name finds its session"
        );
        assert_eq!(
            table.find(&again).map(|entry| entry.summary.name.clone()),
            Some("1".to_string()),
            "an ID finds its session"
        );
    }
}
