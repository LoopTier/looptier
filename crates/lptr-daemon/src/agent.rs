//! The agent capability of the Service.
//!
//! The capability itself lives in the `lptr-cap-agent` crate. This
//! module registers it as a provider and adapts the stream handle of a
//! Session to the stream trait of that crate. The stream gate gives each
//! admitted `agent` stream to [`AgentService::serve`]. The module also
//! builds the busy check of a removal over the process registry.

use std::path::Path;
use std::sync::Arc;

use lptr_cap_agent::{AgentService, AgentStream, BusyCheck, StreamGone};
use lptr_cap_files::FilesStream;

use crate::files::FilesStreamHandle;
use crate::process::registry::ProcessRegistry;
use crate::{Capability, Provider};

impl Provider for AgentService {
    fn capability(&self) -> Capability {
        Capability::Agent
    }
}

/// Build the agent capability of a Service over its data folder.
///
/// The registry is `<data-dir>/agents.json`. A removal asks the process
/// registry for the running sessions of the Agent.
pub(crate) fn service(data_dir: &Path, processes: &Arc<ProcessRegistry>) -> AgentService {
    AgentService::new(
        data_dir.join(lptr_cap_agent::registry::FILE_NAME),
        busy_check(processes),
    )
}

/// The busy check of a removal: the names of the running sessions of
/// the Agent in the mirror of the session holder.
pub(crate) fn busy_check(processes: &Arc<ProcessRegistry>) -> BusyCheck {
    let processes = Arc::clone(processes);
    Arc::new(move |id: &str| processes.agent_sessions(id))
}

/// One admitted `agent` stream of a Session.
///
/// The adapter keeps the credit rule of the files stream: a send waits
/// until the peer granted room for the body, and a read gives the
/// credit of its body back. It names the Controller of the stream by the
/// peer of the Session.
#[derive(Debug)]
pub struct AgentStreamHandle {
    /// The stream with its view of the credit.
    inner: FilesStreamHandle,
    /// The short Device ID of the authenticated Controller.
    controller_short_id: String,
}

impl AgentStreamHandle {
    /// Wrap one admitted stream of the Controller with `short_id`.
    pub fn new(inner: FilesStreamHandle, controller_short_id: String) -> Self {
        Self {
            inner,
            controller_short_id,
        }
    }
}

impl AgentStream for AgentStreamHandle {
    async fn send(&mut self, body: Vec<u8>) -> Result<(), StreamGone> {
        self.inner.send(body).await.map_err(|_| StreamGone)
    }

    async fn recv(&mut self) -> Option<Vec<u8>> {
        self.inner.recv().await
    }

    async fn close(&mut self) {
        self.inner.close().await;
    }

    async fn report_violation(&mut self) {
        self.inner.report_violation().await;
    }

    fn controller_short_id(&self) -> Option<String> {
        Some(self.controller_short_id.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::registry::{HolderEntry, ProcessKind};
    use lptr_cap_agent::{AgentError, NewAgent};

    /// One mirror row of `kind` for `agent`, with the session name `name`.
    fn agent_row(id: &str, name: &str, agent: Option<&str>, kind: ProcessKind) -> HolderEntry {
        let creator = lptr_cap_terminal::session_msg::ControllerInfo {
            id: "c".repeat(52),
            short_id: "cccccccc".to_string(),
            name: "desk".to_string(),
        };
        let summary = lptr_cap_terminal::session_msg::SessionSummary {
            id: id.to_string(),
            name: name.to_string(),
            shell: "/bin/sh".to_string(),
            start_dir: "/tmp".to_string(),
            created: 1_700_000_000_000,
            creator,
            shell_pid: 4242,
            attached: 0,
            state: "running".to_string(),
        };
        HolderEntry {
            id: id.to_string(),
            controller_id: "c".repeat(52),
            controller_short_id: "cccccccc".to_string(),
            controller_name: "desk".to_string(),
            started_at: 1_700_000_000,
            cwd: "/tmp".to_string(),
            command: "/bin/sh".to_string(),
            pid: 4242,
            session: None,
            child: false,
            handle: None,
            summary: Some(Box::new(summary)),
            kind,
            agent: agent.map(str::to_string),
        }
    }

    /// A removal is refused while a session row names the Agent.
    ///
    /// The mirror holds a row of kind `agent` for `codex-work` and a
    /// terminal row. The first removal fails with `agent_busy` and the
    /// session name, and the file keeps the entry. After the row leaves
    /// the mirror, the removal succeeds.
    ///
    /// Falsification: let `busy_check` answer an empty list. The first
    /// removal then succeeds, and the test goes RED.
    #[tokio::test]
    async fn a_removal_is_refused_while_a_session_row_names_the_agent() {
        let dir = tempfile::TempDir::new().expect("a folder");
        let processes = Arc::new(ProcessRegistry::new());
        processes.mirror_add(agent_row(
            "a9e0c001",
            "task-1",
            Some("codex-work"),
            ProcessKind::Agent,
        ));
        processes.mirror_add(agent_row("5e551010", "shell", None, ProcessKind::Terminal));
        let agent = service(dir.path(), &processes);
        agent.set_search(lptr_cap_agent::probe::SearchEnv::default());
        agent
            .add(NewAgent {
                id: "codex-work".to_string(),
                agent_type: "codex".to_string(),
                name: "Codex (work)".to_string(),
                ..NewAgent::default()
            })
            .await
            .expect("the add");
        assert_eq!(
            agent.remove("codex-work").await,
            Err(AgentError::Busy {
                id: "codex-work".to_string(),
                sessions: vec!["task-1".to_string()]
            })
        );
        let file = std::fs::read_to_string(agent.registry_path()).expect("the file");
        assert!(file.contains("codex-work"), "the entry stays: {file}");
        assert!(processes.mirror_remove("a9e0c001"));
        agent.remove("codex-work").await.expect("the removal");
        let file = std::fs::read_to_string(agent.registry_path()).expect("the file");
        assert!(!file.contains("codex-work"), "the entry is gone: {file}");
    }
}
