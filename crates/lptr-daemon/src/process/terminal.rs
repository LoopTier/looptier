//! The terminal capability of the Service.
//!
//! The capability crate owns the messages, the spawn, and the end of a
//! process group. It reaches the Session and the registry of this
//! Service through two ports. This module fills those ports and holds
//! the two log lines of one exec.
use std::path::Path;
use std::sync::Arc;

use lptr_cap_terminal::TerminalProvider;
use lptr_cap_terminal::port::{
    ExecEvent, ExecEvents, ExecStream, ProcessPort, ProcessRefused, StreamGone,
};
use lptr_cap_terminal::spawn::ExecEnd;
use lptr_identity::DeviceId;

use crate::process::registry::{ProcessKind, ProcessRegistry};
use crate::{Capability, Provider, StreamEvent, StreamHandle, StreamReceiver, StreamSender};

/// The longest part of a command that a log line holds.
///
/// The first word of a command comes from the peer. The log keeps a
/// bounded part of it, so one line stays one line. No line ever holds
/// the rest of the command.
const FIRST_WORD_LOG_LIMIT: usize = 24;

/// The terminal capability of one Service.
///
/// The value serves two roles. The provider registry holds it under the
/// terminal capability, so the stream gate admits a terminal stream.
/// The session task then gives that stream to [`TerminalService::serve`].
#[derive(Debug)]
pub struct TerminalService {
    /// The provider of the capability crate.
    provider: TerminalProvider,
    /// The process registry of the Service.
    processes: Arc<ProcessRegistry>,
}

impl TerminalService {
    /// Build the capability for the user of this process.
    ///
    /// The login shell of that user comes from its passwd entry. The
    /// Service reads it once at its start.
    pub fn new(processes: Arc<ProcessRegistry>) -> Self {
        Self {
            provider: TerminalProvider::for_service_user(),
            processes,
        }
    }

    /// The process registry that this capability writes.
    pub fn processes(&self) -> &Arc<ProcessRegistry> {
        &self.processes
    }

    /// Serve one gated stream of a peer.
    ///
    /// The Service runs its authorization gate before this call. The
    /// task ends with the command and with the stream.
    pub fn serve(self: &Arc<Self>, handle: StreamHandle, peer: DeviceId) {
        let service = Arc::clone(self);
        tokio::spawn(async move {
            let registry = RegistryPort {
                processes: Arc::clone(&service.processes),
                peer,
            };
            // The two halves of the stream come apart here. The relay
            // of the provider then waits for a send and reads the
            // stream at the same time.
            let (sender, receiver) = handle.split();
            service
                .provider
                .handle(HandleSink { sender }, HandleEvents { receiver }, registry)
                .await;
        });
    }
}

impl Provider for TerminalService {
    fn capability(&self) -> Capability {
        Capability::Terminal
    }
}

/// The event port over one handed-out stream of a Session.
struct HandleEvents {
    /// The receiving half that the session task handed out.
    receiver: StreamReceiver,
}

impl ExecEvents for HandleEvents {
    async fn recv(&mut self) -> Option<ExecEvent> {
        self.receiver.recv().await.map(|event| match event {
            StreamEvent::Data(body) => ExecEvent::Data(body),
            StreamEvent::Credit(bytes) => ExecEvent::Credit(bytes),
            StreamEvent::Closed => ExecEvent::Closed,
        })
    }
}

/// The stream port over one handed-out stream of a Session.
struct HandleSink {
    /// The sending half that the session task handed out.
    sender: StreamSender,
}

impl ExecStream for HandleSink {
    async fn send(&self, body: Vec<u8>) -> Result<(), StreamGone> {
        self.sender.send(body).await.map_err(|_| StreamGone)
    }

    async fn consumed(&self, bytes: u32) -> Result<(), StreamGone> {
        self.sender
            .grant_credit(bytes)
            .await
            .map_err(|_| StreamGone)
    }

    fn close(&self) -> impl Future<Output = ()> + Send {
        self.sender.close()
    }

    fn violation(&self) -> impl Future<Output = ()> + Send {
        self.sender.report_violation()
    }
}

/// The registry port over the process registry of the Service.
struct RegistryPort {
    /// The registry of the Service.
    processes: Arc<ProcessRegistry>,
    /// The Controller that asked for the process.
    peer: DeviceId,
}

impl ProcessPort for RegistryPort {
    fn register(&self, cwd: &Path, command: &str) -> Result<String, ProcessRefused> {
        let entry = self
            .processes
            .register(
                ProcessKind::Terminal,
                &self.peer,
                cwd.to_path_buf(),
                command.to_string(),
                lptr_trust::store::now_unix(),
            )
            .map_err(|error| ProcessRefused {
                detail: error.to_string(),
            })?;
        // The log line of the start. It holds the first word and the
        // length of the command. It never holds the command itself, and
        // it never holds one byte of the output.
        tracing::debug!(
            peer = %self.peer.short(),
            process = %entry.id,
            first = %first_word(command),
            bytes = command.len(),
            "exec start"
        );
        Ok(entry.id)
    }

    fn mark_running(&self, id: &str, pid: u32, pgid: i32) {
        self.processes.mark_running(id, pid, pgid);
    }

    fn finish(&self, id: &str) -> tokio::time::Instant {
        // An entry that left the table carries no deadline. The end of
        // its command then keeps the standard bound.
        self.processes
            .finish(id)
            .unwrap_or_else(|| tokio::time::Instant::now() + crate::process::PROCESS_END_DEADLINE)
    }

    fn remove(&self, id: &str, end: Option<ExecEnd>) {
        // The entry carries the signal of its end out of the table. A
        // caller that stopped this process reads that number.
        self.processes
            .remove_ended(id, end.and_then(ExecEnd::signal));
        // The log line of the end. It holds the exit status alone.
        tracing::debug!(
            peer = %self.peer.short(),
            process = %id,
            status = %status_word(end),
            "exec end"
        );
    }

    fn refused(&self, reason: &str) {
        // The line of a command that did not start. It holds the
        // reason of the Service. It never holds the command.
        tracing::warn!(
            peer = %self.peer.short(),
            reason = %reason,
            "exec refused"
        );
    }

    fn wait_for_end(&self, id: &str) -> impl Future<Output = tokio::time::Instant> + Send {
        // The entry of a process that no table holds needs no wait. Its
        // end is already asked.
        let entry = self.processes.get(id);
        async move {
            let Some(entry) = entry else {
                return tokio::time::Instant::now() + crate::process::PROCESS_END_DEADLINE;
            };
            // One lock holds the ask and its deadline. The wait
            // therefore answers with the deadline of that ask.
            entry.end.wait().await
        }
    }
}

/// The first word of a command, for a log line.
///
/// The word comes from the peer, so the line holds its visible form.
/// No character of that word reaches the terminal of an operator as a
/// command. The form keeps [`FIRST_WORD_LOG_LIMIT`] characters, and a
/// longer word ends with the cut mark.
fn first_word(command: &str) -> String {
    lptr_trust::sanitize::visible_for_log(
        command.split_whitespace().next().unwrap_or_default(),
        FIRST_WORD_LOG_LIMIT,
    )
}

/// The exit status of one command, for a log line.
fn status_word(end: Option<ExecEnd>) -> String {
    match end {
        Some(ExecEnd::Code(code)) => format!("code {code}"),
        Some(ExecEnd::Signal(signal)) => format!("signal {signal}"),
        None => "no process".to_string(),
    }
}
