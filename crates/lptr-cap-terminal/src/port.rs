//! The two ports of the terminal provider.
//!
//! The provider needs one gated stream and one process registry. Both
//! live in the Service, and this crate never names them. The Service
//! fills these two ports with thin adapters.
//!
//! Every method of a port must be cancel safe: the provider drops a
//! call that its loop does not select. A call that loses a message on
//! that drop breaks the flow of the exec.

use std::future::Future;
use std::path::Path;

use crate::spawn::ExecEnd;

/// What one gated stream reports to the provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecEvent {
    /// One message body of the peer.
    Data(Vec<u8>),
    /// The peer raised the send credit by this many bytes.
    Credit(u32),
    /// The stream is closed. No further event follows.
    Closed,
}

/// The stream of an exec ended before the call.
///
/// The Session closed, or the peer closed the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the stream of the command is gone")]
pub struct StreamGone;

/// The events of the gated stream that carries one exec.
///
/// The half is separate from [`ExecStream`]. The provider can wait for
/// a send and read the stream in one `select!`. A stalled send
/// therefore never hides the stop of the Controller.
pub trait ExecEvents: Send {
    /// Take the next event of the stream.
    ///
    /// The call returns nothing after the stream closed and every
    /// earlier event reached the provider.
    fn recv(&mut self) -> impl Future<Output = Option<ExecEvent>> + Send;
}

/// The sending half of the gated stream that carries one exec.
///
/// The Service opens the stream, runs its authorization gate, and then
/// hands the stream to the provider. The provider reads the messages of
/// the Controller and writes the answers of the Target.
pub trait ExecStream: Send + Sync {
    /// Send one message body to the peer.
    ///
    /// The call waits while the credit of the stream is empty. It fails
    /// when the stream is gone. The call must be cancel safe: a dropped
    /// call sends nothing, and the provider sends that body again.
    fn send(&self, body: Vec<u8>) -> impl Future<Output = Result<(), StreamGone>> + Send;

    /// Report the bytes of one message that the provider took.
    ///
    /// The Service gives the bytes back to the peer as credit. The
    /// provider calls this once per message.
    fn consumed(&self, bytes: u32) -> impl Future<Output = Result<(), StreamGone>> + Send;

    /// Close the stream.
    ///
    /// The Service sends the messages that the credit allows and then
    /// closes the stream.
    fn close(&self) -> impl Future<Output = ()> + Send;

    /// Report that the peer broke the protocol of the stream.
    ///
    /// The Service closes the Session of that peer.
    fn violation(&self) -> impl Future<Output = ()> + Send;
}

/// Why the registry took no entry for one command.
///
/// The Service runs a bounded number of processes. A Controller over a
/// bound gets this answer, and the Target starts no process.
#[derive(Debug, Clone, thiserror::Error)]
#[error("the registry took no entry: {detail}")]
pub struct ProcessRefused {
    /// What the registry reported. No log line carries the command.
    pub detail: String,
}

/// The process registry of the Service.
///
/// The Target registers one entry before it spawns a process, so a
/// revoke and a Service stop reach every process. The entry leaves the
/// table after the exit status is known.
pub trait ProcessPort: Send + Sync {
    /// Register one process before its spawn.
    ///
    /// The call returns the registry identifier of the entry. The entry
    /// starts without a process number.
    fn register(&self, cwd: &Path, command: &str) -> Result<String, ProcessRefused>;

    /// Record the spawn of the process.
    fn mark_running(&self, id: &str, pid: u32, pgid: i32);

    /// Record that the end of the process runs.
    ///
    /// The call returns the deadline of the whole end. The first
    /// caller records that deadline, and every later caller reads the
    /// same value. The two signals of the group, the last message of
    /// the command, and the entry of the registry keep it.
    fn finish(&self, id: &str) -> tokio::time::Instant;

    /// Drop the entry after the exit status is known.
    ///
    /// The status is nothing when no process ran.
    fn remove(&self, id: &str, end: Option<ExecEnd>);

    /// Report why one command did not start.
    ///
    /// The Service writes the reason to its log. The reason names the
    /// fault of the Service. It never holds the command, the working
    /// directory, or any other text of the peer.
    ///
    /// A port without a log writes nothing.
    fn refused(&self, reason: &str) {
        let _ = reason;
    }

    /// Wait until the Service asks this process to end.
    ///
    /// A revoke, the end of a Session, and the stop of the Service all
    /// raise that ask. The call returns at once when the entry is gone,
    /// so the provider calls it only while its entry stands.
    ///
    /// The answer is the deadline of that end. The ask records it, so
    /// the caller of the ask and the owner of the process hold one
    /// bound.
    fn wait_for_end(&self, id: &str) -> impl Future<Output = tokio::time::Instant> + Send;
}
