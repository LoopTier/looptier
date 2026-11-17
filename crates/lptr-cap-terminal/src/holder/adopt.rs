//! The reaper of the adopted processes after a restart in place.
//!
//! After the exec of a restart, the shells of the panes and the shells of
//! stopped sessions that run on are children of the new image. The
//! runtime has no handle for them: it reaps only the children that it
//! started. The reaper takes their process IDs. The state keeper is a
//! child too. The resume reaps it before its answer, so it is not in the
//! set. At each
//! SIGCHLD, and once at its start, it calls `waitpid(2)` with `WNOHANG`
//! for each ID. It never calls `waitpid` with -1, so each child of the
//! runtime keeps its own status.
//!
//! The leader of an exec child is not in the set. Its job loop probes it
//! with `waitid(2)` and `WNOWAIT`, and the job reaps it after the end of
//! its group. A reap by the reaper would free the process group ID while
//! the job can still signal the group.
//!
//! One path serves Linux and macOS.

use std::collections::BTreeMap;
use std::process::ExitStatus;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;

use crate::holder::pane::AdoptedEnd;
use crate::holder::restart::Gate;
use crate::spawn::{Reaped, reap_now};

/// The process IDs that the reaper reaps, each with the watch of its end.
#[derive(Debug, Default)]
pub struct Reaper {
    /// The ends that no reap reported yet, keyed by process ID.
    waiting: Mutex<BTreeMap<u32, watch::Sender<Option<ExitStatus>>>>,
}

impl Reaper {
    /// Build a reaper with no process.
    pub fn new() -> Self {
        Self::default()
    }

    /// Take one adopted process. The answer reports its end.
    ///
    /// A second call for one ID gives a watch of the same end.
    pub fn adopt(&self, pid: u32) -> AdoptedEnd {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        waiting
            .entry(pid)
            .or_insert_with(|| watch::channel(None).0)
            .subscribe()
    }

    /// The number of processes that wait for their reap.
    pub fn waiting(&self) -> usize {
        self.waiting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Reap each adopted process that ended, and report its status.
    ///
    /// A process that still runs stays in the set. An ID that names no
    /// child of this process leaves the set. No reap ever reports it. After
    /// a wrap of the process IDs it could name a new child. Its watch then
    /// closes with no status.
    pub fn pass(&self) {
        let mut waiting = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        waiting.retain(|pid, end| match reap_now(*pid) {
            Reaped::Ended(status) => {
                end.send_replace(Some(status));
                false
            }
            Reaped::Running => true,
            Reaped::NoChild => false,
        });
    }

    /// Reap at each SIGCHLD for the life of the image, after one pass at
    /// the start. The call never ends; the runtime drops it at its end.
    ///
    /// A system that gives no SIGCHLD stream gets a poll of 100 ms. A
    /// later [`Reaper::adopt`] while this call runs joins the set.
    ///
    /// Each pass goes through `gate` as the end of an exec child does. A
    /// restart seals the gate from its quiesce to the exec. A process that
    /// ends in that time thus waits unreaped, and the holder state document
    /// names no reaped process. The new image reaps it, or this image after
    /// the undo.
    pub async fn run(&self, gate: Arc<Gate>) {
        let mut children = signal(SignalKind::child()).ok();
        loop {
            {
                let _pass = gate.child_end().await;
                self.pass();
            }
            match children.as_mut() {
                Some(stream) => {
                    if stream.recv().await.is_none() {
                        children = None;
                    }
                }
                None => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
            }
        }
    }
}
