//! The files capability of the Service.
//!
//! The capability itself lives in the `lptr-cap-files` crate. This
//! module registers it as a provider and adapts the stream handle of a
//! Session to the stream trait of that crate. The stream gate gives each
//! admitted `files` stream to [`FilesService::serve`].

use std::collections::VecDeque;

use lptr_cap_files::files_msg::ControllerInfo;
use lptr_cap_files::{FilesService, FilesStream, StreamGone};
use lptr_proto::{INITIAL_STREAM_CREDIT, data_charge};

use crate::{Capability, Provider, StreamEvent, StreamHandle};

impl Provider for FilesService {
    fn capability(&self) -> Capability {
        Capability::Files
    }
}

/// One admitted `files` stream of a Session.
///
/// The adapter keeps its own view of the send credit of the stream. A
/// send waits until the peer granted room for the body, so every body
/// leaves at once. A close then drops no body: the Session flushes only
/// the bodies that the credit allows. The view never passes the first
/// window, as the terminal relay does.
///
/// The adapter gives the credit of each inbound body back to the peer
/// when [`FilesStream::recv`] hands the body on. A body that arrives
/// during a wait for credit or for the close waits in a queue. The
/// credit of the peer bounds that queue.
#[derive(Debug)]
pub struct FilesStreamHandle {
    /// The stream of the Session.
    handle: StreamHandle,
    /// The bytes that the peer lets this end send now.
    credit: u32,
    /// The bodies of the peer that wait for a read. Their credit is
    /// not given back yet.
    inbound: VecDeque<Vec<u8>>,
    /// Whether the stream ended.
    gone: bool,
    /// The credit that this end spent on its sends.
    spent: u64,
    /// The credit that the peer gave back.
    returned: u64,
    /// The authenticated Controller: the peer of the Session, with the
    /// name of its record on this Service.
    controller: ControllerInfo,
}

impl FilesStreamHandle {
    /// Wrap one admitted stream of the authenticated `controller`.
    pub fn new(handle: StreamHandle, controller: ControllerInfo) -> Self {
        Self {
            handle,
            credit: INITIAL_STREAM_CREDIT,
            inbound: VecDeque::new(),
            gone: false,
            spent: 0,
            returned: 0,
            controller,
        }
    }

    /// Wrap one admitted stream whose first body the caller read.
    ///
    /// The body waits in the queue as if it came now. Its credit goes
    /// back to the peer at its read, as for every body.
    pub(crate) fn with_first(
        handle: StreamHandle,
        controller: ControllerInfo,
        first: Vec<u8>,
    ) -> Self {
        let mut wrapped = Self::new(handle, controller);
        wrapped.inbound.push_back(first);
        wrapped
    }

    /// Read the next event of the stream.
    ///
    /// A body of the peer goes to the queue, and a credit grant applies.
    /// The answer is an error at the end of the stream. The call is
    /// cancel safe: the queue takes a body in the same step as the read.
    async fn next_event(&mut self) -> Result<(), StreamGone> {
        if self.gone {
            return Err(StreamGone);
        }
        match self.handle.recv().await {
            Some(StreamEvent::Data(body)) => self.inbound.push_back(body),
            Some(StreamEvent::Credit(bytes)) => {
                self.returned = self.returned.saturating_add(u64::from(bytes));
                self.credit = self.credit.saturating_add(bytes).min(INITIAL_STREAM_CREDIT);
            }
            Some(StreamEvent::Closed) | None => {
                self.gone = true;
                return Err(StreamGone);
            }
        }
        Ok(())
    }
}

impl FilesStream for FilesStreamHandle {
    async fn send(&mut self, body: Vec<u8>) -> Result<(), StreamGone> {
        let charge = data_charge(body.len());
        while self.credit < charge {
            self.next_event().await?;
        }
        self.credit -= charge;
        self.spent = self.spent.saturating_add(u64::from(charge));
        self.handle.send(body).await.map_err(|_| StreamGone)
    }

    async fn recv(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(body) = self.inbound.front() {
                let taken = u32::try_from(body.len()).unwrap_or(u32::MAX);
                // The grant comes before the take, so a cancelled call
                // keeps the body and grants once on the next call. A
                // closed stream takes no credit. The next read then finds
                // the close.
                let _ = self.handle.grant_credit(taken).await;
                return self.inbound.pop_front();
            }
            if self.next_event().await.is_err() {
                return None;
            }
        }
    }

    async fn close(&mut self) {
        #[cfg(feature = "test-util")]
        if close_hold::armed() {
            self.handle.close_held().await;
            return;
        }
        self.handle.close().await;
    }

    async fn closed(&mut self) {
        while self.next_event().await.is_ok() {}
    }

    async fn report_violation(&mut self) {
        self.handle.report_violation().await;
    }

    fn controller(&self) -> Option<ControllerInfo> {
        Some(self.controller.clone())
    }

    fn in_flight(&self) -> u32 {
        let in_flight = self.spent.saturating_sub(self.returned);
        u32::try_from(in_flight).unwrap_or(u32::MAX)
    }
}

/// The test hold of the close of a `files` stream on the Target.
///
/// A test arms the hold. The close of each `files` stream then reserves
/// its place. It waits until the Session drops the slot of the stream,
/// or until [`HOLD_BOUND`] passes. The close then goes on. The peer
/// closes the stream at the end of a transfer. The hold thus forces the
/// close race: the close meets the drop of its slot.
#[cfg(feature = "test-util")]
pub mod close_hold {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::Duration;

    /// The longest hold of one close.
    pub const HOLD_BOUND: Duration = Duration::from_secs(2);

    /// Whether the hold is on.
    static ARMED: AtomicBool = AtomicBool::new(false);
    /// The closes that the hold took.
    static HELD: AtomicU64 = AtomicU64::new(0);
    /// The held closes whose slot the Session dropped before the send.
    static RACED: AtomicU64 = AtomicU64::new(0);
    /// The held closes that returned.
    static RETURNED: AtomicU64 = AtomicU64::new(0);

    /// Turn the hold on or off for every later close.
    pub fn arm(on: bool) {
        ARMED.store(on, Ordering::Release);
    }

    /// Whether the hold is on.
    pub fn armed() -> bool {
        ARMED.load(Ordering::Acquire)
    }

    /// The three counts of the hold. The first counts the closes that it
    /// took. The second counts the closes that met the drop of their
    /// slot. The third counts the closes that returned.
    pub fn counts() -> (u64, u64, u64) {
        (
            HELD.load(Ordering::Acquire),
            RACED.load(Ordering::Acquire),
            RETURNED.load(Ordering::Acquire),
        )
    }

    /// Count one close that the hold took.
    pub(crate) fn note_held() {
        HELD.fetch_add(1, Ordering::AcqRel);
    }

    /// Count one close that met the drop of its slot.
    pub(crate) fn note_raced() {
        RACED.fetch_add(1, Ordering::AcqRel);
    }

    /// Count one held close that returned.
    pub(crate) fn note_returned() {
        RETURNED.fetch_add(1, Ordering::AcqRel);
    }
}
