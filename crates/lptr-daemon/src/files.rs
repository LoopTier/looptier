//! The files capability of the Service.
//!
//! The capability itself lives in the `lptr-cap-files` crate. This
//! module registers it as a provider and adapts the stream handle of a
//! Session to the stream trait of that crate. The stream gate gives each
//! admitted `files` stream to [`FilesService::serve`].

use lptr_cap_files::{FilesService, FilesStream, StreamGone};

use crate::{Capability, Provider, StreamEvent, StreamHandle};

impl Provider for FilesService {
    fn capability(&self) -> Capability {
        Capability::Files
    }
}

/// One admitted `files` stream of a Session.
///
/// The adapter gives the credit of each inbound body back to the peer
/// when the provider takes the body.
#[derive(Debug)]
pub struct FilesStreamHandle {
    /// The stream of the Session.
    handle: StreamHandle,
}

impl FilesStreamHandle {
    /// Wrap one admitted stream.
    pub fn new(handle: StreamHandle) -> Self {
        Self { handle }
    }
}

impl FilesStream for FilesStreamHandle {
    async fn send(&mut self, body: Vec<u8>) -> Result<(), StreamGone> {
        self.handle.send(body).await.map_err(|_| StreamGone)
    }

    async fn recv(&mut self) -> Option<Vec<u8>> {
        loop {
            match self.handle.recv().await? {
                StreamEvent::Data(body) => {
                    let taken = u32::try_from(body.len()).unwrap_or(u32::MAX);
                    // A closed stream takes no credit. The next call then
                    // reads the close.
                    let _ = self.handle.grant_credit(taken).await;
                    return Some(body);
                }
                StreamEvent::Credit(_) => continue,
                StreamEvent::Closed => return None,
            }
        }
    }

    async fn close(&mut self) {
        self.handle.close().await;
    }

    async fn report_violation(&mut self) {
        self.handle.report_violation().await;
    }
}
