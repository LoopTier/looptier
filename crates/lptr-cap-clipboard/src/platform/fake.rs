//! The fake clipboard of the tests.
//!
//! [`MemoryPlatform`] holds the item in memory. A test puts an item on
//! it as a program of the Target does, and reads back what a Controller
//! wrote. The fake counts its writes and can fail every call.

use super::{Payload, Platform, PlatformError, Snapshot};
use crate::clip_msg::ItemType;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// A clipboard in memory.
#[derive(Debug, Default)]
pub struct MemoryPlatform {
    /// The current item.
    item: Mutex<Snapshot>,
    /// The number of writes.
    writes: AtomicU64,
    /// The error of every call, when a test sets one.
    fail: Mutex<Option<PlatformError>>,
}

impl MemoryPlatform {
    /// Build an empty clipboard.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the item, as a program of the Target does.
    pub fn put(&self, item: Snapshot) {
        if let Ok(mut current) = self.item.lock() {
            *current = item;
        }
    }

    /// The current item.
    pub fn item(&self) -> Snapshot {
        self.item
            .lock()
            .map(|item| item.clone())
            .unwrap_or_default()
    }

    /// The number of writes.
    pub fn writes(&self) -> u64 {
        self.writes.load(Ordering::SeqCst)
    }

    /// Make every later call fail with this error.
    pub fn fail_with(&self, error: Option<PlatformError>) {
        if let Ok(mut fail) = self.fail.lock() {
            *fail = error;
        }
    }

    /// The error that a test set, if any.
    fn failure(&self) -> Option<PlatformError> {
        self.fail.lock().ok().and_then(|fail| fail.clone())
    }
}

impl Platform for MemoryPlatform {
    fn read(&self) -> Result<Snapshot, PlatformError> {
        if let Some(error) = self.failure() {
            return Err(error);
        }
        Ok(self.item())
    }

    fn write(&self, item: &Payload, origin: &str) -> Result<(), PlatformError> {
        if let Some(error) = self.failure() {
            return Err(error);
        }
        self.put(snapshot_of(item, origin));
        self.writes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// The item that a write leaves on the clipboard.
fn snapshot_of(item: &Payload, origin: &str) -> Snapshot {
    let mut snapshot = Snapshot {
        origin: Some(origin.to_string()),
        ..Snapshot::default()
    };
    match item.kind {
        ItemType::Text => snapshot.text = Some(item.data.clone()),
        ItemType::Image => snapshot.image = Some(item.data.clone()),
    }
    snapshot
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A write leaves the data and the origin mark, and no other mark.
    #[test]
    fn a_write_leaves_the_origin_mark() {
        let memory = MemoryPlatform::new();
        memory.put(Snapshot {
            text: Some(b"old".to_vec()),
            concealed: true,
            ..Snapshot::default()
        });
        let item = Payload {
            kind: ItemType::Text,
            data: b"new".to_vec(),
        };
        memory.write(&item, "abcdefghijkl").expect("write");
        let read = memory.read().expect("read");
        assert_eq!(read.text.as_deref(), Some(&b"new"[..]));
        assert_eq!(read.origin.as_deref(), Some("abcdefghijkl"));
        assert!(!read.concealed && !read.transient && read.image.is_none());
        assert_eq!(memory.writes(), 1);
    }
}
