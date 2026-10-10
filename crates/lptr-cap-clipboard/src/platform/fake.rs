//! The fake clipboard of the tests.
//!
//! [`MemoryPlatform`] holds the item in memory. A test puts an item on
//! it as a program of the Target does, and reads back what a Controller
//! wrote. The fake counts its writes and can fail every call.
//!
//! A test can also refuse a number of calls as busy, and delay each read
//! or write.
//!
//! The fake also models the owner of a selection. After a write it owns
//! the item. A test queues paste requests of other programs, and the
//! actor serves them in its event passes. A put of another program ends
//! the ownership, as a new copy does on a real display.

use super::{Payload, Platform, PlatformError, Snapshot};
use crate::clip_msg::ItemType;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// A clipboard in memory.
#[derive(Debug, Default)]
pub struct MemoryPlatform {
    /// The current item.
    item: Mutex<Snapshot>,
    /// The selection generation: it rises at each put and each write.
    generation: AtomicU64,
    /// The number of writes.
    writes: AtomicU64,
    /// The error of every call, when a test sets one.
    fail: Mutex<Option<PlatformError>>,
    /// True while the item came from a write of the actor.
    owned: AtomicBool,
    /// The paste requests that wait for the owner.
    queued: AtomicU64,
    /// The paste requests that the owner served.
    served: AtomicU64,
    /// The event passes of the actor.
    pumps: AtomicU64,
    /// True after the actor stopped the platform.
    stopped: AtomicBool,
    /// The time that each read waits before it answers.
    read_delay: Mutex<std::time::Duration>,
    /// The time that each write waits before it installs the item.
    write_delay: Mutex<std::time::Duration>,
    /// The number of later calls that the platform refuses as busy.
    busy: AtomicU64,
    /// The read calls, refused ones included.
    read_calls: AtomicU64,
    /// The time of each read call, refused ones included.
    read_times: Mutex<Vec<std::time::Instant>>,
    /// The write calls, refused ones included.
    write_calls: AtomicU64,
}

impl MemoryPlatform {
    /// Build an empty clipboard.
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace the item, as a program of the Target does.
    ///
    /// The generation rises also for an item with the same content.
    pub fn put(&self, item: Snapshot) {
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        if let Ok(mut current) = self.item.lock() {
            *current = Snapshot { generation, ..item };
        }
        self.owned.store(false, Ordering::SeqCst);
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

    /// Make each later read wait this long before it answers.
    pub fn delay_reads(&self, delay: std::time::Duration) {
        if let Ok(mut current) = self.read_delay.lock() {
            *current = delay;
        }
    }

    /// Make each later write wait this long before it installs the item.
    pub fn delay_writes(&self, delay: std::time::Duration) {
        if let Ok(mut current) = self.write_delay.lock() {
            *current = delay;
        }
    }

    /// Refuse the next `calls` reads or writes as busy.
    pub fn busy_times(&self, calls: u64) {
        self.busy.store(calls, Ordering::SeqCst);
    }

    /// The read calls, refused ones included.
    pub fn read_calls(&self) -> u64 {
        self.read_calls.load(Ordering::SeqCst)
    }

    /// The time of each read call so far, refused ones included.
    ///
    /// The fake takes the time at the start of the call, so a slow
    /// observer never moves it.
    pub fn read_times(&self) -> Vec<std::time::Instant> {
        self.read_times
            .lock()
            .map(|times| times.clone())
            .unwrap_or_default()
    }

    /// The write calls, refused ones included.
    pub fn write_calls(&self) -> u64 {
        self.write_calls.load(Ordering::SeqCst)
    }

    /// Queue one paste request of another program.
    pub fn request_paste(&self) {
        self.queued.fetch_add(1, Ordering::SeqCst);
    }

    /// The paste requests that the owner served.
    pub fn served(&self) -> u64 {
        self.served.load(Ordering::SeqCst)
    }

    /// True while the item came from a write of the actor.
    pub fn owned(&self) -> bool {
        self.owned.load(Ordering::SeqCst)
    }

    /// The event passes of the actor.
    pub fn pumps(&self) -> u64 {
        self.pumps.load(Ordering::SeqCst)
    }

    /// True after the actor stopped the platform.
    pub fn stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// The error of this call: a busy refusal first, then the error that
    /// a test set.
    fn failure(&self) -> Option<PlatformError> {
        // Rust 1.99 renames the call to `try_update`. Rust 1.98 has no
        // such method, so the old name stays until every host moved.
        #[allow(deprecated)]
        let busy = self
            .busy
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                left.checked_sub(1)
            })
            .is_ok();
        if busy {
            return Some(PlatformError::Busy);
        }
        self.fail.lock().ok().and_then(|fail| fail.clone())
    }
}

/// Wait for the delay in one slot.
fn wait(delay: &Mutex<std::time::Duration>) {
    let delay = delay.lock().map(|delay| *delay).unwrap_or_default();
    std::thread::sleep(delay);
}

impl Platform for Arc<MemoryPlatform> {
    fn read(&mut self) -> Result<Snapshot, PlatformError> {
        if let Ok(mut times) = self.read_times.lock() {
            times.push(std::time::Instant::now());
        }
        self.read_calls.fetch_add(1, Ordering::SeqCst);
        wait(&self.read_delay);
        if let Some(error) = self.failure() {
            return Err(error);
        }
        Ok(self.item())
    }

    fn write(&mut self, item: &Payload, origin: &str) -> Result<u64, PlatformError> {
        self.write_calls.fetch_add(1, Ordering::SeqCst);
        wait(&self.write_delay);
        if let Some(error) = self.failure() {
            return Err(error);
        }
        self.put(snapshot_of(item, origin));
        self.owned.store(true, Ordering::SeqCst);
        self.writes.fetch_add(1, Ordering::SeqCst);
        Ok(self.generation.load(Ordering::SeqCst))
    }

    fn pump(&mut self) {
        self.pumps.fetch_add(1, Ordering::SeqCst);
        let waiting = self.queued.swap(0, Ordering::SeqCst);
        if self.owned() && !self.stopped() {
            self.served.fetch_add(waiting, Ordering::SeqCst);
        }
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    fn needs_pump(&self) -> bool {
        self.owned()
    }

    fn stop(&mut self) {
        self.owned.store(false, Ordering::SeqCst);
        self.stopped.store(true, Ordering::SeqCst);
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
        let mut memory = Arc::new(MemoryPlatform::new());
        memory.put(Snapshot {
            text: Some(b"old".to_vec()),
            concealed: true,
            ..Snapshot::default()
        });
        let item = Payload {
            kind: ItemType::Text,
            data: b"new".to_vec(),
        };
        let generation = memory.write(&item, "abcdefghijkl").expect("write");
        let read = memory.read().expect("read");
        assert_eq!(read.text.as_deref(), Some(&b"new"[..]));
        assert_eq!(read.origin.as_deref(), Some("abcdefghijkl"));
        assert!(!read.concealed && !read.transient && read.image.is_none());
        assert_eq!(memory.writes(), 1);
        assert_eq!(read.generation, generation);
        assert_eq!(generation, 2, "the put and the write each raise it");
    }
}
