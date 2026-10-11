//! A capture of the lines that a closure emits, for tests.
//!
//! [`lines`] runs a closure under a subscriber of its own on the calling
//! thread. The subscriber records the level and the message of each
//! event at every level. A test then reads the lines that a production
//! site emitted with its real values.

use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// Run `work` and return the level and the message of each event that it
/// emitted on this thread, in order.
pub fn lines<T>(work: impl FnOnce() -> T) -> (T, Vec<(Level, String)>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let answer = tracing::subscriber::with_default(Collect(Arc::clone(&seen)), work);
    let lines = std::mem::take(&mut *seen.lock().unwrap_or_else(PoisonError::into_inner));
    (answer, lines)
}

/// The subscriber of [`lines`].
struct Collect(Arc<Mutex<Vec<(Level, String)>>>);

impl Subscriber for Collect {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        let mut message = Message(String::new());
        event.record(&mut message);
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((*event.metadata().level(), message.0));
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}
