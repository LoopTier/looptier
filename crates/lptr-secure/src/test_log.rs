//! A capture subscriber for the log assertions of the tests.
//!
//! The listener names its refusal reason in the log. The alert on the wire
//! stays uniform, so the log is the only record of the reason. The crate
//! needs no subscriber crate for these few assertions. This module holds the
//! smallest subscriber that the trait allows.

use std::sync::{Arc, Mutex};

/// The captured lines of one test.
pub(crate) type Lines = Arc<Mutex<Vec<String>>>;

/// Return an empty line store.
pub(crate) fn lines() -> Lines {
    Arc::new(Mutex::new(Vec::new()))
}

/// Return every captured line as one text.
pub(crate) fn captured(lines: &Lines) -> String {
    lines.lock().expect("the capture lock must hold").join("\n")
}

/// A subscriber that keeps the text of every event.
pub(crate) struct CaptureSubscriber {
    /// One line per event: the level and the fields.
    lines: Lines,
}

impl CaptureSubscriber {
    /// Build a subscriber that writes into the given store.
    pub(crate) fn new(lines: &Lines) -> Self {
        Self {
            lines: Arc::clone(lines),
        }
    }
}

/// A field visitor that writes one event into one line.
struct LineVisitor(String);

impl tracing::field::Visit for LineVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={value:?} ", field.name()));
    }
}

impl tracing::Subscriber for CaptureSubscriber {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = LineVisitor(format!("{} ", event.metadata().level()));
        event.record(&mut visitor);
        if let Ok(mut lines) = self.lines.lock() {
            lines.push(visitor.0);
        }
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}
