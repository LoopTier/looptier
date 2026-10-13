//! The unified log of macOS.
//!
//! The layer of this module writes each event to the unified log with the
//! subsystem of the Service. The category of an event is its crate: the
//! first segment of the event target, for example `lptr_daemon`. One
//! `tracing-oslog` logger serves each category. That crate maps the
//! levels: TRACE to debug, DEBUG to info, INFO to default, WARN to error,
//! and ERROR to fault.
//!
//! `log show --predicate 'subsystem == "dev.looptier.lptr"'` reads the
//! lines back.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use tracing::span::{Attributes, Id};
use tracing::{Event, Subscriber};
use tracing_oslog::OsLogger;
use tracing_subscriber::layer::{Context, Layer};
use tracing_subscriber::registry::LookupSpan;

/// The subsystem of every line of the Service in the unified log.
pub const SUBSYSTEM: &str = "dev.looptier.lptr";

/// The category of an event target: the text before the first `::`.
///
/// A target without `::` is its own category. A NUL character cannot
/// pass to the unified log, so the category drops it.
pub fn category(target: &str) -> String {
    let first = target.split("::").next().unwrap_or(target);
    first.replace('\0', "")
}

/// The loggers of one subsystem, one per category.
type Loggers = Arc<Mutex<HashMap<String, Arc<OsLogger>>>>;

/// A layer that writes each event to the unified log, with one logger per
/// category.
///
/// The layer makes the logger of a category at the first event of that
/// category. It keeps the logger for the life of the process.
pub struct CategoryLoggers {
    subsystem: String,
    loggers: Loggers,
}

impl CategoryLoggers {
    /// A layer for `subsystem` with no logger yet.
    pub fn new(subsystem: &str) -> Self {
        Self {
            subsystem: subsystem.replace('\0', ""),
            loggers: Arc::default(),
        }
    }

    /// The logger of the category of `target`. The call makes the logger
    /// when the category has none.
    fn logger(&self, target: &str) -> Arc<OsLogger> {
        let category = category(target);
        let mut loggers = self.loggers.lock().unwrap_or_else(PoisonError::into_inner);
        let logger = loggers
            .entry(category)
            .or_insert_with_key(|category| Arc::new(OsLogger::new(&self.subsystem, category)));
        Arc::clone(logger)
    }
}

impl<S> Layer<S> for CategoryLoggers
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        // The logger stores the activity of the span in the span. Every
        // logger does this in the same way, so the category is free here.
        let logger = self.logger(attrs.metadata().target());
        <OsLogger as Layer<S>>::on_new_span(&logger, attrs, id, ctx);
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let logger = self.logger(event.metadata().target());
        <OsLogger as Layer<S>>::on_event(&logger, event, ctx);
    }

    fn on_close(&self, id: Id, ctx: Context<'_, S>) {
        // The logger requires the span. A span that the registry does not
        // know has no activity to release.
        let Some(target) = ctx.span(&id).map(|span| span.metadata().target()) else {
            return;
        };
        let logger = self.logger(target);
        <OsLogger as Layer<S>>::on_close(&logger, id, ctx);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing_subscriber::layer::SubscriberExt;

    /// Each event goes to the logger of the crate of its target. A second
    /// event of one crate uses the same logger.
    ///
    /// Falsification: let `category` give the whole target. The
    /// category list then holds `lptr_daemon::router`, and the first
    /// assertion goes RED.
    #[test]
    fn category_is_the_crate_of_the_target() {
        let layer = CategoryLoggers::new("dev.looptier.lptr.test");
        let loggers = Arc::clone(&layer.loggers);
        let subscriber = tracing_subscriber::registry().with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "lptr_daemon::router", "a router line");
            tracing::info!(target: "tsnet", "a bare target line");
            tracing::info!(target: "lptr_transport::easytier", "an overlay line");
            tracing::warn!(target: "lptr_daemon::session", "a second daemon line");
            let span = tracing::info_span!(target: "lptr_daemon::router", "a span");
            let _entered = span.enter();
            tracing::info!(target: "lptr_daemon::router", "a line in a span");
        });
        let loggers = loggers.lock().unwrap_or_else(PoisonError::into_inner);
        let mut categories: Vec<&str> = loggers.keys().map(String::as_str).collect();
        categories.sort_unstable();
        assert_eq!(categories, ["lptr_daemon", "lptr_transport", "tsnet"]);
    }

    /// The category is the first segment of the target, without a NUL.
    #[test]
    fn category_reads_the_first_segment() {
        assert_eq!(category("lptr_daemon::router::inner"), "lptr_daemon");
        assert_eq!(category("tsnet"), "tsnet");
        assert_eq!(category(""), "");
        assert_eq!(category("a\0b::c"), "ab");
    }

    /// Two targets of one crate share one logger.
    #[test]
    fn one_logger_per_category() {
        let layer = CategoryLoggers::new("dev.looptier.lptr.test");
        let first = layer.logger("lptr_daemon::router");
        let second = layer.logger("lptr_daemon::session");
        let other = layer.logger("lptr_transport::easytier");
        assert!(Arc::ptr_eq(&first, &second));
        assert!(!Arc::ptr_eq(&first, &other));
    }
}
