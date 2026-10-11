//! The log sink of the LoopTier Service.
//!
//! One `tracing` subscriber carries every line of the Service to stderr.
//! Under the systemd user manager, stderr is the journal stream. Each line
//! then starts with the `<N>` priority prefix of `sd-daemon(3)`, and the
//! journal stores the priority of the line. The level comes from
//! `RUST_LOG`, the `--log-level` flag, or the `log_level` key of
//! `service.toml`, in that order ([`level`]). The line catalog ([`catalog`])
//! holds the template of every line at `info` and above with its level. One
//! test over that table checks that no such line names a person or a home
//! path.

#[cfg(any(test, feature = "test-util"))]
pub mod capture;
pub mod catalog;
pub mod level;
pub mod prefix;

pub use catalog::{Line, RelPath, RelText, ShortId};
pub use level::{
    ConfigLevel, LevelSelection, LevelSource, LevelWarning, LogLevel, UnknownLevel,
    read_config_level, select,
};

use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::Format;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

#[doc(hidden)]
pub use tracing as __tracing;

/// The subscriber install failed.
#[derive(Debug, thiserror::Error)]
pub enum InstallError {
    /// A subscriber is already set for this process.
    #[error("a log subscriber is already installed: {0}")]
    AlreadyInstalled(String),
}

/// What the install did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Installed {
    /// True when stderr is the journal stream and each line carries the
    /// `<N>` prefix.
    pub journal: bool,
}

/// Install the one subscriber of the Service process.
///
/// The subscriber writes to stderr without colour and without the target.
/// The filter is the directive text of `selection`. When stderr is the
/// journal stream of the systemd user manager, each line starts with the
/// `<N>` priority prefix ([`prefix`]).
pub fn install(selection: &LevelSelection) -> Result<Installed, InstallError> {
    let journal = prefix::stderr_is_journal_stream();
    install_with(selection, journal)?;
    Ok(Installed { journal })
}

/// Install the subscriber with the prefix on or off, as `journal` says.
fn install_with(selection: &LevelSelection, journal: bool) -> Result<(), InstallError> {
    let format = Format::default().with_target(false).with_ansi(false);
    let layer = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .event_format(prefix::PriorityPrefix::new(format, journal));
    tracing_subscriber::registry()
        .with(env_filter(selection))
        .with(layer)
        .try_init()
        .map_err(|error| InstallError::AlreadyInstalled(error.to_string()))
}

/// The filter of the subscriber for `selection`.
fn env_filter(selection: &LevelSelection) -> EnvFilter {
    EnvFilter::new(&selection.filter)
}

/// Emit one line of the catalog at the level of the line.
///
/// The first argument is a constant [`Line`] of [`catalog`]. Each later
/// argument is `name = value`, where `name` is a placeholder of the
/// template and `value` implements `Display`. The event carries the
/// rendered text as its message. The form `target: "<name>"` sets the
/// event target, as the `tracing` macros do.
///
/// ```
/// use lptr_log::{ShortId, catalog, emit};
/// emit!(catalog::SERVICE_READY, short_id = ShortId::new("abcdefghijkl"), port = 11010);
/// ```
#[macro_export]
macro_rules! emit {
    (target: $target:expr, $line:expr $(, $key:ident = $value:expr)* $(,)?) => {{
        const LINE: $crate::Line = $line;
        $crate::__tracing::event!(
            target: $target,
            LINE.level,
            "{}",
            LINE.render(&[$((::core::stringify!($key), &$value as &dyn ::core::fmt::Display)),*])
        )
    }};
    ($line:expr $(, $key:ident = $value:expr)* $(,)?) => {{
        const LINE: $crate::Line = $line;
        $crate::__tracing::event!(
            LINE.level,
            "{}",
            LINE.render(&[$((::core::stringify!($key), &$value as &dyn ::core::fmt::Display)),*])
        )
    }};
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::layer::{Context, Layer};

    /// A layer that records the target of each event that the filter lets
    /// through.
    struct Targets(Arc<Mutex<Vec<String>>>);

    impl<S: tracing::Subscriber> Layer<S> for Targets {
        fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(event.metadata().target().to_string());
        }
    }

    /// The targets of a fixed set of `info` events under `selection`.
    fn enabled_targets(selection: &LevelSelection) -> Vec<String> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry()
            .with(env_filter(selection))
            .with(Targets(Arc::clone(&seen)));
        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(target: "easytier_core::tunnel", "a library line");
            tracing::info!(target: "easytier", "a bare library line");
            tracing::info!(target: "lptr_daemon::router", "a daemon line");
            tracing::info!(target: "lptr::easytier", "a catalog line of the overlay");
            tracing::info!(target: "lptr", "a line of the binary");
        });
        let targets = seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        targets
    }

    /// Under the flag, the key, or the default, an `info` event of another
    /// target is off and an `info` event of LoopTier is on. `RUST_LOG`
    /// replaces the whole filter and can turn another target on.
    ///
    /// Falsification: let `looptier_filter` give the bare level. The
    /// library events then pass, and the first assertion goes RED.
    #[test]
    fn the_level_applies_to_the_looptier_targets_only() {
        let looptier = ["lptr_daemon::router", "lptr::easytier", "lptr"];
        let default = select(None, None, &ConfigLevel::Absent);
        assert_eq!(enabled_targets(&default), looptier);
        let flag = select(None, Some(LogLevel::Debug), &ConfigLevel::Absent);
        assert_eq!(enabled_targets(&flag), looptier);
        let developer = select(Some("info"), None, &ConfigLevel::Absent);
        assert_eq!(
            enabled_targets(&developer),
            [
                "easytier_core::tunnel",
                "easytier",
                "lptr_daemon::router",
                "lptr::easytier",
                "lptr"
            ]
        );
    }
}
