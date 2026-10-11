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
        .with(EnvFilter::new(&selection.filter))
        .with(layer)
        .try_init()
        .map_err(|error| InstallError::AlreadyInstalled(error.to_string()))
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
