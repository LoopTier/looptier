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
//!
//! On macOS the subscriber writes to the unified log ([`oslog`]) and to
//! stderr. The stderr lines carry no prefix. launchd connects the stdio of
//! an agent to `/dev/null`, so only a terminal, a pipe, or a file reads them.

#[cfg(any(test, feature = "test-util"))]
pub mod capture;
pub mod catalog;
pub mod level;
#[cfg(target_os = "macos")]
pub mod oslog;
pub mod prefix;

pub use catalog::{Line, RelPath, RelText, ShortId};
pub use level::{
    ConfigLevel, LevelSelection, LevelSource, LevelWarning, LogLevel, UnknownLevel,
    read_config_level, select,
};

use tracing::Subscriber;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::Layer;
use tracing_subscriber::fmt::format::Format;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::registry::LookupSpan;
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
///
/// On macOS the subscriber writes to the unified log ([`oslog`]). It
/// writes to stderr too, with no prefix. A caller that reads stderr
/// through a pipe thus gets the ready line.
pub fn install(selection: &LevelSelection) -> Result<Installed, InstallError> {
    let journal = cfg!(not(target_os = "macos")) && prefix::stderr_is_journal_stream();
    install_with(selection, journal)?;
    Ok(Installed { journal })
}

/// Install a subscriber that writes to stderr alone.
///
/// A client process uses this form. Its lines take the form of the
/// stderr lines of [`install`], with the same filter and the same
/// prefix rule. The unified log of macOS gets no line of a client.
pub fn install_stderr(selection: &LevelSelection) -> Result<Installed, InstallError> {
    let journal = cfg!(not(target_os = "macos")) && prefix::stderr_is_journal_stream();
    tracing_subscriber::registry()
        .with(env_filter(selection))
        .with(stderr_layer(journal))
        .try_init()
        .map_err(|error| InstallError::AlreadyInstalled(error.to_string()))?;
    Ok(Installed { journal })
}

/// The stderr layer, with the `<N>` prefix on or off as `journal` says.
fn stderr_layer<S>(journal: bool) -> impl Layer<S> + Send + Sync + 'static
where
    S: Subscriber + for<'a> LookupSpan<'a>,
{
    let format = Format::default().with_target(false).with_ansi(false);
    tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .event_format(prefix::PriorityPrefix::new(format, journal))
}

/// Install the subscriber with the prefix on or off, as `journal` says.
#[cfg(not(target_os = "macos"))]
fn install_with(selection: &LevelSelection, journal: bool) -> Result<(), InstallError> {
    tracing_subscriber::registry()
        .with(env_filter(selection))
        .with(stderr_layer(journal))
        .try_init()
        .map_err(|error| InstallError::AlreadyInstalled(error.to_string()))
}

/// Install the subscriber of macOS: the unified log and stderr.
#[cfg(target_os = "macos")]
fn install_with(selection: &LevelSelection, journal: bool) -> Result<(), InstallError> {
    tracing_subscriber::registry()
        .with(env_filter(selection))
        .with(stderr_layer(journal))
        .with(oslog::CategoryLoggers::new(oslog::SUBSYSTEM))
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
        seen.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Under the flag, the key, or the default, an `info` event of another
    /// target is off. An `info` event of LoopTier is on. `RUST_LOG`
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

    /// The production text of one source file: every line before an
    /// inline `#[cfg(test)]` module, without the comment lines. A test
    /// module in a file of its own does not end the scan.
    fn production_lines(source: &str) -> Vec<&str> {
        let lines: Vec<&str> = source.lines().collect();
        let mut kept = Vec::new();
        for (at, line) in lines.iter().enumerate() {
            let next = lines.get(at + 1).map_or("", |next| next.trim_start());
            if line.trim() == "#[cfg(test)]" && next.starts_with("mod ") && next.ends_with('{') {
                break;
            }
            if !line.trim_start().starts_with("//") {
                kept.push(*line);
            }
        }
        kept
    }

    /// Every `.rs` file under `folder`, at any depth.
    fn rust_files(folder: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        let entries = std::fs::read_dir(folder).expect("a readable source folder");
        for entry in entries {
            let path = entry.expect("a readable folder entry").path();
            if path.is_dir() {
                rust_files(&path, found);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                found.push(path);
            }
        }
    }

    /// Every explicit log target in the production source of the crates
    /// starts with `lptr`. The level filter turns on the LoopTier targets
    /// by that prefix, so a line with another target would be off.
    ///
    /// The scan reads each `target: "<x>"` in `crates/*/src`. It skips the
    /// comment lines and the test module of each file.
    ///
    /// Falsification: give a catalog line of the EasyTier stack the target
    /// `easytier`. The scan names that target, and the test goes RED.
    #[test]
    fn every_log_target_starts_with_lptr() {
        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("the crates folder");
        let mut files = Vec::new();
        for entry in std::fs::read_dir(crates).expect("a readable crates folder") {
            let source = entry.expect("a readable folder entry").path().join("src");
            if source.is_dir() {
                rust_files(&source, &mut files);
            }
        }
        let mut targets = Vec::new();
        for file in &files {
            let source = std::fs::read_to_string(file).expect("a readable source file");
            for line in production_lines(&source) {
                let mut rest = line;
                while let Some(at) = rest.find("target: \"") {
                    let value = &rest[at + "target: \"".len()..];
                    let end = value.find('"').expect("a closed target string");
                    targets.push((file.display().to_string(), value[..end].to_string()));
                    rest = &value[end..];
                }
            }
        }
        assert!(
            targets.iter().any(|(_, target)| target == "lptr::tsnet"),
            "the scan finds the known targets: {targets:?}"
        );
        let foreign: Vec<&(String, String)> = targets
            .iter()
            .filter(|(_, target)| !target.starts_with("lptr"))
            .collect();
        assert!(foreign.is_empty(), "targets outside lptr: {foreign:?}");
    }

    /// The production source of the Service writes each line at `info`
    /// and above through the catalog. No free `tracing::info!`, `warn!`,
    /// or `error!` stands in `crates/lptr-daemon/src`.
    ///
    /// The scan skips the comment lines and the test module of each file.
    /// It finds the macro with its `tracing::` path and alone, after a
    /// `use` of the macro.
    ///
    /// Falsification: add one `tracing::warn!` to a production function of
    /// the Service. The scan names that file, and the test goes RED.
    #[test]
    fn the_service_writes_no_free_log_line() {
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("the crates folder")
            .join("lptr-daemon")
            .join("src");
        let mut files = Vec::new();
        rust_files(&source, &mut files);
        assert!(!files.is_empty(), "the scan finds the Service source");
        let mut free = Vec::new();
        for file in &files {
            let text = std::fs::read_to_string(file).expect("a readable source file");
            for line in production_lines(&text) {
                for name in ["info!", "warn!", "error!"] {
                    let mut rest = line;
                    while let Some(at) = rest.find(name) {
                        let before = rest[..at].chars().next_back();
                        let path = rest[..at].ends_with("tracing::");
                        let alone =
                            before.is_none_or(|c| !(c.is_alphanumeric() || "_:".contains(c)));
                        if path || alone {
                            free.push(format!("{}: {}", file.display(), line.trim()));
                        }
                        rest = &rest[at + name.len()..];
                    }
                }
            }
        }
        assert!(free.is_empty(), "free log lines in the Service: {free:?}");
    }
}
