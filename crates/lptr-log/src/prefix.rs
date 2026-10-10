//! The `<N>` priority prefix for the journal.
//!
//! The systemd user manager connects the stderr of a unit to the journal.
//! A line that starts with `<N>` gets the priority `N` without the prefix
//! (`systemd.exec(5)`, `SyslogLevelPrefix=`). The prefix applies only when
//! stderr is that stream. The manager names the stream in
//! `$JOURNAL_STREAM` as `<device>:<inode>`, and the check compares those
//! two numbers with the device and inode of fd 2.

use std::fmt;
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields};
use tracing_subscriber::registry::LookupSpan;

/// The environment variable of the journal stream.
pub const JOURNAL_STREAM_VARIABLE: &str = "JOURNAL_STREAM";

/// The `sd-daemon(3)` priority of one level.
///
/// ERROR is `3` (`SD_ERR`), WARN is `4` (`SD_WARNING`), INFO is `6`
/// (`SD_INFO`), and DEBUG and TRACE are `7` (`SD_DEBUG`).
pub fn priority(level: Level) -> u8 {
    match level {
        Level::ERROR => 3,
        Level::WARN => 4,
        Level::INFO => 6,
        Level::DEBUG | Level::TRACE => 7,
    }
}

/// An event format that writes the `<N>` prefix before the inner format.
#[derive(Debug, Clone)]
pub struct PriorityPrefix<F> {
    inner: F,
    enabled: bool,
}

impl<F> PriorityPrefix<F> {
    /// Wrap `inner`. With `enabled` false the wrapper writes no prefix.
    pub fn new(inner: F, enabled: bool) -> Self {
        Self { inner, enabled }
    }
}

impl<S, N, F> FormatEvent<S, N> for PriorityPrefix<F>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
    F: FormatEvent<S, N>,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        if self.enabled {
            write!(writer, "<{}>", priority(*event.metadata().level()))?;
        }
        self.inner.format_event(ctx, writer, event)
    }
}

/// Parse a `JOURNAL_STREAM` value `<device>:<inode>`.
pub fn parse_journal_stream(value: &str) -> Option<(u64, u64)> {
    let (device, inode) = value.trim().split_once(':')?;
    Some((device.parse().ok()?, inode.parse().ok()?))
}

/// True when `value` names the stream `stderr`.
///
/// `value` is the `JOURNAL_STREAM` text, or `None` when the variable is
/// unset. `stderr` is the device and inode of fd 2, or `None` when the
/// read failed. A missing or malformed value, or a failed read, is not
/// the journal.
pub fn is_journal_stream(value: Option<&str>, stderr: Option<(u64, u64)>) -> bool {
    match (value.and_then(parse_journal_stream), stderr) {
        (Some(wanted), Some(actual)) => wanted == actual,
        _ => false,
    }
}

/// True when the stderr of this process is the journal stream.
pub fn stderr_is_journal_stream() -> bool {
    let value = std::env::var(JOURNAL_STREAM_VARIABLE).ok();
    is_journal_stream(value.as_deref(), stderr_ids())
}

/// The device and inode of fd 2.
///
/// The read goes through a duplicate of the descriptor. The duplicate
/// shares the open file, so its metadata is the metadata of fd 2.
#[cfg(unix)]
fn stderr_ids() -> Option<(u64, u64)> {
    use std::os::fd::AsFd;
    use std::os::unix::fs::MetadataExt;
    let owned = std::io::stderr().as_fd().try_clone_to_owned().ok()?;
    let metadata = std::fs::File::from(owned).metadata().ok()?;
    Some((metadata.dev(), metadata.ino()))
}

/// No journal exists on this platform.
#[cfg(not(unix))]
fn stderr_ids() -> Option<(u64, u64)> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;
    use tracing_subscriber::fmt::format::Format;
    use tracing_subscriber::layer::SubscriberExt;

    /// A shared byte buffer as the writer of a test subscriber.
    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl Buffer {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().expect("the buffer lock")).into_owned()
        }
    }

    impl Write for Buffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .expect("the buffer lock")
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Buffer {
        type Writer = Buffer;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Format one event per level through the wrapper and return the
    /// lines.
    fn lines_through(enabled: bool) -> Vec<String> {
        let buffer = Buffer::default();
        let format = Format::default()
            .with_target(false)
            .with_ansi(false)
            .without_time();
        let layer = tracing_subscriber::fmt::layer()
            .with_writer(buffer.clone())
            .with_ansi(false)
            .event_format(PriorityPrefix::new(format, enabled));
        let subscriber = tracing_subscriber::registry()
            .with(tracing_subscriber::filter::LevelFilter::TRACE)
            .with(layer);
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!("an error line");
            tracing::warn!("a warn line");
            tracing::info!("an info line");
            tracing::debug!("a debug line");
            tracing::trace!("a trace line");
        });
        buffer.text().lines().map(str::to_string).collect()
    }

    /// Each level maps to its `sd-daemon(3)` priority, and the plain
    /// line follows the prefix.
    ///
    /// Falsification: map INFO to `5` in `priority`. The INFO row goes
    /// RED.
    #[test]
    fn levels_map_to_syslog_priorities() {
        let lines = lines_through(true);
        let expected = [
            ("<3>", "ERROR an error line"),
            ("<4>", "WARN a warn line"),
            ("<6>", "INFO an info line"),
            ("<7>", "DEBUG a debug line"),
            ("<7>", "TRACE a trace line"),
        ];
        assert_eq!(lines.len(), expected.len(), "{lines:?}");
        for (line, (prefix, rest)) in lines.iter().zip(expected) {
            assert!(line.starts_with(prefix), "{line:?} starts with {prefix}");
            let plain = line[prefix.len()..].trim_start();
            assert_eq!(plain, rest, "{line:?}");
        }
    }

    /// With the prefix off, no line starts with `<`.
    #[test]
    fn disabled_wrapper_writes_no_prefix() {
        let lines = lines_through(false);
        assert_eq!(lines.len(), 5);
        for line in &lines {
            assert!(!line.starts_with('<'), "{line:?}");
        }
        assert_eq!(lines[2].trim_start(), "INFO an info line");
    }

    /// The journal stream compare: the device and inode of fd 2 must
    /// match the variable. A missing, malformed, or different value is
    /// no journal.
    #[test]
    fn journal_stream_compare_needs_the_same_pair() {
        let stderr = Some((23, 4567));
        assert!(is_journal_stream(Some("23:4567"), stderr));
        assert!(is_journal_stream(Some(" 23:4567\n"), stderr));
        assert!(!is_journal_stream(Some("23:4568"), stderr));
        assert!(!is_journal_stream(Some("24:4567"), stderr));
        assert!(!is_journal_stream(Some("1:1"), stderr));
        assert!(!is_journal_stream(Some("23"), stderr));
        assert!(!is_journal_stream(Some("a:b"), stderr));
        assert!(!is_journal_stream(Some(""), stderr));
        assert!(!is_journal_stream(None, stderr));
        assert!(!is_journal_stream(Some("23:4567"), None));
        assert_eq!(parse_journal_stream("8:12345"), Some((8, 12345)));
        assert_eq!(parse_journal_stream("8"), None);
    }

    /// The device and inode of fd 2 read through the duplicate.
    #[test]
    fn stderr_ids_read_fd_two() {
        let ids = stderr_ids().expect("fd 2 is open under the test runner");
        assert!(ids.1 > 0, "an inode number: {ids:?}");
    }
}
