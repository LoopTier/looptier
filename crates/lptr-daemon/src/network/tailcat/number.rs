//! The numbers of the path messages of a Service.
//!
//! Each `path_offer` carries a number. The numbers of one Service only go
//! up, also over a restart of the Service. A number is
//! `start value × 2^20 + counter`. The start value is
//! `max(saved value + 1, Unix time in seconds)`. The Service saves it in
//! the file `path-number` of the data folder before its first use. The
//! save syncs the file and its folder. The counter counts the numbers of
//! the process from 0 to 2^20 − 1. A full counter makes the next start
//! value, as `max(saved value + 1, current start value + 1, Unix time)`.
//!
//! A start value that the Service cannot save, or a number over 64 bits,
//! stops the path exchange of the Service run. The stop logs one line.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The name of the file of the start value in the data folder.
pub const NUMBER_FILE: &str = "path-number";

/// The count of the numbers of one start value: 2^20.
const COUNTER_SIZE: u64 = 1 << 20;

/// The longest file of a start value, in bytes. A longer file does not
/// parse.
const NUMBER_TEXT_BYTES: usize = 32;

/// The clock of a number source: the Unix time in seconds.
type Clock = Box<dyn Fn() -> u64 + Send + Sync>;

/// The source of the numbers of the path messages of one Service.
///
/// One lock covers each step. The steps are the read of the saved value,
/// the save of a new start value, and the count.
pub struct PathNumbers {
    /// The file of the start value.
    file: PathBuf,
    /// The clock of the start values.
    clock: Clock,
    /// The state of the count.
    state: Mutex<NumberState>,
}

/// The state behind the lock of [`PathNumbers`].
#[derive(Debug, Default)]
struct NumberState {
    /// The start value in use. `None` before the first number.
    start: Option<u64>,
    /// The counter of the next number.
    counter: u64,
    /// True after a stop. No later number comes in this Service run.
    stopped: bool,
}

impl std::fmt::Debug for PathNumbers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PathNumbers")
            .field("file", &self.file)
            .finish_non_exhaustive()
    }
}

/// The Unix time in seconds. A clock before 1970 reads 0.
fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

impl PathNumbers {
    /// The number source of the data folder `data_dir`, with the clock of
    /// the system.
    pub fn new(data_dir: &Path) -> Self {
        Self::with_clock(data_dir, unix_seconds)
    }

    /// The number source of the data folder `data_dir`, with the clock
    /// `clock` (test hook). The clock gives the Unix time in seconds.
    pub fn with_clock(data_dir: &Path, clock: impl Fn() -> u64 + Send + Sync + 'static) -> Self {
        Self {
            file: data_dir.join(NUMBER_FILE),
            clock: Box::new(clock),
            state: Mutex::new(NumberState::default()),
        }
    }

    /// The next number, or `None` after a stop.
    ///
    /// A failed save of a start value stops the source for the rest of
    /// the Service run. A number over 64 bits does the same. The stop logs one
    /// line. The line holds no number and no value of a secret.
    pub(crate) fn take(&self) -> Option<u64> {
        let mut state = self.state.lock().ok()?;
        if state.stopped {
            return None;
        }
        match self.next(&mut state) {
            Ok(number) => Some(number),
            Err(cause) => {
                state.stopped = true;
                lptr_log::emit!(lptr_log::catalog::PATH_EXCHANGE_STOPPED, cause = cause);
                None
            }
        }
    }

    /// One step of the count. The caller holds the lock.
    fn next(&self, state: &mut NumberState) -> Result<u64, String> {
        let start = match state.start {
            Some(start) if state.counter < COUNTER_SIZE => start,
            current => {
                let start = self.new_start(current)?;
                state.start = Some(start);
                state.counter = 0;
                start
            }
        };
        let number = start
            .checked_mul(COUNTER_SIZE)
            .and_then(|base| base.checked_add(state.counter))
            .ok_or("a message number is over 64 bits")?;
        state.counter += 1;
        Ok(number)
    }

    /// Make, check, and save a new start value. `current` is the start
    /// value in use, if any.
    fn new_start(&self, current: Option<u64>) -> Result<u64, String> {
        let over = || "a message number is over 64 bits".to_string();
        let saved = read_saved(&self.file);
        let mut start = saved.checked_add(1).ok_or_else(over)?.max((self.clock)());
        if let Some(current) = current {
            start = start.max(current.checked_add(1).ok_or_else(over)?);
        }
        start
            .checked_mul(COUNTER_SIZE)
            .and_then(|base| base.checked_add(COUNTER_SIZE - 1))
            .ok_or_else(over)?;
        save(&self.file, start)
            .map_err(|e| format!("the number file is not saved: {}", e.kind()))?;
        Ok(start)
    }
}

/// The saved start value of `file`. No file, or a file that does not
/// parse, gives 0.
fn read_saved(file: &Path) -> u64 {
    let Ok(bytes) = std::fs::read(file) else {
        return 0;
    };
    if bytes.len() > NUMBER_TEXT_BYTES {
        return 0;
    }
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0)
}

/// Save the start value `start` in `file` with mode 0600. The save syncs
/// the file and then its folder.
fn save(file: &Path, start: u64) -> Result<(), std::io::Error> {
    crate::network::hints::replace_file(file, format!("{start}\n").as_bytes())?;
    #[cfg(unix)]
    {
        let folder = file.parent().unwrap_or_else(|| Path::new("."));
        std::fs::File::open(folder)?.sync_all()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{COUNTER_SIZE, NUMBER_FILE, PathNumbers};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// A source with a clock that the test sets.
    fn source(dir: &std::path::Path, now: &Arc<AtomicU64>) -> PathNumbers {
        let now = Arc::clone(now);
        PathNumbers::with_clock(dir, move || now.load(Ordering::SeqCst))
    }

    /// The saved start value of the folder `dir`.
    fn saved(dir: &std::path::Path) -> u64 {
        std::fs::read_to_string(dir.join(NUMBER_FILE))
            .unwrap()
            .trim()
            .parse()
            .unwrap()
    }

    /// A source with no file starts at the clock. A file that does not
    /// parse reads as no file. Each new source starts above the start
    /// value of the last one, also when the clock stays. The file has
    /// mode 0600.
    ///
    /// Falsification: let `new_start` ignore the saved value. The second
    /// source then starts at the clock again, and the test goes RED.
    #[test]
    fn a_start_value_goes_up_with_no_file_and_with_a_damaged_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let now = Arc::new(AtomicU64::new(1000));
        let first = source(dir.path(), &now).take().expect("a number");
        assert_eq!(first, 1000 * COUNTER_SIZE, "no file: the clock");
        assert_eq!(saved(dir.path()), 1000);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(NUMBER_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o7777, 0o600, "the file is private");
        }
        let second = source(dir.path(), &now).take().expect("a number");
        assert_eq!(second, 1001 * COUNTER_SIZE, "the saved value comes first");
        assert!(second > first);

        std::fs::write(dir.path().join(NUMBER_FILE), "not a number").unwrap();
        let damaged = source(dir.path(), &now).take().expect("a number");
        assert_eq!(damaged, 1000 * COUNTER_SIZE, "a damaged file reads as 0");
        assert_eq!(saved(dir.path()), 1000);
        let later = source(dir.path(), &now).take().expect("a number");
        assert!(later > damaged, "the next start goes up again");
    }

    /// A saved value above the clock gives the saved value and one. A
    /// full counter gives a new start value above the current one, also
    /// when the clock goes back. Each number is higher than each earlier
    /// one.
    ///
    /// Falsification: let a full counter keep the start value and wrap
    /// the counter. The number after the full counter then goes down,
    /// and the test goes RED.
    #[test]
    fn a_saved_value_above_the_clock_and_a_full_counter_go_up() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join(NUMBER_FILE), "5000\n").unwrap();
        let now = Arc::new(AtomicU64::new(1000));
        let numbers = source(dir.path(), &now);
        let first = numbers.take().expect("a number");
        assert_eq!(first, 5001 * COUNTER_SIZE, "above the saved value");
        assert_eq!(saved(dir.path()), 5001);
        if let Ok(mut state) = numbers.state.lock() {
            state.counter = COUNTER_SIZE - 1;
        }
        let last = numbers.take().expect("a number");
        assert_eq!(last, 5001 * COUNTER_SIZE + COUNTER_SIZE - 1);
        now.store(10, Ordering::SeqCst);
        let next = numbers.take().expect("a number");
        assert_eq!(next, 5002 * COUNTER_SIZE, "a new start value");
        assert!(next > last, "the numbers go up");
        assert_eq!(saved(dir.path()), 5002, "the new start value is saved");
    }

    /// The number file is deleted, and the counter is then full. The new
    /// start value is above the current one, also when the clock stays.
    /// The numbers go up.
    ///
    /// Falsification: let `new_start` ignore the current start value. The
    /// new start value is then the clock again, and the test goes RED.
    #[test]
    fn a_full_counter_after_a_deleted_file_starts_above_the_current_value() {
        let dir = tempfile::TempDir::new().unwrap();
        let now = Arc::new(AtomicU64::new(1000));
        let numbers = source(dir.path(), &now);
        let first = numbers.take().expect("a number");
        assert_eq!(first, 1000 * COUNTER_SIZE, "no file: the clock");
        std::fs::remove_file(dir.path().join(NUMBER_FILE)).unwrap();
        if let Ok(mut state) = numbers.state.lock() {
            state.counter = COUNTER_SIZE - 1;
        }
        let last = numbers.take().expect("a number");
        let next = numbers.take().expect("a number");
        assert_eq!(next, 1001 * COUNTER_SIZE, "above the current start value");
        assert!(next > last, "the numbers go up");
        assert_eq!(saved(dir.path()), 1001, "the new start value is saved");
    }

    /// A start value that the source cannot save stops the source. A
    /// later call gives no number, also when the save could pass then. A
    /// number over 64 bits stops the source too. The stop writes one line
    /// with no number.
    ///
    /// Falsification: let `take` give the number when the save fails. The
    /// first call then gives a number, and the test goes RED.
    #[test]
    fn a_value_that_the_source_cannot_save_stops_the_exchange() {
        let dir = tempfile::TempDir::new().unwrap();
        let gone = dir.path().join("gone");
        let now = Arc::new(AtomicU64::new(1000));
        let numbers = source(&gone, &now);
        let (first, lines) = lptr_log::capture::lines(|| numbers.take());
        assert_eq!(first, None, "no number with no save");
        assert_eq!(lines.len(), 1, "one line: {lines:?}");
        assert_eq!(lines[0].0, tracing::Level::WARN, "{lines:?}");
        assert!(lines[0].1.contains("stops"), "{lines:?}");
        assert!(!lines[0].1.contains("1000"), "no value: {lines:?}");
        std::fs::create_dir(&gone).unwrap();
        assert_eq!(numbers.take(), None, "the stop holds");
        assert!(!gone.join(NUMBER_FILE).exists());

        let high = tempfile::TempDir::new().unwrap();
        std::fs::write(high.path().join(NUMBER_FILE), format!("{}", u64::MAX >> 20)).unwrap();
        let numbers = source(high.path(), &now);
        assert_eq!(numbers.take(), None, "a number over 64 bits stops");
        let fit = (u64::MAX >> 20) - 1;
        std::fs::write(high.path().join(NUMBER_FILE), format!("{fit}")).unwrap();
        let numbers = source(high.path(), &now);
        assert_eq!(
            numbers.take(),
            Some((fit + 1) * COUNTER_SIZE),
            "the last start value fits"
        );
    }
}
