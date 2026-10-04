//! The file system work of the files capability.
//!
//! The module resolves a request path against the home of the Service
//! user. It reads one entry without a follow of a link, lists a folder,
//! and describes one path. It maps an error of the system to one error
//! code of the protocol. Every call blocks, so the stream task runs it
//! on the blocking pool.

use std::fs;
use std::io;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use lptr_ipc::{
    ERR_EXISTS, ERR_IO_ERROR, ERR_NAME_INVALID, ERR_NO_SPACE, ERR_NOT_A_FILE, ERR_NOT_A_FOLDER,
    ERR_NOT_EMPTY, ERR_NOT_FOUND, ERR_PERMISSION_DENIED, ERR_PROTECTED_FOLDER,
};

use crate::files_msg::{Entry, EntryKind, WireBytes};

/// The Unix mode bits that an entry reports: the permissions and the
/// set-user-ID, set-group-ID, and sticky bits.
const MODE_BITS: u32 = 0o7777;

/// Resolve a request path against the home of the Service user.
///
/// An empty path and `~` are the home. A path that starts with `~/` and
/// every relative path resolve under the home. An absolute path stays
/// as it is. `~user` is no expansion: it is a relative name under the
/// home. The answer drops `.` parts, double slashes, and a trailing
/// slash. It keeps `..`, because a link can make it differ from the
/// parent.
pub fn resolve(home: &Path, path: &str) -> PathBuf {
    let joined = if path.is_empty() || path == "~" {
        home.to_path_buf()
    } else if let Some(rest) = path.strip_prefix("~/") {
        home.join(rest)
    } else {
        home.join(path)
    };
    joined.components().collect()
}

/// One error of the file work, with the path that it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileError {
    /// The error code of the protocol.
    pub code: &'static str,
    /// The path that the error names.
    pub path: PathBuf,
    /// The error number of the system, for an `io_error`.
    pub errno: Option<i32>,
}

impl FileError {
    /// Map an error of the system on one path to its protocol code.
    pub fn from_io(error: &io::Error, path: &Path) -> Self {
        let (code, errno) = error_code(error);
        Self {
            code,
            path: path.to_path_buf(),
            errno,
        }
    }

    /// An error with a code and no error number.
    pub fn new(code: &'static str, path: &Path) -> Self {
        Self {
            code,
            path: path.to_path_buf(),
            errno: None,
        }
    }
}

/// Map an error of the system to one error code of the protocol.
///
/// `EACCES` is a permission denial. On macOS an `EPERM` comes from a
/// protected location, so it gets its own code. Every error without a
/// code of its own gives `io_error` and its error number.
pub fn error_code(error: &io::Error) -> (&'static str, Option<i32>) {
    match error.raw_os_error() {
        Some(libc::ENOENT) => (ERR_NOT_FOUND, None),
        Some(libc::EEXIST) => (ERR_EXISTS, None),
        Some(libc::ENOTDIR) => (ERR_NOT_A_FOLDER, None),
        Some(libc::EISDIR) => (ERR_NOT_A_FILE, None),
        Some(libc::ENOTEMPTY) => (ERR_NOT_EMPTY, None),
        Some(libc::EACCES) => (ERR_PERMISSION_DENIED, None),
        Some(libc::EPERM) if cfg!(target_os = "macos") => (ERR_PROTECTED_FOLDER, None),
        Some(libc::ENOSPC) => (ERR_NO_SPACE, None),
        Some(libc::ENAMETOOLONG) => (ERR_NAME_INVALID, None),
        Some(errno) => (ERR_IO_ERROR, Some(errno)),
        // An error without a number comes from the standard library
        // itself. A NUL byte in a path gives `InvalidInput`.
        None => match error.kind() {
            io::ErrorKind::NotFound => (ERR_NOT_FOUND, None),
            io::ErrorKind::PermissionDenied => (ERR_PERMISSION_DENIED, None),
            io::ErrorKind::InvalidInput => (ERR_NAME_INVALID, None),
            _ => (ERR_IO_ERROR, None),
        },
    }
}

/// Format a modification time as RFC 3339 in UTC.
///
/// The form is `YYYY-MM-DDTHH:MM:SSZ`. A time with nanoseconds adds
/// them as nine digits after a dot. A time before 1970 works too.
pub fn format_time(secs: i64, nanos: u32) -> String {
    let days = secs.div_euclid(86_400);
    let day_secs = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let (hour, minute, second) = (day_secs / 3600, day_secs % 3600 / 60, day_secs % 60);
    if nanos == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{nanos:09}Z")
    }
}

/// The years that [`parse_time`] takes.
///
/// RFC 3339 writes the year with four digits. A peer sends the text, so
/// the bound also keeps the day arithmetic far from an overflow.
const PARSE_YEARS: std::ops::RangeInclusive<i64> = 0..=9999;

/// Parse a time of [`format_time`] into seconds and nanoseconds.
///
/// The parser takes the UTC form with zero to nine digits after the
/// dot. A year outside 0 to 9999 and every other text give nothing.
pub fn parse_time(text: &str) -> Option<(i64, u32)> {
    let text = text.strip_suffix('Z')?;
    let (date, time) = text.split_once('T')?;
    let mut date_parts = date.splitn(3, '-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: i64 = date_parts.next()?.parse().ok()?;
    let day: i64 = date_parts.next()?.parse().ok()?;
    let (clock, fraction) = match time.split_once('.') {
        Some((clock, fraction)) => (clock, Some(fraction)),
        None => (time, None),
    };
    let mut clock_parts = clock.splitn(3, ':');
    let hour: i64 = clock_parts.next()?.parse().ok()?;
    let minute: i64 = clock_parts.next()?.parse().ok()?;
    let second: i64 = clock_parts.next()?.parse().ok()?;
    if !PARSE_YEARS.contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=60).contains(&second)
    {
        return None;
    }
    let nanos = match fraction {
        Some(digits) if !digits.is_empty() && digits.len() <= 9 => {
            let value: u32 = digits.parse().ok()?;
            value * 10u32.pow(9 - u32::try_from(digits.len()).ok()?)
        }
        Some(_) => return None,
        None => 0,
    };
    let days = days_from_civil(year, month, day);
    days.checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)
        .map(|secs| (secs, nanos))
}

/// Split a day count since 1970-01-01 into year, month, and day.
///
/// The method is the `civil_from_days` algorithm of Howard Hinnant.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

/// Count the days from 1970-01-01 to a date.
///
/// The method is the `days_from_civil` algorithm of Howard Hinnant.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Read one entry without a follow of a link.
///
/// `name` is the name of the entry in its folder. A link reports the
/// kind `link` and its target text. A FIFO, a device node, and a socket
/// report the kind `other`.
pub fn read_entry(path: &Path, name: Vec<u8>) -> io::Result<Entry> {
    let meta = fs::symlink_metadata(path)?;
    let file_type = meta.file_type();
    let kind = if file_type.is_symlink() {
        EntryKind::Link
    } else if file_type.is_dir() {
        EntryKind::Folder
    } else if file_type.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other
    };
    let target = if kind == EntryKind::Link {
        Some(WireBytes(fs::read_link(path)?.into_os_string().into_vec()))
    } else {
        None
    };
    let nanos = u32::try_from(meta.mtime_nsec()).unwrap_or(0);
    Ok(Entry {
        hidden: name.first() == Some(&b'.'),
        name: WireBytes(name),
        kind,
        size: meta.len(),
        mtime: format_time(meta.mtime(), nanos),
        mode: meta.mode() & MODE_BITS,
        target,
    })
}

/// List the entries of one folder.
///
/// The folder path itself follows a link, as `ls` does. Each entry is
/// read without a follow. `sink` takes each entry and answers false to
/// stop the walk. An entry that leaves the folder during the walk is
/// left out.
pub fn list_dir(path: &Path, mut sink: impl FnMut(Entry) -> bool) -> Result<(), FileError> {
    let meta = fs::metadata(path).map_err(|error| FileError::from_io(&error, path))?;
    if !meta.is_dir() {
        return Err(FileError::new(ERR_NOT_A_FOLDER, path));
    }
    let entries = fs::read_dir(path).map_err(|error| FileError::from_io(&error, path))?;
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name().into_vec();
        let Ok(item) = read_entry(&entry.path(), name) else {
            continue;
        };
        if !sink(item) {
            break;
        }
    }
    Ok(())
}

/// The description of one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatAnswer {
    /// The absolute path.
    pub path: PathBuf,
    /// The entry of the path.
    pub entry: Entry,
    /// The number of direct children of a folder that the user can read.
    pub children: Option<u64>,
}

/// Describe one path without a follow of a link.
///
/// A folder adds the number of its direct children: one read of the
/// folder, no recursion. A folder that the user cannot read gives no
/// count.
pub fn stat(path: &Path) -> Result<StatAnswer, FileError> {
    let name = path
        .file_name()
        .map(|name| name.to_os_string().into_vec())
        .unwrap_or_default();
    let entry = read_entry(path, name).map_err(|error| FileError::from_io(&error, path))?;
    let children = if entry.kind == EntryKind::Folder {
        fs::read_dir(path).ok().map(|entries| {
            let count = entries.filter(Result::is_ok).count();
            u64::try_from(count).unwrap_or(u64::MAX)
        })
    } else {
        None
    };
    Ok(StatAnswer {
        path: path.to_path_buf(),
        entry,
        children,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The home, `~`, `~/`, a relative path, and an absolute path each
    /// resolve by the rule. `~user` stays a name under the home.
    ///
    /// Falsification: expand every leading `~` like a shell. The `~kimi`
    /// case then leaves the home, and the test goes RED.
    #[test]
    fn paths_resolve_against_the_home() {
        let home = Path::new("/home/user");
        assert_eq!(resolve(home, ""), PathBuf::from("/home/user"));
        assert_eq!(resolve(home, "~"), PathBuf::from("/home/user"));
        assert_eq!(resolve(home, "~/"), PathBuf::from("/home/user"));
        assert_eq!(
            resolve(home, "~/docs/a"),
            PathBuf::from("/home/user/docs/a")
        );
        assert_eq!(resolve(home, "docs/a"), PathBuf::from("/home/user/docs/a"));
        assert_eq!(
            resolve(home, "./abcd:x"),
            PathBuf::from("/home/user/abcd:x")
        );
        assert_eq!(resolve(home, "/etc"), PathBuf::from("/etc"));
        assert_eq!(
            resolve(home, "~kimi/docs"),
            PathBuf::from("/home/user/~kimi/docs")
        );
        assert_eq!(resolve(home, "a/../b"), PathBuf::from("/home/user/a/../b"));
    }

    /// The time text round-trips, with and without nanoseconds, before
    /// and after 1970.
    ///
    /// Falsification: drop the leap-year term from `days_from_civil`. The
    /// leap day then parses one day off, and the test goes RED.
    #[test]
    fn time_text_round_trips() {
        assert_eq!(format_time(0, 0), "1970-01-01T00:00:00Z");
        assert_eq!(format_time(951_827_696, 0), "2000-02-29T12:34:56Z");
        assert_eq!(format_time(-1, 500), "1969-12-31T23:59:59.000000500Z");
        for (secs, nanos) in [(951_827_696, 0), (1_790_000_000, 123_456_789), (-86_401, 1)] {
            assert_eq!(
                parse_time(&format_time(secs, nanos)),
                Some((secs, nanos)),
                "{secs}.{nanos}"
            );
        }
        assert_eq!(
            parse_time("2026-10-03T10:00:00.5Z"),
            Some((1_791_021_600, 500_000_000))
        );
        assert_eq!(parse_time("2026-10-03 10:00:00Z"), None);
        assert_eq!(parse_time("2026-13-03T10:00:00Z"), None);
        assert_eq!(parse_time("-2026-10-03T10:00:00Z"), None);
        assert_eq!(parse_time("2026-10-03T-1:00:00Z"), None);
    }

    /// A year of a hostile peer gives nothing, with no overflow. The
    /// last year of four digits still parses.
    ///
    /// Falsification: drop the year bound from `parse_time`. The long
    /// year then overflows the day arithmetic and panics in a debug
    /// build, and the test goes RED.
    #[test]
    fn a_hostile_year_gives_nothing() {
        for text in [
            "99999999999999999-01-01T00:00:00Z",
            "999999999999-01-01T00:00:00Z",
            "10000-01-01T00:00:00Z",
        ] {
            assert_eq!(parse_time(text), None, "{text}");
        }
        assert_eq!(
            parse_time("9999-12-31T23:59:59Z"),
            Some((253_402_300_799, 0))
        );
    }

    /// Each error number maps to its code.
    ///
    /// Falsification: map `EACCES` to `io_error`. The second assertion
    /// then goes RED.
    #[test]
    fn errors_map_to_codes() {
        let code = |errno| error_code(&io::Error::from_raw_os_error(errno));
        assert_eq!(code(libc::ENOENT), (ERR_NOT_FOUND, None));
        assert_eq!(code(libc::EACCES), (ERR_PERMISSION_DENIED, None));
        assert_eq!(code(libc::ENOTDIR), (ERR_NOT_A_FOLDER, None));
        assert_eq!(code(libc::ENOSPC), (ERR_NO_SPACE, None));
        assert_eq!(code(libc::EIO), (ERR_IO_ERROR, Some(libc::EIO)));
        let eperm = code(libc::EPERM);
        if cfg!(target_os = "macos") {
            assert_eq!(eperm, (ERR_PROTECTED_FOLDER, None));
        } else {
            assert_eq!(eperm, (ERR_IO_ERROR, Some(libc::EPERM)));
        }
    }

    /// The entry reader reports each kind, the hidden flag, the mode,
    /// and the link text without a follow.
    ///
    /// Falsification: read the entry with `fs::metadata`. The link then
    /// reports the kind of its target, and the test goes RED.
    #[test]
    fn entries_report_kind_mode_and_link() {
        let dir = tempfile::TempDir::new().expect("a temporary folder");
        let root = dir.path();
        fs::create_dir(root.join("docs")).expect("mkdir");
        fs::write(root.join(".hidden"), b"abc").expect("write");
        fs::set_permissions(root.join(".hidden"), fs::Permissions::from_mode(0o4750))
            .expect("chmod");
        std::os::unix::fs::symlink("docs", root.join("l")).expect("link");
        std::os::unix::fs::symlink("../missing", root.join("dangling")).expect("link");

        let hidden = read_entry(&root.join(".hidden"), b".hidden".to_vec()).expect("read");
        assert_eq!(hidden.kind, EntryKind::File);
        assert!(hidden.hidden);
        assert_eq!(hidden.size, 3);
        assert_eq!(hidden.mode, 0o4750);

        let link = read_entry(&root.join("l"), b"l".to_vec()).expect("read");
        assert_eq!(link.kind, EntryKind::Link);
        assert_eq!(link.target, Some(WireBytes::from("docs")));
        let dangling = read_entry(&root.join("dangling"), b"dangling".to_vec()).expect("read");
        assert_eq!(dangling.kind, EntryKind::Link);
        assert_eq!(dangling.target, Some(WireBytes::from("../missing")));

        let mut names = Vec::new();
        list_dir(root, |entry| {
            names.push(entry.name.0);
            true
        })
        .expect("list");
        names.sort();
        assert_eq!(
            names,
            [&b".hidden"[..], b"dangling", b"docs", b"l"].map(<[u8]>::to_vec)
        );

        let answer = stat(root).expect("stat");
        assert_eq!(answer.children, Some(4));
        assert_eq!(
            list_dir(&root.join(".hidden"), |_| true),
            Err(FileError::new(ERR_NOT_A_FOLDER, &root.join(".hidden")))
        );
        assert_eq!(
            stat(&root.join("nothing")).map_err(|error| error.code),
            Err(ERR_NOT_FOUND)
        );
    }
}
