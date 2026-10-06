//! The file system work of the files capability.
//!
//! The module resolves a request path against the home of the Service
//! user. It reads one entry without a follow of a link, lists a folder,
//! and describes one path. It maps an error of the system to one error
//! code of the protocol. Every call blocks, so the stream task runs it
//! on the blocking pool.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

/// The longest part of a name that a temporary name keeps, in bytes.
///
/// The temporary name adds 20 bytes to that part. A name of 255 bytes,
/// the longest that Linux allows, then still gives a legal temporary
/// name.
pub const TEMPORARY_STEM_BYTES: usize = 200;

/// The temporary name of a transfer: `.<name>.<8 hex>.lptr-part`.
///
/// A name over [`TEMPORARY_STEM_BYTES`] is cut to that length. A cut of
/// a UTF-8 name keeps whole characters. The dot at the start hides the
/// file, and the random part keeps two transfers apart.
pub fn temporary_name(name: &OsStr, random: [u8; 4]) -> OsString {
    let bytes = name.as_bytes();
    let mut cut = bytes.len().min(TEMPORARY_STEM_BYTES);
    if let Ok(text) = std::str::from_utf8(bytes) {
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
    }
    let hex: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut temporary = b".".to_vec();
    temporary.extend_from_slice(&bytes[..cut]);
    temporary.extend_from_slice(format!(".{hex}.lptr-part").as_bytes());
    OsString::from_vec(temporary)
}

/// Create a new temporary file next to its final name.
///
/// The file takes the mode 0600, so no other account reads a partial
/// copy. The create fails when the name exists, so two transfers never
/// share one file. The answer is the path and the open file.
pub fn create_temporary(final_path: &Path) -> io::Result<(PathBuf, fs::File)> {
    let name = final_path.file_name().unwrap_or_default();
    let mut random = [0u8; 4];
    getrandom::fill(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
    let path = final_path.with_file_name(temporary_name(name, random));
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    Ok((path, file))
}

/// The longest name of one entry that a tree transfer writes, in bytes.
pub const MAX_TREE_NAME_BYTES: usize = 255;

/// Whether a relative path of a tree entry stays below its destination.
///
/// The path must not be empty or absolute, and must hold no NUL. Each
/// name between the `/` signs must not be empty, `.`, or `..`, and
/// must hold at most [`MAX_TREE_NAME_BYTES`] bytes.
pub fn safe_relative(rel: &[u8]) -> bool {
    !rel.is_empty()
        && rel.first() != Some(&b'/')
        && !rel.contains(&0)
        && rel.split(|byte| *byte == b'/').all(|name| {
            !name.is_empty() && name != b"." && name != b".." && name.len() <= MAX_TREE_NAME_BYTES
        })
}

/// Give a temporary file its final name, and never replace a name.
///
/// The call tries three ways in order. A rename with no replace comes
/// first. A file system that refuses that flag gets a hard link and an
/// unlink. A file system without both gets a rename after a check of
/// the name. FAT, exFAT, and some network shares are such file systems.
/// Only that last way leaves a window. A name that another process makes
/// between the check and the rename is replaced. A name that exists at
/// the check gives [`io::ErrorKind::AlreadyExists`].
pub fn commit_no_replace(temporary: &Path, final_path: &Path) -> io::Result<()> {
    commit_steps(temporary, final_path, rename_no_replace, |from, to| {
        link_then_unlink(from, to, |path| fs::remove_file(path))
    })
}

/// The three ways of [`commit_no_replace`], with the two atomic ways as
/// arguments.
///
/// The check and the plain rename run only after both atomic ways
/// refuse. Any other error of an atomic way ends the call with that
/// error.
fn commit_steps(
    temporary: &Path,
    final_path: &Path,
    rename: impl FnOnce(&Path, &Path) -> io::Result<()>,
    link: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    match rename(temporary, final_path) {
        Ok(()) => return Ok(()),
        Err(error) if !refused_by_file_system(&error) => return Err(error),
        Err(_) => {}
    }
    match link(temporary, final_path) {
        Err(error) if refused_by_file_system(&error) => {}
        linked => return linked,
    }
    // The window: a name made after this check is replaced. Neither
    // atomic way works on this file system.
    if fs::symlink_metadata(final_path).is_ok() {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists));
    }
    fs::rename(temporary, final_path)
}

/// Link a temporary file to its final name, then unlink the temporary
/// name.
///
/// A failed unlink takes the new link away again. The file then keeps
/// one name, and the call gives the error of the unlink. `unlink`
/// removes the temporary name.
fn link_then_unlink(
    temporary: &Path,
    final_path: &Path,
    unlink: impl Fn(&Path) -> io::Result<()>,
) -> io::Result<()> {
    fs::hard_link(temporary, final_path)?;
    unlink(temporary).inspect_err(|_| {
        // The link of this call made the final name, so the name holds
        // no other file.
        let _ = fs::remove_file(final_path);
    })
}

/// Whether a file system refused a call that it does not support.
///
/// `EPERM` comes from a file system without hard links, such as FAT.
fn refused_by_file_system(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EINVAL | libc::ENOTSUP | libc::ENOSYS | libc::EPERM | libc::EXDEV)
    ) || error.raw_os_error() == Some(libc::EOPNOTSUPP)
}

/// The C form of a path for a system call.
fn c_path(path: &Path) -> io::Result<std::ffi::CString> {
    std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// Rename a file, and fail when the new name exists.
///
/// Linux gives the flag to `renameat2` as `RENAME_NOREPLACE`.
#[cfg(target_os = "linux")]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    let (from, to) = (c_path(from)?, c_path(to)?);
    // SAFETY: both pointers point to NUL-terminated strings that live
    // for the whole call. The call keeps no pointer after it returns.
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            from.as_ptr(),
            libc::AT_FDCWD,
            to.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Rename a file, and fail when the new name exists.
///
/// macOS gives the flag to `renamex_np` as `RENAME_EXCL`.
#[cfg(target_os = "macos")]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    let (from, to) = (c_path(from)?, c_path(to)?);
    // SAFETY: both pointers point to NUL-terminated strings that live
    // for the whole call. The call keeps no pointer after it returns.
    let result = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The time of seconds and nanoseconds since 1970, also before 1970.
///
/// The nanoseconds count forward from the second, as [`parse_time`]
/// gives them. A time that the system cannot hold gives nothing.
pub fn system_time(secs: i64, nanos: u32) -> Option<SystemTime> {
    let whole = if secs >= 0 {
        UNIX_EPOCH.checked_add(Duration::from_secs(secs.unsigned_abs()))?
    } else {
        UNIX_EPOCH.checked_sub(Duration::from_secs(secs.unsigned_abs()))?
    };
    whole.checked_add(Duration::from_nanos(u64::from(nanos)))
}

/// The time of a file as seconds and nanoseconds since 1970.
///
/// A time before 1970 gives negative seconds.
pub fn file_time(meta: &fs::Metadata) -> (i64, u32) {
    (meta.mtime(), u32::try_from(meta.mtime_nsec()).unwrap_or(0))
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

    /// A long name gives a temporary name of at most 255 bytes. A cut of
    /// a UTF-8 name keeps whole characters.
    ///
    /// Falsification: drop the cut in `temporary_name`. A name of 255
    /// bytes then gives 275 bytes, and the test goes RED.
    #[test]
    fn a_long_name_gives_a_legal_temporary_name() {
        let random = [0xab, 0xcd, 0x01, 0x23];
        assert_eq!(
            temporary_name(OsStr::new("a.txt"), random),
            OsStr::new(".a.txt.abcd0123.lptr-part")
        );
        let long = format!("{}{}", "n".repeat(199), "é".repeat(28));
        assert_eq!(long.len(), 255);
        let temporary = temporary_name(OsStr::new(&long), random);
        assert!(temporary.len() <= 255, "{}", temporary.len());
        let text = temporary.to_str().expect("whole characters stay UTF-8");
        assert!(text.starts_with(&format!(".{}.", "n".repeat(199))));
        assert!(text.ends_with(".abcd0123.lptr-part"));
    }

    /// A time before 1970 converts with its sign, and the nanoseconds
    /// count forward from the second.
    ///
    /// Falsification: convert the seconds with `u64::try_from`. A time
    /// before 1970 then gives nothing, and the test goes RED.
    #[test]
    fn a_time_before_1970_converts() {
        let before = system_time(-1, 500_000_000).expect("a time before 1970");
        assert_eq!(
            UNIX_EPOCH.duration_since(before).expect("before 1970"),
            Duration::from_millis(500)
        );
        let after = system_time(5, 7).expect("a time after 1970");
        assert_eq!(
            after.duration_since(UNIX_EPOCH).expect("after 1970"),
            Duration::new(5, 7)
        );
    }

    /// The commit never replaces a name: an existing name gives
    /// `AlreadyExists`, and the temporary file stays for its owner.
    ///
    /// Falsification: let `commit_no_replace` call a plain rename. The
    /// existing file is then replaced, and the test goes RED.
    #[test]
    fn the_commit_never_replaces_a_name() {
        let dir = tempfile::TempDir::new().expect("a temporary folder");
        let final_path = dir.path().join("a.txt");
        let (temporary, mut file) = create_temporary(&final_path).expect("create");
        use std::io::Write;
        file.write_all(b"new").expect("write");
        let mode = fs::metadata(&temporary).expect("stat").mode() & 0o777;
        assert_eq!(mode, 0o600, "the temporary file is private");
        fs::write(&final_path, b"mine").expect("write");
        let error = commit_no_replace(&temporary, &final_path).expect_err("the name exists");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&final_path).expect("read"), b"mine");
        fs::remove_file(&final_path).expect("remove");
        commit_no_replace(&temporary, &final_path).expect("the name is free");
        assert_eq!(fs::read(&final_path).expect("read"), b"new");
        assert!(!temporary.exists(), "the temporary name is gone");
    }

    /// A relative path of a tree entry passes only when it stays below
    /// the destination.
    ///
    /// Falsification: accept a `..` name. The escape then passes, and the
    /// test goes RED.
    #[test]
    fn relative_paths_stay_below_the_destination() {
        for good in [&b"a"[..], b"a/b", b"a/.b", b"..a", &[b'n'; 255]] {
            assert!(safe_relative(good), "{:?}", String::from_utf8_lossy(good));
        }
        let long = [b'n'; 256];
        for bad in [
            &b""[..],
            b"/etc/x",
            b"../x",
            b"a/../../x",
            b"a/./b",
            b"a//b",
            b"a/",
            b"a\0b",
            &long,
        ] {
            assert!(!safe_relative(bad), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    /// A failed unlink after a good hard link leaves one name: the
    /// temporary name. The call gives the error of the unlink.
    ///
    /// Falsification: keep the link after the failed unlink. The final
    /// name then stays, and the test goes RED.
    #[test]
    fn a_failed_unlink_leaves_one_name() {
        let dir = tempfile::TempDir::new().expect("a temporary folder");
        let final_path = dir.path().join("a.txt");
        let (temporary, file) = create_temporary(&final_path).expect("create");
        drop(file);
        let error = link_then_unlink(&temporary, &final_path, |_| {
            Err(io::Error::from_raw_os_error(libc::EIO))
        })
        .expect_err("the unlink fails");
        assert_eq!(error.raw_os_error(), Some(libc::EIO));
        assert!(!final_path.exists(), "the final name is gone again");
        assert!(temporary.exists(), "the temporary name stays for its drop");
    }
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

    /// The check and the plain rename run only after both atomic ways
    /// refuse. A refusal of the rename alone goes to the link. Another
    /// error of either way ends the call, and nothing moves. A name that
    /// exists at the check stays.
    ///
    /// Falsification: go from a refused rename straight to the check.
    /// The failed link then no longer stops the move, and the test goes
    /// RED.
    #[test]
    fn the_last_way_runs_only_after_both_refuse() {
        use std::cell::RefCell;
        let refused = || Err(io::Error::from_raw_os_error(libc::EINVAL));
        let no_links = || Err(io::Error::from_raw_os_error(libc::EPERM));
        let failed = || Err(io::Error::from_raw_os_error(libc::EIO));
        type Way = fn() -> io::Result<()>;
        let cases: [(&str, Way, Way, bool, Option<i32>); 4] = [
            ("both refuse", refused, no_links, true, None),
            ("the link fails", refused, failed, false, Some(libc::EIO)),
            ("the rename fails", failed, no_links, false, Some(libc::EIO)),
            ("the link moves", refused, || Ok(()), false, None),
        ];
        for (label, rename, link, moved, error) in cases {
            let dir = tempfile::TempDir::new().expect("a temporary folder");
            let temporary = dir.path().join("t");
            let final_path = dir.path().join("f");
            fs::write(&temporary, b"new").expect("write");
            let calls = RefCell::new(Vec::new());
            let result = commit_steps(
                &temporary,
                &final_path,
                |_, _| {
                    calls.borrow_mut().push("rename");
                    rename()
                },
                |_, _| {
                    calls.borrow_mut().push("link");
                    link()
                },
            );
            assert_eq!(
                result.as_ref().err().and_then(io::Error::raw_os_error),
                error,
                "{label}"
            );
            assert_eq!(final_path.exists(), moved, "{label}: the last way ran");
            let expected = if label == "the rename fails" {
                vec!["rename"]
            } else {
                vec!["rename", "link"]
            };
            assert_eq!(*calls.borrow(), expected, "{label}");
        }

        let dir = tempfile::TempDir::new().expect("a temporary folder");
        let temporary = dir.path().join("t");
        let final_path = dir.path().join("f");
        fs::write(&temporary, b"new").expect("write");
        fs::write(&final_path, b"old").expect("write");
        let error = commit_steps(&temporary, &final_path, |_, _| refused(), |_, _| no_links())
            .expect_err("the name exists");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&final_path).expect("read"), b"old");
    }
}
