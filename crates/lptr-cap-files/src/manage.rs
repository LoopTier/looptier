//! The manage requests of the files stream.
//!
//! A Controller makes a folder, touches a file, renames a path, or
//! removes a path on the Target. Each request gets one answer: `done`,
//! or, with `dry_run`, the `plan` of the paths that would change. A
//! removal answers `removing` first and `removed` at its end. A dry run
//! changes nothing. Every call blocks, so the stream task runs it on the
//! blocking pool.

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;

use lptr_ipc::{
    ERR_EXISTS, ERR_NAME_INVALID, ERR_NOT_A_FILE, ERR_NOT_EMPTY, ERR_SPECIAL_FILE, ERR_TOO_DEEP,
};

use crate::files_msg::{FilesMsg, MAX_BODY_BYTES, MAX_PATH_BYTES, WireBytes};
use crate::fs::FileError;

/// The bytes of a `plan` body that its paths may take. The rest of the
/// body holds the map around the list and the head of each path.
const PLAN_BYTES: usize = MAX_BODY_BYTES - 1_024;

/// The bytes that one path adds to a plan beyond its own length.
const PLAN_PATH_OVERHEAD: usize = 8;

/// The deepest folder level below its root that a removal opens.
///
/// The walk holds one open folder per level. macOS gives a launchd job
/// 256 descriptors by default. The bound keeps half of them for the
/// Sessions, the sockets, and the files of the Service. A deeper folder
/// is skipped and stays.
const MAX_REMOVAL_DEPTH: usize = 128;

/// One manage request, with its paths resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ManageRequest {
    /// Make one folder.
    Mkdir(PathBuf),
    /// Create an empty file, or set the time of a file to now.
    Touch(PathBuf),
    /// Rename or move one path.
    Rename {
        /// The path that moves.
        from: PathBuf,
        /// The new path.
        to: PathBuf,
        /// Whether an existing `to` is replaced.
        overwrite: bool,
        /// Whether the answer is the plan only.
        dry_run: bool,
    },
    /// Remove one path.
    Remove {
        /// The path.
        path: PathBuf,
        /// Whether a folder goes with its content.
        recursive: bool,
        /// Whether the answer is the plan only.
        dry_run: bool,
    },
}

/// The wire form of a path.
fn wire(path: &Path) -> WireBytes {
    WireBytes(path.as_os_str().as_encoded_bytes().to_vec())
}

/// Check that a path ends in a name that a person can manage.
///
/// A root and a path that ends in `..` give `name_invalid`. The home
/// itself passes, as `~` and `.` name it. The stream task refuses an
/// empty `remove` or `rename` path before it resolves the path.
fn checked(path: &Path) -> Result<&Path, FileError> {
    match path.file_name() {
        Some(_) => Ok(path),
        None => Err(FileError::new(ERR_NAME_INVALID, path)),
    }
}

/// A plan of the paths that a request would change.
///
/// The plan keeps the paths that fit one body. `more` counts the rest.
#[derive(Debug)]
struct Plan {
    /// The listed paths.
    entries: Vec<WireBytes>,
    /// The bytes of the listed paths.
    used: usize,
    /// The bytes that the listed paths may take.
    limit: usize,
    /// The paths that did not fit.
    more: u64,
}

impl Plan {
    /// An empty plan whose paths may take `limit` bytes.
    fn new(limit: usize) -> Self {
        Self {
            entries: Vec::new(),
            used: 0,
            limit,
            more: 0,
        }
    }

    /// Add one path.
    fn add(&mut self, path: &Path) {
        let path = wire(path);
        let cost = path.len() + PLAN_PATH_OVERHEAD;
        if self.more == 0 && self.used + cost <= self.limit {
            self.used += cost;
            self.entries.push(path);
        } else {
            self.more += 1;
        }
    }

    /// The answer of the plan.
    fn message(self) -> FilesMsg {
        FilesMsg::Plan {
            entries: self.entries,
            more: self.more,
        }
    }
}

/// The controls of one manage request.
#[derive(Debug, Clone)]
pub(crate) struct Controls {
    /// Set when the Controller asks for the stop, or when the stream
    /// closes. A removal checks it before each entry.
    pub(crate) stop: Arc<AtomicBool>,
    /// The wait before each entry of a removal. Only a test sets it.
    pub(crate) entry_delay: Duration,
    /// The wait after the end of a removal, before its answer goes. Only
    /// a test sets it, for a stop that comes after the last entry.
    pub(crate) answer_delay: Duration,
    /// The bytes that the paths of one plan may take.
    pub(crate) plan_bytes: usize,
    /// The queue of the `skipped` messages of a removal. A dry run has
    /// none, and its plan leaves a skipped folder out.
    pub(crate) skips: Option<tokio::sync::mpsc::Sender<FilesMsg>>,
    /// A step between the kind check and the open of `touch`. Only a
    /// test sets it, to change the name in that window.
    #[cfg(test)]
    pub(crate) before_touch_open: Option<fn(&Path)>,
}

impl Default for Controls {
    fn default() -> Self {
        Self {
            stop: Arc::new(AtomicBool::new(false)),
            entry_delay: Duration::ZERO,
            answer_delay: Duration::ZERO,
            plan_bytes: PLAN_BYTES,
            skips: None,
            #[cfg(test)]
            before_touch_open: None,
        }
    }
}

impl Controls {
    /// Whether the walk stops before its next entry.
    ///
    /// The wait of a test comes first, so a stop during the wait counts.
    fn stopped(&self) -> bool {
        if !self.entry_delay.is_zero() {
            std::thread::sleep(self.entry_delay);
        }
        self.stop.load(Ordering::Acquire)
    }

    /// Report one entry that the walk leaves, by its path below `root`.
    ///
    /// The call waits while the queue is full, so the report keeps the
    /// pace of the stream. A closed queue drops the report. A path over
    /// the bound of the protocol keeps its start, so the report encodes.
    fn skip(&self, path: &Path, root: &Path, reason: &str) {
        if let Some(skips) = &self.skips {
            let rel = path.strip_prefix(root).unwrap_or(path);
            let mut rel = rel.as_os_str().as_bytes().to_vec();
            rel.truncate(path_cut(&rel));
            let _ = skips.blocking_send(FilesMsg::Skipped {
                rel: WireBytes(rel),
                reason: reason.to_string(),
            });
        }
    }
}

/// The length of the start of `path` that fits the path bound of the
/// protocol.
///
/// A longer path loses its end. The cut never splits a UTF-8 character:
/// it moves back over the continuation bytes at the cut.
fn path_cut(path: &[u8]) -> usize {
    if path.len() <= MAX_PATH_BYTES {
        return path.len();
    }
    let mut cut = MAX_PATH_BYTES;
    // A UTF-8 character takes at most four bytes, so three steps reach
    // its first byte. A path of other bytes moves back three bytes at most.
    for _ in 0..3 {
        if path[cut] & 0xC0 != 0x80 {
            break;
        }
        cut -= 1;
    }
    cut
}

/// The end of a removal walk.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Removal {
    /// The paths that went, or that the plan holds.
    count: u64,
    /// Whether the walk stopped before its end.
    stopped: bool,
}

/// One open folder of a walk.
struct OpenFolder {
    /// The entry reader of the folder. Its descriptor opens the children.
    dir: Dir,
    /// The name of the folder in its parent. The root has its whole
    /// path here, as it opens under the current folder.
    name: CString,
    /// The absolute path of the folder, for the plan and the errors.
    path: PathBuf,
    /// The entries that this pass over the folder removed.
    removed: u64,
    /// Whether a skipped entry stays below the folder. The folder then
    /// stays too.
    kept: bool,
}

/// The flags that open one folder of a walk: never through a link.
fn folder_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Map an error of the system on one path to its protocol error.
fn walk_error(error: Errno, path: &Path) -> FileError {
    FileError::from_io(&io::Error::from(error), path)
}

/// Walk one folder tree, the content before its folder, and remove or
/// plan each path.
///
/// The walk opens the root by its path and each other folder under its
/// parent. Each open takes `O_NOFOLLOW`, so the walk never descends into
/// a link. It removes a link as a link. Without a
/// plan each path goes when the walk meets it, and the count grows with
/// each removal. The walk checks the stop before each entry. A stop
/// keeps the rest of the tree. The walk holds one open folder per level,
/// so its memory grows with the depth, not with the width.
///
/// A folder that is not empty at its end gets one more pass. That pass
/// takes an entry that the reader skipped or that appeared meanwhile. A
/// pass that removes nothing ends the walk with `not_empty`.
///
/// The walk opens no folder deeper than [`MAX_REMOVAL_DEPTH`]. It
/// reports such a folder as skipped with `too_deep` and goes on. That
/// folder and the folders above it stay.
fn walk(
    root: &Path,
    controls: &Controls,
    mut plan: Option<&mut Plan>,
) -> Result<Removal, FileError> {
    let mut removal = Removal::default();
    // The root opens by its whole path, as `rm -rf` opens it. A parent
    // that gives no read permission thus does not stop the removal.
    let name = CString::new(root.as_os_str().as_bytes())
        .map_err(|_| FileError::new(ERR_NAME_INVALID, root))?;
    let top = rustix::fs::CWD;
    if controls.stopped() {
        removal.stopped = true;
        return Ok(removal);
    }
    let folder = match rustix::fs::openat(top, &name, folder_flags(), Mode::empty()) {
        Ok(folder) => folder,
        // The root is no folder now: it goes as one entry.
        Err(Errno::NOTDIR | Errno::LOOP) => {
            match plan {
                Some(plan) => plan.add(root),
                None => rustix::fs::unlinkat(top, &name, AtFlags::empty())
                    .map_err(|error| walk_error(error, root))?,
            }
            removal.count = 1;
            return Ok(removal);
        }
        Err(error) => return Err(walk_error(error, root)),
    };
    let dir = Dir::new(folder).map_err(|error| walk_error(error, root))?;
    let mut stack = vec![OpenFolder {
        dir,
        name,
        path: root.to_path_buf(),
        removed: 0,
        kept: false,
    }];
    loop {
        let depth = stack.len();
        let Some(open) = stack.last_mut() else {
            break;
        };
        let entry = match open.dir.read() {
            Some(Ok(entry)) => entry,
            Some(Err(error)) => return Err(walk_error(error, &open.path)),
            None => {
                if controls.stopped() {
                    removal.stopped = true;
                    return Ok(removal);
                }
                let Some(mut done) = stack.pop() else {
                    break;
                };
                if done.kept {
                    if let Some(parent) = stack.last_mut() {
                        parent.kept = true;
                    }
                    continue;
                }
                let held = match stack.last() {
                    Some(parent) => parent.dir.fd(),
                    None => Ok(top),
                };
                let held = held.map_err(|error| walk_error(error, &done.path))?;
                let Some(plan) = plan.as_deref_mut() else {
                    match rustix::fs::unlinkat(held, &done.name, AtFlags::REMOVEDIR) {
                        Ok(()) => {
                            removal.count += 1;
                            if let Some(parent) = stack.last_mut() {
                                parent.removed += 1;
                            }
                        }
                        // POSIX allows `EEXIST` for a folder with content.
                        Err(Errno::NOTEMPTY | Errno::EXIST) if done.removed > 0 => {
                            done.dir.rewind();
                            done.removed = 0;
                            stack.push(done);
                        }
                        Err(Errno::NOTEMPTY | Errno::EXIST) => {
                            return Err(FileError::new(ERR_NOT_EMPTY, &done.path));
                        }
                        Err(error) => return Err(walk_error(error, &done.path)),
                    }
                    continue;
                };
                plan.add(&done.path);
                removal.count += 1;
                continue;
            }
        };
        let child = entry.file_name();
        if child == c"." || child == c".." {
            continue;
        }
        if controls.stopped() {
            removal.stopped = true;
            return Ok(removal);
        }
        let path = open
            .path
            .join(std::ffi::OsStr::from_bytes(child.to_bytes()));
        let fd = open
            .dir
            .fd()
            .map_err(|error| walk_error(error, &open.path))?;
        let folder = match entry.file_type() {
            FileType::Directory => true,
            FileType::Unknown => rustix::fs::statat(fd, child, AtFlags::SYMLINK_NOFOLLOW)
                .is_ok_and(|stat| FileType::from_raw_mode(stat.st_mode) == FileType::Directory),
            _ => false,
        };
        if folder && depth > MAX_REMOVAL_DEPTH {
            open.kept = true;
            controls.skip(&path, root, ERR_TOO_DEEP);
            continue;
        }
        if folder {
            match rustix::fs::openat(fd, child, folder_flags(), Mode::empty()) {
                Ok(opened) => {
                    let dir = Dir::new(opened).map_err(|error| walk_error(error, &path))?;
                    let name = child.to_owned();
                    stack.push(OpenFolder {
                        dir,
                        name,
                        path,
                        removed: 0,
                        kept: false,
                    });
                    continue;
                }
                // The folder became a link or a file: it goes as one.
                Err(Errno::NOTDIR | Errno::LOOP) => {}
                // Another process took the folder meanwhile.
                Err(Errno::NOENT) => continue,
                Err(error) => return Err(walk_error(error, &path)),
            }
        }
        match plan.as_deref_mut() {
            Some(plan) => plan.add(&path),
            None => match rustix::fs::unlinkat(fd, child, AtFlags::empty()) {
                Ok(()) => open.removed += 1,
                // Another process took the entry meanwhile.
                Err(Errno::NOENT) => continue,
                Err(error) => return Err(walk_error(error, &path)),
            },
        }
        removal.count += 1;
    }
    Ok(removal)
}

/// Run one manage request and give its answer.
pub(crate) fn run(request: &ManageRequest, controls: &Controls) -> Result<FilesMsg, FileError> {
    match request {
        ManageRequest::Mkdir(path) => {
            let path = checked(path)?;
            fs::create_dir(path).map_err(|error| FileError::from_io(&error, path))?;
            Ok(FilesMsg::Done {
                path: Some(wire(path)),
                from: None,
                to: None,
            })
        }
        ManageRequest::Touch(path) => {
            let path = checked(path)?;
            touch(path, controls)?;
            Ok(FilesMsg::Done {
                path: Some(wire(path)),
                from: None,
                to: None,
            })
        }
        ManageRequest::Rename {
            from,
            to,
            overwrite,
            dry_run,
        } => rename(checked(from)?, checked(to)?, *overwrite, *dry_run, controls),
        ManageRequest::Remove {
            path,
            recursive,
            dry_run,
        } => remove(checked(path)?, *recursive, *dry_run, controls),
    }
}

/// Create an empty file, or set the time of an existing file to now.
///
/// A link stays as it is and gives `not_a_file`, as a folder does. A
/// FIFO, a socket, and a device give `special_file`. The check comes
/// first, so no device opens. The open then follows no link and takes no
/// terminal, so a name that changed meanwhile gives the same codes.
fn touch(path: &Path, controls: &Controls) -> Result<(), FileError> {
    let special = || FileError::new(ERR_SPECIAL_FILE, path);
    if let Ok(meta) = fs::symlink_metadata(path) {
        let kind = meta.file_type();
        if kind.is_symlink() || kind.is_dir() {
            return Err(FileError::new(ERR_NOT_A_FILE, path));
        }
        if !kind.is_file() {
            return Err(special());
        }
    }
    #[cfg(test)]
    if let Some(step) = controls.before_touch_open {
        step(path);
    }
    #[cfg(not(test))]
    let _ = controls;
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|error| match error.raw_os_error() {
            // `O_NOFOLLOW` meets a link.
            Some(libc::ELOOP) => FileError::new(ERR_NOT_A_FILE, path),
            // A FIFO without a reader, or a socket.
            Some(libc::ENXIO) => special(),
            _ => FileError::from_io(&error, path),
        })?;
    let meta = file
        .metadata()
        .map_err(|error| FileError::from_io(&error, path))?;
    if !meta.is_file() {
        return Err(special());
    }
    file.set_modified(std::time::SystemTime::now())
        .map_err(|error| FileError::from_io(&error, path))
}

/// Rename one path. Without `overwrite` an existing `to` stays.
fn rename(
    from: &Path,
    to: &Path,
    overwrite: bool,
    dry_run: bool,
    controls: &Controls,
) -> Result<FilesMsg, FileError> {
    let meta = fs::symlink_metadata(from).map_err(|error| FileError::from_io(&error, from))?;
    if meta.is_dir() && below(to, from) {
        return Err(FileError::new(ERR_NAME_INVALID, to));
    }
    if !overwrite && fs::symlink_metadata(to).is_ok() {
        return Err(FileError::new(ERR_EXISTS, to));
    }
    if dry_run {
        let mut plan = Plan::new(controls.plan_bytes);
        plan.add(from);
        return Ok(plan.message());
    }
    if overwrite {
        fs::rename(from, to).map_err(|error| FileError::from_io(&error, to))?;
    } else {
        crate::fs::commit_no_replace(from, to).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                FileError::new(ERR_EXISTS, to)
            } else {
                FileError::from_io(&error, to)
            }
        })?;
    }
    Ok(FilesMsg::Done {
        path: None,
        from: Some(wire(from)),
        to: Some(wire(to)),
    })
}

/// Whether the new name of a folder lies inside that folder.
///
/// The system refuses such a move with `EINVAL`. The check gives the
/// dry run and the move one code: `name_invalid`. A parent that does
/// not resolve leaves the error to the move itself.
fn below(to: &Path, folder: &Path) -> bool {
    let (Some(parent), Ok(folder)) = (to.parent(), fs::canonicalize(folder)) else {
        return false;
    };
    fs::canonicalize(parent).is_ok_and(|parent| parent.starts_with(folder))
}

/// Remove one path. A folder with content needs `recursive`.
///
/// Without `recursive` a folder goes with one `rmdir`. The system then
/// refuses a folder with content, also a child that appeared a moment
/// ago. With it the folder goes in one walk that counts as it removes.
/// A dry run reads the folder, because it changes nothing.
fn remove(
    path: &Path,
    recursive: bool,
    dry_run: bool,
    controls: &Controls,
) -> Result<FilesMsg, FileError> {
    let meta = fs::symlink_metadata(path).map_err(|error| FileError::from_io(&error, path))?;
    let folder = meta.is_dir();
    if dry_run {
        if folder && !recursive {
            let empty = fs::read_dir(path)
                .map_err(|error| FileError::from_io(&error, path))?
                .next()
                .is_none();
            if !empty {
                return Err(FileError::new(ERR_NOT_EMPTY, path));
            }
        }
        let mut plan = Plan::new(controls.plan_bytes);
        if folder {
            walk(path, controls, Some(&mut plan))?;
        } else {
            plan.add(path);
        }
        return Ok(plan.message());
    }
    let removal = if folder && recursive {
        walk(path, controls, None)?
    } else if controls.stopped() {
        Removal {
            count: 0,
            stopped: true,
        }
    } else if folder {
        fs::remove_dir(path).map_err(|error| match error.raw_os_error() {
            // POSIX allows `EEXIST` for a folder with content.
            Some(libc::ENOTEMPTY | libc::EEXIST) => FileError::new(ERR_NOT_EMPTY, path),
            _ => FileError::from_io(&error, path),
        })?;
        Removal {
            count: 1,
            stopped: false,
        }
    } else {
        fs::remove_file(path).map_err(|error| FileError::from_io(&error, path))?;
        Removal {
            count: 1,
            stopped: false,
        }
    };
    Ok(FilesMsg::Removed {
        path: wire(path),
        count: removal.count,
        stopped: removal.stopped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A plan longer than its limit lists the paths that fit and counts
    /// the rest in `more`. The two parts name every path once.
    ///
    /// Falsification: let `Plan::add` count no path in `more`. The sum
    /// then falls short, and the test goes RED.
    #[test]
    fn a_long_plan_counts_the_rest() {
        let dir = tempfile::TempDir::new().expect("a temporary folder");
        let tree = dir.path().join("tree");
        std::fs::create_dir(&tree).expect("mkdir");
        for index in 0..40 {
            std::fs::write(tree.join(format!("file-{index:03}")), b"x").expect("write");
        }
        let controls = Controls {
            plan_bytes: 1_000,
            ..Controls::default()
        };
        let request = ManageRequest::Remove {
            path: tree.clone(),
            recursive: true,
            dry_run: true,
        };
        let FilesMsg::Plan { entries, more } = run(&request, &controls).expect("a plan") else {
            panic!("a plan answer");
        };
        assert!(more > 0, "the limit cuts the list: {}", entries.len());
        assert!(!entries.is_empty(), "the list holds the first paths");
        assert_eq!(entries.len() as u64 + more, 41, "the folder and 40 files");
        let mut expected: std::collections::BTreeSet<Vec<u8>> = (0..40)
            .map(|index| wire(&tree.join(format!("file-{index:03}"))).0)
            .collect();
        expected.insert(wire(&tree).0);
        let mut seen = std::collections::BTreeSet::new();
        for entry in &entries {
            assert!(expected.contains(&entry.0), "an expected path: {entry:?}");
            assert!(seen.insert(entry.0.clone()), "a path once: {entry:?}");
        }
        assert!(tree.join("file-039").exists(), "a dry run changes nothing");
    }

    /// Replace the file at `path` with a FIFO that has no reader.
    fn fifo_in_place(path: &Path) {
        std::fs::remove_file(path).expect("the checked file goes");
        let made = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("mkfifo runs");
        assert!(made.success(), "the FIFO exists");
    }

    /// A file that becomes a FIFO between the kind check and the open of
    /// `touch` gives `special_file`. The open takes no reader, so the
    /// system answers `ENXIO`.
    ///
    /// Falsification: map `ENXIO` to the plain I/O error. The answer is
    /// then `io_error`, and the test goes RED.
    #[test]
    fn touch_takes_a_fifo_after_the_check_as_special() {
        let dir = tempfile::TempDir::new().expect("a temporary folder");
        let path = dir.path().join("f");
        std::fs::write(&path, b"").expect("write");
        let controls = Controls {
            before_touch_open: Some(fifo_in_place),
            ..Controls::default()
        };
        let error =
            run(&ManageRequest::Touch(path.clone()), &controls).expect_err("a FIFO is no file");
        assert_eq!(error.code, ERR_SPECIAL_FILE, "{error:?}");
        let kind = std::fs::symlink_metadata(&path).expect("stat").file_type();
        assert!(
            std::os::unix::fs::FileTypeExt::is_fifo(&kind),
            "the FIFO stays"
        );
    }

    /// A path over the bound keeps its start up to the bound. The cut
    /// moves back to the first byte of a split character. For a path of
    /// other bytes it moves back three bytes at most.
    ///
    /// Falsification: let the cut take the bound alone. The split
    /// character then stays half, and the test goes RED.
    #[test]
    fn a_long_skip_path_keeps_its_start() {
        let short = vec![b'a'; MAX_PATH_BYTES];
        assert_eq!(path_cut(&short), MAX_PATH_BYTES);
        let ascii = vec![b'a'; MAX_PATH_BYTES + 9];
        assert_eq!(path_cut(&ascii), MAX_PATH_BYTES);
        // A character of four bytes stands across the bound.
        let mut wide = vec![b'a'; MAX_PATH_BYTES - 2];
        wide.extend_from_slice("\u{1F600}".as_bytes());
        wide.extend_from_slice(b"tail");
        let cut = path_cut(&wide);
        assert_eq!(cut, MAX_PATH_BYTES - 2);
        assert!(std::str::from_utf8(&wide[..cut]).is_ok());
        let other = vec![0x80; MAX_PATH_BYTES + 9];
        assert_eq!(path_cut(&other), MAX_PATH_BYTES - 3);
    }
}
