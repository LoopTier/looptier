//! The manage requests of the files stream.
//!
//! A Controller makes a folder, touches a file, renames a path, or
//! removes a path on the Target. Each request gets one answer: `done`,
//! `removed`, or, with `dry_run`, the `plan` of the paths that would
//! change. A dry run changes nothing. Every call blocks, so the stream
//! task runs it on the blocking pool.

use std::fs;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use lptr_ipc::{ERR_EXISTS, ERR_NAME_INVALID, ERR_NOT_EMPTY};

use crate::files_msg::{FilesMsg, MAX_BODY_BYTES, WireBytes};
use crate::fs::FileError;

/// The bytes of a `plan` body that its paths may take. The rest of the
/// body holds the map around the list and the head of each path.
const PLAN_BYTES: usize = MAX_BODY_BYTES - 1_024;

/// The bytes that one path adds to a plan beyond its own length.
const PLAN_PATH_OVERHEAD: usize = 8;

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
/// empty `remove` path before it resolves the path.
fn checked(path: &Path) -> Result<&Path, FileError> {
    match path.file_name() {
        Some(_) => Ok(path),
        None => Err(FileError::new(ERR_NAME_INVALID, path)),
    }
}

/// A plan of the paths that a request would change.
///
/// The plan keeps the paths that fit one body. `more` counts the rest.
#[derive(Debug, Default)]
struct Plan {
    /// The listed paths.
    entries: Vec<WireBytes>,
    /// The bytes of the listed paths.
    used: usize,
    /// The paths that did not fit.
    more: u64,
}

impl Plan {
    /// Add one path.
    fn add(&mut self, path: &Path) {
        let path = wire(path);
        let cost = path.len() + PLAN_PATH_OVERHEAD;
        if self.more == 0 && self.used + cost <= PLAN_BYTES {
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

/// Visit a folder tree without a follow of a link, the content before
/// its folder. The answer is the number of visited paths.
fn walk_down(root: &Path, visit: &mut impl FnMut(&Path)) -> Result<u64, FileError> {
    let mut count = 0u64;
    let mut stack = vec![(root.to_path_buf(), false)];
    while let Some((path, opened)) = stack.pop() {
        let meta =
            fs::symlink_metadata(&path).map_err(|error| FileError::from_io(&error, &path))?;
        if meta.is_dir() && !opened {
            stack.push((path.clone(), true));
            let entries = fs::read_dir(&path).map_err(|error| FileError::from_io(&error, &path))?;
            for entry in entries {
                let entry = entry.map_err(|error| FileError::from_io(&error, &path))?;
                stack.push((entry.path(), false));
            }
            continue;
        }
        visit(&path);
        count += 1;
    }
    Ok(count)
}

/// Run one manage request and give its answer.
pub(crate) fn run(request: &ManageRequest) -> Result<FilesMsg, FileError> {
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
            touch(path).map_err(|error| FileError::from_io(&error, path))?;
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
        } => rename(checked(from)?, checked(to)?, *overwrite, *dry_run),
        ManageRequest::Remove {
            path,
            recursive,
            dry_run,
        } => remove(checked(path)?, *recursive, *dry_run),
    }
}

/// Create an empty file, or set the time of an existing file to now.
///
/// The open follows no link and takes no terminal. A folder gives
/// `not_a_file`.
fn touch(path: &Path) -> io::Result<()> {
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    file.set_modified(std::time::SystemTime::now())
}

/// Rename one path. Without `overwrite` an existing `to` stays.
fn rename(from: &Path, to: &Path, overwrite: bool, dry_run: bool) -> Result<FilesMsg, FileError> {
    fs::symlink_metadata(from).map_err(|error| FileError::from_io(&error, from))?;
    if !overwrite && fs::symlink_metadata(to).is_ok() {
        return Err(FileError::new(ERR_EXISTS, to));
    }
    if dry_run {
        let mut plan = Plan::default();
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

/// Remove one path. A folder with content needs `recursive`.
///
/// Without `recursive` a folder goes with one `rmdir`. The system then
/// refuses a folder with content, also a child that appeared a moment
/// ago. A dry run reads the folder, because it changes nothing.
fn remove(path: &Path, recursive: bool, dry_run: bool) -> Result<FilesMsg, FileError> {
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
        let mut plan = Plan::default();
        if folder {
            walk_down(path, &mut |visited| plan.add(visited))?;
        } else {
            plan.add(path);
        }
        return Ok(plan.message());
    }
    let count = if folder && recursive {
        let count = walk_down(path, &mut |_| {})?;
        fs::remove_dir_all(path).map_err(|error| FileError::from_io(&error, path))?;
        count
    } else if folder {
        fs::remove_dir(path).map_err(|error| match error.raw_os_error() {
            // POSIX allows `EEXIST` for a folder with content.
            Some(libc::ENOTEMPTY | libc::EEXIST) => FileError::new(ERR_NOT_EMPTY, path),
            _ => FileError::from_io(&error, path),
        })?;
        1
    } else {
        fs::remove_file(path).map_err(|error| FileError::from_io(&error, path))?;
        1
    };
    Ok(FilesMsg::Removed {
        path: wire(path),
        count,
    })
}
