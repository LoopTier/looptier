//! The receiver of a folder tree, shared by both ends.
//!
//! A tree arrives as entries in the order of a depth-first walk. The
//! first entry has an empty path: it is the root folder. Each later
//! entry names its path below the root with `/` between the names.
//!
//! The receiver opens the root once. It resolves the folder of each
//! entry from that open root, one name at a time, and never follows a
//! link on the way. A peer that sends a link and then a path below it
//! therefore writes nothing outside the root. Every create, link,
//! unlink, and rename then acts on the open folder of the entry.
//!
//! The receiver keeps a stack of the open folders of the current path.
//! A folder takes its final mode and time when the walk leaves it. The
//! state of the receiver thus grows with the depth of the tree, not with
//! the count of its entries.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use lptr_ipc::{
    ERR_EXISTS, ERR_HASH_MISMATCH, ERR_IO_ERROR, ERR_NAME_INVALID, ERR_NOT_A_FILE, ERR_SPECIAL_FILE,
};
use rustix::fs::{AtFlags, Mode, OFlags, RawMode, RenameFlags};
use sha2::{Digest, Sha256};

use crate::files_msg::EntryKind;
use crate::fs::{FileError, parse_time, safe_relative, system_time, temporary_name};

/// The status of a written tree entry.
pub const STATUS_WRITTEN: &str = "written";

/// The status of a skipped tree entry.
pub const STATUS_SKIPPED: &str = "skipped";

/// The status of a rejected tree entry.
pub const STATUS_REJECTED: &str = "rejected";

/// The mode bits that a received entry keeps: the permissions alone.
///
/// The set-user-ID, set-group-ID, and sticky bits never pass.
pub const TREE_MODE_BITS: u32 = 0o777;

/// The mode of a received folder while its content arrives.
///
/// The folder is never open to more accounts than its source. The owner
/// keeps full access until the walk leaves the folder. The answer never
/// exceeds `0o777`, so it fits the 16-bit mode type of macOS.
pub fn creation_mode(mode: u32) -> u32 {
    (mode & TREE_MODE_BITS) | 0o700
}

/// The flags that open one folder of a tree: never a link.
fn folder_flags() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// What one name in an open folder holds now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Existing {
    /// Nothing has the name.
    Missing,
    /// A folder has the name.
    Folder,
    /// A file, a link, or a special file has the name.
    Other,
}

/// One open folder of a tree.
#[derive(Debug)]
struct Folder {
    /// The open folder.
    fd: OwnedFd,
}

impl Folder {
    /// Open the folder `name` in this folder. A link fails.
    fn child(&self, name: &OsStr) -> io::Result<Self> {
        let fd = rustix::fs::openat(&self.fd, name, folder_flags(), Mode::empty())?;
        Ok(Self { fd })
    }

    /// A second handle on the same folder.
    fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            fd: self.fd.try_clone()?,
        })
    }

    /// What the name holds now, without a follow of a link.
    fn existing(&self, name: &OsStr) -> io::Result<Existing> {
        match rustix::fs::statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(stat) => {
                let kind = rustix::fs::FileType::from_raw_mode(stat.st_mode);
                Ok(if kind == rustix::fs::FileType::Directory {
                    Existing::Folder
                } else {
                    Existing::Other
                })
            }
            Err(rustix::io::Errno::NOENT) => Ok(Existing::Missing),
            Err(errno) => Err(errno.into()),
        }
    }

    /// Give the folder its mode bits and its time.
    fn finish(&self, mode: u32, mtime: Option<SystemTime>) {
        if let Some(mtime) = mtime
            && let Ok(fd) = self.fd.try_clone()
        {
            let _ = File::from(fd).set_modified(mtime);
        }
        // The mask keeps the value inside 16 bits, so the cast loses
        // nothing. `RawMode` is 16 bits wide on macOS.
        let raw = (mode & TREE_MODE_BITS) as RawMode;
        let _ = rustix::fs::fchmod(&self.fd, Mode::from_raw_mode(raw));
    }

    /// Give a temporary file its final name, and never replace a name.
    ///
    /// The ways are those of [`crate::fs::commit_no_replace`], each on
    /// this open folder.
    fn rename_no_replace(&self, temporary: &OsStr, name: &OsStr) -> io::Result<()> {
        let refused = |error: &rustix::io::Errno| {
            matches!(
                *error,
                rustix::io::Errno::INVAL
                    | rustix::io::Errno::NOTSUP
                    | rustix::io::Errno::NOSYS
                    | rustix::io::Errno::PERM
                    | rustix::io::Errno::XDEV
            ) || *error == rustix::io::Errno::OPNOTSUPP
        };
        let fd = &self.fd;
        match rustix::fs::renameat_with(fd, temporary, fd, name, RenameFlags::NOREPLACE) {
            Ok(()) => return Ok(()),
            Err(error) if !refused(&error) => return Err(error.into()),
            Err(_) => {}
        }
        match rustix::fs::linkat(fd, temporary, fd, name, AtFlags::empty()) {
            Ok(()) => {
                return rustix::fs::unlinkat(fd, temporary, AtFlags::empty()).map_err(|error| {
                    // The link of this call made the final name.
                    let _ = rustix::fs::unlinkat(fd, name, AtFlags::empty());
                    error.into()
                });
            }
            Err(error) if !refused(&error) => return Err(error.into()),
            Err(_) => {}
        }
        if self.existing(name)? != Existing::Missing {
            return Err(io::Error::from_raw_os_error(libc::EEXIST));
        }
        Ok(rustix::fs::renameat(fd, temporary, fd, name)?)
    }
}

/// A temporary file of a tree, deleted on drop unless committed.
struct TreePart {
    /// The open folder of the file.
    folder: Folder,
    /// The temporary name in that folder.
    temporary: OsString,
    /// The final name in that folder.
    name: OsString,
    /// The open temporary file.
    file: File,
    /// Whether the file reached its final name.
    committed: bool,
}

impl TreePart {
    /// Create a new private temporary file next to its final name.
    fn create(folder: Folder, name: &OsStr) -> io::Result<Self> {
        let mut random = [0u8; 4];
        getrandom::fill(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
        let temporary = temporary_name(name, random);
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::openat(&folder.fd, &temporary, flags, Mode::from_raw_mode(0o600))?;
        Ok(Self {
            folder,
            temporary,
            name: name.to_os_string(),
            file: File::from(fd),
            committed: false,
        })
    }

    /// Give the file its mode, its time, and its final name.
    ///
    /// Without `overwrite` the name is never replaced.
    fn commit(&mut self, overwrite: bool, mode: u32, mtime: Option<SystemTime>) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        self.file.sync_all()?;
        if let Some(mtime) = mtime {
            self.file.set_modified(mtime)?;
        }
        self.file
            .set_permissions(std::fs::Permissions::from_mode(mode & TREE_MODE_BITS))?;
        if overwrite {
            let fd = &self.folder.fd;
            rustix::fs::renameat(fd, &self.temporary, fd, &self.name)?;
        } else {
            self.folder.rename_no_replace(&self.temporary, &self.name)?;
        }
        self.committed = true;
        Ok(())
    }
}

impl Drop for TreePart {
    fn drop(&mut self) {
        if !self.committed {
            let _ = rustix::fs::unlinkat(&self.folder.fd, &self.temporary, AtFlags::empty());
        }
    }
}

/// One answer of the receiver to one entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeResult {
    /// The path of the entry, relative to the root.
    pub rel: Vec<u8>,
    /// The kind of the entry.
    pub kind: EntryKind,
    /// [`STATUS_WRITTEN`], [`STATUS_SKIPPED`], or [`STATUS_REJECTED`].
    pub status: &'static str,
    /// The error code of a skipped or rejected entry.
    pub reason: Option<&'static str>,
}

/// One folder on the current path of the walk.
struct OpenFolder {
    /// The path of the folder, relative to the root. The root is empty.
    rel: Vec<u8>,
    /// The open folder.
    folder: Folder,
    /// The mode bits of the source.
    mode: u32,
    /// The modification time of the source.
    mtime: Option<SystemTime>,
}

/// The file that takes chunks now.
struct CurrentFile {
    /// The path of the file, relative to the root.
    rel: Vec<u8>,
    /// The temporary file.
    part: TreePart,
    /// The hash of the received bytes.
    hasher: Sha256,
    /// The mode bits of the source.
    mode: u32,
    /// The modification time of the source.
    mtime: Option<SystemTime>,
}

/// The receiver of one folder tree.
///
/// The caller passes each message of the tree in order. Each entry
/// gets at most one [`TreeResult`]. A failed write of a chunk ends the
/// whole tree with an error. A hash that differs and a message out of
/// order do the same. The temporary file of the current file then goes.
pub struct TreeWriter {
    /// The local path of the root.
    root: PathBuf,
    /// Whether an existing file or link is replaced.
    overwrite: bool,
    /// The open folders of the current path, the root first.
    stack: Vec<OpenFolder>,
    /// The file that takes chunks now.
    current: Option<CurrentFile>,
    /// Whether the chunks of the current file are read and dropped.
    dropping: bool,
    /// Whether the root entry arrived.
    rooted: bool,
    /// The index of the received chunk whose first byte flips, plus one.
    corrupt_chunk: u64,
    /// The count of received chunks.
    chunks: u64,
}

impl TreeWriter {
    /// A receiver for the root at `root`.
    ///
    /// The root folder is made, or opened, when its entry arrives. An
    /// existing name that is no folder gives `exists` then.
    pub fn new(root: PathBuf, overwrite: bool) -> Self {
        Self {
            root,
            overwrite,
            stack: Vec::new(),
            current: None,
            dropping: false,
            rooted: false,
            corrupt_chunk: 0,
            chunks: 0,
        }
    }

    /// Flip the first byte of one received chunk, for a test hook.
    ///
    /// `index` counts the chunks of the whole tree from one. Zero flips
    /// no byte.
    pub fn corrupt_chunk(&mut self, index: u64) {
        self.corrupt_chunk = index;
    }

    /// Whether a file takes chunks now.
    pub fn in_file(&self) -> bool {
        self.current.is_some()
    }

    /// The local path of an entry, for an error text.
    fn path_of(&self, rel: &[u8]) -> PathBuf {
        self.root.join(OsStr::from_bytes(rel))
    }

    /// The error of a message out of the order of a tree.
    fn out_of_order(&self) -> FileError {
        FileError::new(ERR_IO_ERROR, &self.root)
    }

    /// Take the root entry: make or open the root folder.
    fn root_entry(&mut self, mode: u32, mtime: Option<SystemTime>) -> Result<(), FileError> {
        use std::os::unix::fs::DirBuilderExt;
        let root = &self.root;
        match std::fs::symlink_metadata(root) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => return Err(FileError::new(ERR_EXISTS, root)),
            Err(_) => std::fs::DirBuilder::new()
                .mode(creation_mode(mode))
                .create(root)
                .map_err(|error| FileError::from_io(&error, root))?,
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = rustix::fs::open(root, flags, Mode::empty())
            .map_err(|error| FileError::from_io(&io::Error::from(error), root))?;
        self.stack.push(OpenFolder {
            rel: Vec::new(),
            folder: Folder { fd },
            mode,
            mtime,
        });
        self.rooted = true;
        Ok(())
    }

    /// Finish the folders that the walk left, up to the folder of `parent`.
    fn leave_to(&mut self, parent: &[u8]) {
        while let Some(top) = self.stack.last() {
            let below = top.rel.is_empty()
                || top.rel == parent
                || (parent.starts_with(&top.rel) && parent.get(top.rel.len()) == Some(&b'/'));
            if below {
                break;
            }
            if let Some(done) = self.stack.pop() {
                done.folder.finish(done.mode, done.mtime);
            }
        }
    }

    /// Open the folder that holds `rel`, from the deepest open folder of
    /// the current path. No name on the way may be a link.
    ///
    /// The answer is the folder and the last name, or the code of the
    /// failure.
    fn parent_of<'a>(&mut self, rel: &'a [u8]) -> Result<(Folder, &'a OsStr), &'static str> {
        let (parent, name) = match rel.iter().rposition(|byte| *byte == b'/') {
            Some(cut) => (&rel[..cut], &rel[cut + 1..]),
            None => (&rel[..0], rel),
        };
        self.leave_to(parent);
        let Some(top) = self.stack.last() else {
            return Err(ERR_IO_ERROR);
        };
        let rest = if top.rel.is_empty() {
            parent
        } else {
            parent.get(top.rel.len() + 1..).unwrap_or_default()
        };
        let code = |error: io::Error| match error.raw_os_error() {
            // A link on the way: the peer tries to leave the root.
            Some(libc::ELOOP) => ERR_NAME_INVALID,
            _ => FileError::from_io(&error, Path::new("")).code,
        };
        let mut folder = top.folder.try_clone().map_err(code)?;
        for part in rest
            .split(|byte| *byte == b'/')
            .filter(|part| !part.is_empty())
        {
            let name = OsStr::from_bytes(part);
            folder = match folder.child(name) {
                Ok(child) => child,
                // Linux and macOS give `ENOTDIR` for a link with
                // `O_DIRECTORY` on some file systems.
                Err(error) if error.raw_os_error() == Some(libc::ENOTDIR) => {
                    let link = rustix::fs::statat(&folder.fd, name, AtFlags::SYMLINK_NOFOLLOW)
                        .map(|stat| {
                            rustix::fs::FileType::from_raw_mode(stat.st_mode)
                                == rustix::fs::FileType::Symlink
                        })
                        .unwrap_or(false);
                    return Err(if link { ERR_NAME_INVALID } else { code(error) });
                }
                Err(error) => return Err(code(error)),
            };
        }
        Ok((folder, OsStr::from_bytes(name)))
    }

    /// Take one entry.
    ///
    /// The root entry gives no result. Every other entry gives one, but
    /// a file that takes chunks gives its result at its end.
    pub fn entry(
        &mut self,
        rel: &[u8],
        kind: EntryKind,
        mode: u32,
        mtime: &str,
        target: Option<&[u8]>,
    ) -> Result<Option<TreeResult>, FileError> {
        if self.current.is_some() || self.dropping {
            return Err(self.out_of_order());
        }
        let mtime = parse_time(mtime).and_then(|(secs, nanos)| system_time(secs, nanos));
        if !self.rooted {
            if !rel.is_empty() || kind != EntryKind::Folder {
                return Err(self.out_of_order());
            }
            self.root_entry(mode, mtime)?;
            return Ok(None);
        }
        let result = |status, reason| {
            Ok(Some(TreeResult {
                rel: rel.to_vec(),
                kind,
                status,
                reason,
            }))
        };
        let is_file = kind == EntryKind::File;
        if !safe_relative(rel) {
            self.dropping = is_file;
            return result(STATUS_REJECTED, Some(ERR_NAME_INVALID));
        }
        let (folder, name) = match self.parent_of(rel) {
            Ok(found) => found,
            Err(code) => {
                self.dropping = is_file;
                let status = if code == ERR_NAME_INVALID {
                    STATUS_REJECTED
                } else {
                    STATUS_SKIPPED
                };
                return result(status, Some(code));
            }
        };
        let path = self.path_of(rel);
        let failed = |error: io::Error| FileError::from_io(&error, &path).code;
        let existing = match folder.existing(name) {
            Ok(existing) => existing,
            Err(error) => {
                self.dropping = is_file;
                return result(STATUS_SKIPPED, Some(failed(error)));
            }
        };
        match kind {
            EntryKind::Folder => {
                if existing == Existing::Other {
                    return result(STATUS_SKIPPED, Some(ERR_EXISTS));
                }
                if existing == Existing::Missing
                    && let Err(error) = rustix::fs::mkdirat(
                        &folder.fd,
                        name,
                        Mode::from_raw_mode(creation_mode(mode) as RawMode),
                    )
                {
                    return result(STATUS_SKIPPED, Some(failed(error.into())));
                }
                match folder.child(name) {
                    Ok(child) => {
                        self.stack.push(OpenFolder {
                            rel: rel.to_vec(),
                            folder: child,
                            mode,
                            mtime,
                        });
                        result(STATUS_WRITTEN, None)
                    }
                    Err(error) => result(STATUS_SKIPPED, Some(failed(error))),
                }
            }
            EntryKind::Link => {
                if existing == Existing::Folder || (existing == Existing::Other && !self.overwrite)
                {
                    return result(STATUS_SKIPPED, Some(ERR_EXISTS));
                }
                if existing == Existing::Other
                    && let Err(error) = rustix::fs::unlinkat(&folder.fd, name, AtFlags::empty())
                {
                    return result(STATUS_SKIPPED, Some(failed(error.into())));
                }
                let target = OsStr::from_bytes(target.unwrap_or_default());
                match rustix::fs::symlinkat(target, &folder.fd, name) {
                    Ok(()) => result(STATUS_WRITTEN, None),
                    Err(error) => result(STATUS_SKIPPED, Some(failed(error.into()))),
                }
            }
            EntryKind::File => {
                let blocked = match existing {
                    Existing::Folder => Some(ERR_NOT_A_FILE),
                    Existing::Other if !self.overwrite => Some(ERR_EXISTS),
                    _ => None,
                };
                if let Some(code) = blocked {
                    self.dropping = true;
                    return result(STATUS_SKIPPED, Some(code));
                }
                match TreePart::create(folder, name) {
                    Ok(part) => {
                        self.current = Some(CurrentFile {
                            rel: rel.to_vec(),
                            part,
                            hasher: Sha256::new(),
                            mode,
                            mtime,
                        });
                        Ok(None)
                    }
                    Err(error) => {
                        self.dropping = true;
                        result(STATUS_SKIPPED, Some(failed(error)))
                    }
                }
            }
            EntryKind::Other => result(STATUS_SKIPPED, Some(ERR_SPECIAL_FILE)),
        }
    }

    /// Take one chunk of the current file.
    pub fn chunk(&mut self, mut data: Vec<u8>) -> Result<(), FileError> {
        if self.dropping {
            return Ok(());
        }
        self.chunks += 1;
        if self.chunks == self.corrupt_chunk
            && let Some(byte) = data.first_mut()
        {
            *byte ^= 0xff;
        }
        let root = &self.root;
        let Some(file) = self.current.as_mut() else {
            return Err(FileError::new(ERR_IO_ERROR, root));
        };
        file.part.file.write_all(&data).map_err(|error| {
            FileError::from_io(&error, &root.join(OsStr::from_bytes(&file.rel)))
        })?;
        file.hasher.update(&data);
        Ok(())
    }

    /// Take the end of the current file and give the file its name.
    ///
    /// A hash that differs ends the whole tree with `hash_mismatch`.
    pub fn file_end(&mut self, rel: &[u8], sha256: &[u8]) -> Result<Option<TreeResult>, FileError> {
        if self.dropping {
            self.dropping = false;
            return Ok(None);
        }
        let Some(mut file) = self.current.take() else {
            return Err(self.out_of_order());
        };
        let path = self.path_of(&file.rel);
        if file.rel != rel || file.hasher.finalize_reset().as_slice() != sha256 {
            return Err(FileError::new(ERR_HASH_MISMATCH, &path));
        }
        let (status, reason) = match file.part.commit(self.overwrite, file.mode, file.mtime) {
            Ok(()) => (STATUS_WRITTEN, None),
            Err(error) => (STATUS_SKIPPED, Some(FileError::from_io(&error, &path).code)),
        };
        Ok(Some(TreeResult {
            rel: file.rel,
            kind: EntryKind::File,
            status,
            reason,
        }))
    }

    /// End the tree: every open folder takes its mode and its time, the
    /// root last.
    ///
    /// A tree without its root entry, and a tree that ends inside a
    /// file, give an error.
    pub fn finish(&mut self) -> Result<(), FileError> {
        if !self.rooted || self.current.is_some() || self.dropping {
            return Err(self.out_of_order());
        }
        while let Some(done) = self.stack.pop() {
            done.folder.finish(done.mode, done.mtime);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    /// A fixed modification time of the source folders, in seconds.
    const MTIME: i64 = 1_767_323_045;

    /// The permission bits of one path.
    fn mode_of(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).expect("stat").mode() & 0o7777
    }

    /// Send one file with its bytes and its hash.
    fn send_file(writer: &mut TreeWriter, rel: &[u8], bytes: &[u8], time: &str) {
        let answer = writer
            .entry(rel, EntryKind::File, 0o644, time, None)
            .expect("the file entry");
        assert_eq!(answer, None, "a file answers at its end");
        writer.chunk(bytes.to_vec()).expect("the chunk");
        let sha = Sha256::digest(bytes);
        let end = writer.file_end(rel, &sha).expect("the file end");
        assert_eq!(end.map(|result| result.status), Some(STATUS_WRITTEN));
    }

    /// An existing folder keeps its mode while the walk is inside it.
    /// The folder takes the source mode and time when the walk leaves
    /// it. A complete walk gives the same end.
    ///
    /// Falsification: drop the time of `Folder::finish`. The folder then
    /// keeps the time of its last change, and the test goes RED.
    #[test]
    fn an_existing_folder_takes_the_source_mode_when_left() {
        let dir = tempfile::TempDir::new().expect("a temporary folder");
        let time = crate::fs::format_time(MTIME, 0);
        for complete in [false, true] {
            let root = dir.path().join(format!("dest-{complete}"));
            let open = root.join("pub");
            std::fs::create_dir_all(&open).expect("mkdir");
            std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).expect("chmod");
            let mut writer = TreeWriter::new(root.clone(), false);
            writer
                .entry(b"", EntryKind::Folder, 0o755, &time, None)
                .expect("the root entry");
            let entry = writer
                .entry(b"pub", EntryKind::Folder, 0o700, &time, None)
                .expect("the folder entry");
            assert_eq!(entry.map(|result| result.status), Some(STATUS_WRITTEN));
            send_file(&mut writer, b"pub/a.txt", b"secret", &time);
            assert_eq!(
                mode_of(&open),
                0o777,
                "inside the walk the folder keeps its mode"
            );
            if complete {
                writer.finish().expect("the end of the tree");
            } else {
                // The next folder of the root: the walk leaves `pub`.
                writer
                    .entry(b"later", EntryKind::Folder, 0o755, &time, None)
                    .expect("the next folder");
            }
            assert_eq!(mode_of(&open), 0o700, "a left folder takes the source mode");
            let modified = std::fs::metadata(&open).expect("stat").mtime();
            assert_eq!(modified, MTIME, "a left folder takes the source time");
            assert_eq!(mode_of(&open.join("a.txt")), 0o644);
        }
    }
}
