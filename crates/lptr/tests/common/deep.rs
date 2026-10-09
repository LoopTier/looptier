//! Folders that a test reaches through descriptors.
//!
//! Each call takes one name below an open folder, so no call takes a
//! long path. A test thus makes and reads a tree whose paths pass the
//! `PATH_MAX` of the host. Linux allows 4096 bytes, macOS 1024 bytes.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;

/// One open folder.
#[allow(dead_code)]
pub struct Folder(OwnedFd);

/// The text of one name for a call of the system.
#[allow(dead_code)]
fn c_name(name: &str) -> CString {
    CString::new(name).expect("a name holds no NUL")
}

#[allow(dead_code)]
impl Folder {
    /// Open the folder at `path`. The path must be short.
    pub fn open(path: &Path) -> Self {
        let file = File::open(path).expect("the folder must open");
        assert!(
            file.metadata().expect("stat").is_dir(),
            "{} must be a folder",
            path.display()
        );
        Self(OwnedFd::from(file))
    }

    /// Open the folder `name` below this folder. The open never follows
    /// a link.
    pub fn child(&self, name: &str) -> io::Result<Self> {
        let name = c_name(name);
        let flags: libc::c_int =
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: the descriptor is open for the life of `self`. The name
        // is a NUL-terminated text that lives for the whole call.
        let fd = unsafe { libc::openat(self.0.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `openat` gave a new descriptor that nothing else owns.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Make the folder `name` below this folder and open it.
    pub fn make(&self, name: &str) -> Self {
        let text = c_name(name);
        let mode: libc::mode_t = 0o755;
        // SAFETY: the descriptor is open for the life of `self`. The name
        // is a NUL-terminated text that lives for the whole call.
        let answer = unsafe { libc::mkdirat(self.0.as_raw_fd(), text.as_ptr(), mode) };
        assert_eq!(answer, 0, "mkdir {name}: {}", io::Error::last_os_error());
        self.child(name).expect("the new folder must open")
    }

    /// Make the chain of `names` below this folder, one level per name.
    /// The answer is the last folder.
    pub fn make_chain<'a>(&self, names: impl IntoIterator<Item = &'a str>) -> Self {
        let mut names = names.into_iter();
        let first = names.next().expect("a chain has one name at least");
        let mut folder = self.make(first);
        for name in names {
            folder = folder.make(name);
        }
        folder
    }

    /// Open a file below this folder with `flags` and the `mode` of a
    /// new file.
    fn open_file(&self, name: &str, flags: libc::c_int, mode: libc::c_uint) -> io::Result<File> {
        let name = c_name(name);
        let flags = flags | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        // SAFETY: the descriptor is open for the life of `self`. The name
        // is a NUL-terminated text that lives for the whole call.
        // The mode passes as `c_uint`, the promoted type of a variadic
        // argument.
        let fd = unsafe { libc::openat(self.0.as_raw_fd(), name.as_ptr(), flags, mode) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `openat` gave a new descriptor that nothing else owns.
        Ok(File::from(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Write the new file `name` below this folder.
    pub fn write(&self, name: &str, bytes: &[u8]) {
        let flags: libc::c_int = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL;
        let mut file = self
            .open_file(name, flags, 0o644)
            .expect("the new file must open");
        file.write_all(bytes).expect("the file must take the bytes");
    }

    /// Read the file `name` below this folder.
    pub fn read(&self, name: &str) -> io::Result<Vec<u8>> {
        let mut file = self.open_file(name, libc::O_RDONLY, 0)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

/// The largest absolute path that Linux opens, in bytes. `PATH_MAX`
/// holds 4096 bytes with the closing NUL.
#[allow(dead_code)]
const LINUX_OPEN_BYTES: usize = 4_095;

/// The bound of a path in the files protocol, in bytes.
#[allow(dead_code)]
pub const PROTOCOL_PATH_BYTES: usize = 4_096;

/// A tree whose one file has a path below the root over 4096 bytes.
///
/// The root holds the file `a_top`, a chain of folders, and the file
/// `zz_after`, in this order of names. The last folder of the chain
/// holds the file of a 250-byte name. On Linux the absolute path of
/// that last folder still opens, so a walk by path lists it. The path
/// of the file below the root then passes 4096 bytes.
#[allow(dead_code)]
pub struct LongTree {
    /// The name of each folder of the chain.
    pub level: String,
    /// The number of folders in the chain.
    pub levels: usize,
    /// The name of the file at the end of the chain.
    pub long: String,
}

#[allow(dead_code)]
impl LongTree {
    /// Make the tree in the new folder `tree`.
    ///
    /// The chain fills the absolute path up to 4095 bytes. Its names take
    /// 149 bytes or more, so the chain has at most 27 folders. The paths
    /// of a removal plan of the tree thus fit one plan body.
    pub fn make(tree: &Path) -> Self {
        Self::make_with(tree, "z".repeat(250), |_| true)
    }

    /// Make the tree with a long name of 125 two-byte characters.
    ///
    /// The chain is chosen so that byte 4096 of the long path is inside
    /// a character. A cut of the path at 4096 bytes thus splits that
    /// character, and a cut at a character boundary keeps 4095 bytes.
    pub fn make_wide(tree: &Path) -> Self {
        // The long name starts at byte `start` of the path. Its
        // continuation bytes stand at odd offsets in the name.
        Self::make_with(tree, "\u{e9}".repeat(125), |start| {
            (PROTOCOL_PATH_BYTES - start) % 2 == 1
        })
    }

    /// Make the tree with the file name `long`. The chain fills the
    /// absolute path, and `fits` accepts the start of the long name
    /// in the path below the root.
    fn make_with(tree: &Path, long: String, fits: impl Fn(usize) -> bool) -> Self {
        std::fs::create_dir(tree).expect("mkdir tree");
        let root = tree.as_os_str().len();
        // A folder of the chain takes its name and one slash.
        let stride = (150..=255)
            .find(|stride| {
                let start = (LINUX_OPEN_BYTES - root) / stride * stride;
                start + long.len() > PROTOCOL_PATH_BYTES && fits(start)
            })
            .unwrap_or_else(|| panic!("the root {} is too long", tree.display()));
        let made = Self {
            level: "c".repeat(stride - 1),
            levels: (LINUX_OPEN_BYTES - root) / stride,
            long,
        };
        assert!(made.long_rel().len() > PROTOCOL_PATH_BYTES);
        let folder = Folder::open(tree);
        folder.write("a_top", b"TOP");
        folder.write("zz_after", b"AFTER");
        let last = folder.make_chain(std::iter::repeat_n(made.level.as_str(), made.levels));
        last.write(&made.long, b"LONG");
        made
    }

    /// The path below the root of the first `count` folders of the chain.
    pub fn chain(&self, count: usize) -> String {
        vec![self.level.as_str(); count].join("/")
    }

    /// The path below the root of the file at the end of the chain.
    pub fn long_rel(&self) -> String {
        format!("{}/{}", self.chain(self.levels), self.long)
    }

    /// Walk `count` folders of the chain below `tree` by descriptors.
    /// The answer is the last folder, or the error of the first folder
    /// that does not open.
    pub fn descend(&self, tree: &Path, count: usize) -> io::Result<Folder> {
        let mut folder = Folder::open(tree);
        for _ in 0..count {
            folder = folder.child(&self.level)?;
        }
        Ok(folder)
    }
}
