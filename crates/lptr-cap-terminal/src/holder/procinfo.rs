//! The current directory of another process of this user.
//!
//! An exec child of a terminal session runs in the current directory of
//! the shell of its pane. The holder reads that directory from the
//! operating system at the start of each child. Linux shows it as the
//! link `/proc/<pid>/cwd`. macOS gives it through `proc_pidinfo` with
//! the flavor `PROC_PIDVNODEPATHINFO`.
//!
//! The holder runs as the user of the shell, so each read is a read of
//! its own process. A process that ended gives an error.

use std::io;
use std::path::PathBuf;

/// Read the current directory of one process.
///
/// The answer is the path that the operating system reports. A process
/// that does not exist, and a process of another user, give an error.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn current_dir(pid: u32) -> io::Result<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/cwd"))
}

/// Read the current directory of one process.
///
/// The answer is the path that the operating system reports. A process
/// that does not exist, and a process of another user, give an error.
#[cfg(target_os = "macos")]
pub(crate) fn current_dir(pid: u32) -> io::Result<PathBuf> {
    use std::ffi::CStr;
    use std::os::unix::ffi::OsStrExt;

    let pid =
        libc::c_int::try_from(pid).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let size = std::mem::size_of::<libc::proc_vnodepathinfo>();
    let wanted =
        libc::c_int::try_from(size).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut info = std::mem::MaybeUninit::<libc::proc_vnodepathinfo>::zeroed();
    // SAFETY: `info` is a live local of the size that the call gets. The
    // call writes at most that many bytes into it and reads no other
    // memory of this process.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            info.as_mut_ptr().cast::<libc::c_void>(),
            wanted,
        )
    };
    if written <= 0 {
        return Err(io::Error::last_os_error());
    }
    if written != wanted {
        // A short answer holds no whole value.
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    // SAFETY: the value started zeroed, and the call wrote the whole value.
    // Every field is a plain number or an array of numbers, so every bit
    // pattern is valid.
    let info = unsafe { info.assume_init() };
    let path = &info.pvi_cdir.vip_path;
    // SAFETY: `path` is an array of arrays of `c_char` with no gaps. It
    // thus holds `size_of_val(path)` bytes in one block. The block lives
    // as long as `info`.
    let bytes = unsafe {
        std::slice::from_raw_parts(path.as_ptr().cast::<u8>(), std::mem::size_of_val(path))
    };
    let text = CStr::from_bytes_until_nul(bytes)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    if text.is_empty() {
        return Err(io::Error::from(io::ErrorKind::NotFound));
    }
    Ok(PathBuf::from(std::ffi::OsStr::from_bytes(text.to_bytes())))
}

/// Read the current directory of one process.
///
/// This system has no reader of that directory, so every read fails.
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
pub(crate) fn current_dir(_pid: u32) -> io::Result<PathBuf> {
    Err(io::Error::from(io::ErrorKind::Unsupported))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The directory of a child is the directory that it runs in.
    ///
    /// A shell starts in one temporary directory and then changes to a
    /// second one. The read gives the first directory, then the second.
    /// A process that ended gives an error.
    ///
    /// Falsification: let `current_dir` read the directory of this test
    /// process in place of the child. The first assertion then goes RED.
    #[test]
    fn reads_the_directory_of_a_child() {
        let first = tempfile::tempdir().expect("the directory must open");
        let second = tempfile::tempdir().expect("the directory must open");
        let ready = first.path().join("ready");
        let moved = second.path().join("moved");
        let script = format!(
            "touch '{}'; while [ ! -e '{}' ]; do sleep 0.02; done; cd '{}'; touch '{}'; exec sleep 30",
            ready.display(),
            first.path().join("go").display(),
            second.path().display(),
            moved.display(),
        );
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&script)
            .current_dir(first.path())
            .spawn()
            .expect("the shell must start");
        let pid = child.id();
        let wait = |path: &std::path::Path| {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
            while !path.exists() {
                assert!(std::time::Instant::now() < deadline, "{path:?} must appear");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        };
        wait(&ready);
        let canonical =
            |path: &std::path::Path| path.canonicalize().expect("the path must resolve");
        assert_eq!(
            canonical(&current_dir(pid).expect("the read must pass")),
            canonical(first.path()),
            "the start directory"
        );
        std::fs::write(first.path().join("go"), b"").expect("the mark must be written");
        wait(&moved);
        assert_eq!(
            canonical(&current_dir(pid).expect("the read must pass")),
            canonical(second.path()),
            "the directory after cd"
        );
        let _ = child.kill();
        let _ = child.wait();
        assert!(current_dir(pid).is_err(), "a process that ended has none");
    }
}
