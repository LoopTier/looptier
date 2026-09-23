//! The pane: one pty and the shell in it.
//!
//! A [`Pane`] owns the master end of the pty and the shell child. It
//! reads the output of the shell, writes keys to the shell, sets the
//! size, and closes the pty. The pane grid joins it in a later step; this
//! module holds no grid.
//!
//! One task owns each pane: [`run`]. The rest of the holder reaches the
//! task through [`PaneCmd`] messages, so the master end has one owner. A
//! close drops the master end, and the kernel then hangs up the pty: the
//! shell gets SIGHUP. The holder itself sends no signal to the shell.

use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;
use std::process::ExitStatus;

use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, oneshot, watch};

use crate::holder::pty::{self, StartError};
use crate::session_msg::{MAX_DATA_BYTES, SizeTooLarge, check_pane_size};

/// The keys that wait for the pty before the pane takes no more.
///
/// A client that sends keys faster than the shell reads them fills this
/// queue. The pane then takes no command until the shell reads, so the
/// back pressure reaches the client.
const INPUT_QUEUE_LIMIT: usize = 64 * 1024;

/// The depth of the command channel of one pane.
pub(crate) const COMMAND_DEPTH: usize = 16;

/// One pane: the master end of a pty and the shell in it.
#[derive(Debug)]
pub struct Pane {
    /// The master end of the pty and the size.
    io: PaneIo,
    /// The shell child.
    child: tokio::process::Child,
    /// The process ID of the shell.
    shell_pid: u32,
}

/// The master end of the pty of a pane, with the size of the pane.
#[derive(Debug)]
pub struct PaneIo {
    /// The master end of the pty. Reads and writes do not block.
    master: AsyncFd<OwnedFd>,
    /// The number of columns.
    cols: u16,
    /// The number of rows.
    rows: u16,
}

impl Pane {
    /// Start a shell in a new pty.
    ///
    /// The size check comes first, then the shell check, then the pty,
    /// then the shell. A failure starts no process and leaves no
    /// descriptor open.
    pub fn start(shell: &Path, cwd: &Path, cols: u16, rows: u16) -> Result<Self, StartError> {
        check_pane_size(cols, rows)?;
        pty::check_shell(shell)?;
        let opened = pty::open_pty(cols, rows)?;
        let child = pty::spawn_shell(shell, cwd, opened.slave)?;
        let shell_pid = child
            .id()
            .ok_or_else(|| StartError::ResourceExhausted(io::Error::other("no shell pid")))?;
        let master = AsyncFd::new(opened.master).map_err(StartError::PtyUnavailable)?;
        Ok(Self {
            io: PaneIo { master, cols, rows },
            child,
            shell_pid,
        })
    }

    /// The process ID of the shell.
    pub fn shell_pid(&self) -> u32 {
        self.shell_pid
    }

    /// The size of the pane: columns, then rows.
    pub fn size(&self) -> (u16, u16) {
        self.io.size()
    }

    /// Read output of the shell. See [`PaneIo::read`].
    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.io.read(buf).await
    }

    /// Write keys to the shell. See [`PaneIo::write_some`].
    pub async fn write_some(&self, data: &[u8]) -> io::Result<usize> {
        self.io.write_some(data).await
    }

    /// Set a new size of the pane. See [`PaneIo::resize`].
    pub fn resize(&mut self, cols: u16, rows: u16) -> Result<(), ResizeError> {
        self.io.resize(cols, rows)
    }

    /// Wait until the shell ends.
    ///
    /// The call is cancel safe.
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        self.child.wait().await
    }

    /// Close the pty and keep the shell child.
    ///
    /// The master end closes here. The kernel then hangs up the pty, and
    /// the shell gets SIGHUP. The caller reaps the child that it gets
    /// back.
    pub fn close(self) -> tokio::process::Child {
        drop(self.io);
        self.child
    }

    /// Take the two parts of the pane: the pty end and the shell child.
    fn into_parts(self) -> (PaneIo, tokio::process::Child) {
        (self.io, self.child)
    }
}

impl PaneIo {
    /// The size of the pane: columns, then rows.
    pub fn size(&self) -> (u16, u16) {
        (self.cols, self.rows)
    }

    /// Read output of the shell.
    ///
    /// The answer 0 means that the output ended: every slave end is
    /// closed. The call is cancel safe.
    pub async fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.master.readable().await?;
            let answer = guard.try_io(|master| {
                // SAFETY: `buf` is a live buffer of `buf.len()` bytes, and
                // `read` writes at most that many.
                let read =
                    unsafe { libc::read(master.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                if read < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(read.unsigned_abs())
            });
            match answer {
                Ok(Ok(read)) => return Ok(read),
                // A pty whose slave ends are all closed answers EIO.
                Ok(Err(error)) if error.raw_os_error() == Some(libc::EIO) => return Ok(0),
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(error)) => return Err(error),
                // The readiness was stale. The loop waits again.
                Err(_) => continue,
            }
        }
    }

    /// Write keys to the shell and return the number of bytes written.
    ///
    /// The call waits until the pty takes at least one byte. It is cancel
    /// safe.
    pub async fn write_some(&self, data: &[u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.master.writable().await?;
            let answer = guard.try_io(|master| {
                // SAFETY: `data` is a live buffer of `data.len()` bytes, and
                // `write` reads at most that many.
                let written =
                    unsafe { libc::write(master.as_raw_fd(), data.as_ptr().cast(), data.len()) };
                if written < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(written.unsigned_abs())
            });
            match answer {
                Ok(Ok(written)) => return Ok(written),
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(error)) => return Err(error),
                Err(_) => continue,
            }
        }
    }

    /// Set a new size of the pane.
    ///
    /// A size outside the limits changes nothing: the pty keeps its size,
    /// and the shell gets no SIGWINCH.
    pub fn resize(&mut self, cols: u16, rows: u16) -> Result<(), ResizeError> {
        check_pane_size(cols, rows)?;
        let size = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: `size` is a live local of the shape that TIOCSWINSZ
        // reads. The descriptor is the open master end.
        let answer = unsafe {
            libc::ioctl(
                self.master.get_ref().as_raw_fd(),
                libc::TIOCSWINSZ as _,
                &size,
            )
        };
        if answer == -1 {
            return Err(ResizeError::Io(io::Error::last_os_error()));
        }
        self.cols = cols;
        self.rows = rows;
        Ok(())
    }
}

/// Why a resize failed.
#[derive(Debug, thiserror::Error)]
pub enum ResizeError {
    /// The size is outside the limits of a pane.
    #[error(transparent)]
    Size(#[from] SizeTooLarge),

    /// The pty refused the size.
    #[error("the pty refused the size: {0}")]
    Io(#[source] io::Error),
}

/// A command for the task of one pane.
#[derive(Debug)]
pub(crate) enum PaneCmd {
    /// Keys for the shell.
    Input(Vec<u8>),
    /// A new size.
    Resize {
        /// The number of columns.
        cols: u16,
        /// The number of rows.
        rows: u16,
        /// The answer of the resize.
        reply: oneshot::Sender<Result<(), SizeTooLarge>>,
    },
    /// Close the pty.
    Close {
        /// The answer after the close.
        done: oneshot::Sender<()>,
    },
}

/// How a pane ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PaneEnd {
    /// The shell exited with this code.
    Code(i32),
    /// A signal ended the shell.
    Signal(i32),
    /// The holder closed the pty.
    Closed,
}

/// Run the task of one pane until the shell ends or the holder closes it.
///
/// The task reads the output of the shell, writes the keys of the
/// clients, and applies each resize. It publishes the end of the pane on
/// `ended` and then calls `on_end`. After a close it still reaps the
/// shell.
pub(crate) async fn run(
    pane: Pane,
    mut commands: mpsc::Receiver<PaneCmd>,
    ended: watch::Sender<Option<PaneEnd>>,
    on_end: impl FnOnce(),
) {
    let (mut io, mut child) = pane.into_parts();
    let mut buf = vec![0u8; MAX_DATA_BYTES];
    let mut output_open = true;
    let mut input: Vec<u8> = Vec::new();
    let end = loop {
        tokio::select! {
            read = io.read(&mut buf), if output_open => {
                match read {
                    // The output ended. The shell end follows.
                    Ok(0) | Err(_) => output_open = false,
                    // The pane grid of the next step reads these bytes.
                    Ok(_) => {}
                }
            }
            written = io.write_some(&input), if !input.is_empty() => {
                match written {
                    Ok(count) => {
                        input.drain(..count.min(input.len()));
                    }
                    // A pty that takes no keys drops them.
                    Err(_) => input.clear(),
                }
            }
            status = child.wait() => {
                break match status {
                    Ok(status) => status_end(status),
                    Err(_) => PaneEnd::Closed,
                };
            }
            command = commands.recv(), if input.len() < INPUT_QUEUE_LIMIT => {
                match command {
                    Some(PaneCmd::Input(data)) => input.extend_from_slice(&data),
                    Some(PaneCmd::Resize { cols, rows, reply }) => {
                        let answer = match io.resize(cols, rows) {
                            Ok(()) => Ok(()),
                            Err(ResizeError::Size(refused)) => Err(refused),
                            // A pty that refuses a legal size keeps its old
                            // size. The client reads the size of the pane
                            // in its events.
                            Err(ResizeError::Io(_)) => Ok(()),
                        };
                        let _ = reply.send(answer);
                    }
                    Some(PaneCmd::Close { done }) => {
                        drop(io);
                        let _ = ended.send(Some(PaneEnd::Closed));
                        on_end();
                        let _ = done.send(());
                        // The shell ends on its own time after the hang
                        // up. The task reaps it.
                        let _ = child.wait().await;
                        return;
                    }
                    // Every sender is gone: the session left the table.
                    None => {
                        drop(io);
                        let _ = ended.send(Some(PaneEnd::Closed));
                        on_end();
                        let _ = child.wait().await;
                        return;
                    }
                }
            }
        }
    };
    drop(io);
    let _ = ended.send(Some(end));
    on_end();
}

/// Map the exit status of a shell.
fn status_end(status: ExitStatus) -> PaneEnd {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(code), _) => PaneEnd::Code(code),
        (None, Some(signal)) => PaneEnd::Signal(signal),
        (None, None) => PaneEnd::Closed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session_msg::{
        ERR_SIZE_TOO_LARGE, MAX_PANE_DIMENSION, PANE_BUDGET_BYTES, check_pane_size,
    };
    use std::time::Duration;

    /// Read the size of a pty through its master end.
    fn pty_size(pane: &Pane) -> (u16, u16) {
        // SAFETY: `winsize` holds four plain numbers. A zeroed value of
        // that shape is valid, and TIOCGWINSZ writes every field.
        let mut size: libc::winsize = unsafe { std::mem::zeroed() };
        // SAFETY: `size` is a live local of the shape that TIOCGWINSZ
        // writes. The descriptor is the open master end.
        let answer = unsafe {
            libc::ioctl(
                pane.io.master.get_ref().as_raw_fd(),
                libc::TIOCGWINSZ as _,
                &mut size,
            )
        };
        assert_eq!(answer, 0, "the size read must pass");
        (size.ws_col, size.ws_row)
    }

    /// Read the output of a pane until it holds `needle`, with a bound.
    async fn read_until(pane: &Pane, needle: &str) -> String {
        let mut seen = Vec::new();
        let mut buf = vec![0u8; 4096];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while !String::from_utf8_lossy(&seen).contains(needle) {
            let read = tokio::time::timeout_at(deadline, pane.read(&mut buf))
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "the pane must print {needle:?}: {}",
                        String::from_utf8_lossy(&seen)
                    )
                })
                .expect("the read must pass");
            assert!(read > 0, "the output ended before {needle:?}");
            seen.extend_from_slice(&buf[..read]);
        }
        String::from_utf8_lossy(&seen).into_owned()
    }

    /// Write every byte of a text to a pane.
    async fn type_text(pane: &Pane, text: &str) {
        let mut rest = text.as_bytes();
        while !rest.is_empty() {
            let written = pane.write_some(rest).await.expect("the write must pass");
            rest = &rest[written..];
        }
    }

    /// Sizes outside the limits give `size_too_large`, and a refused
    /// resize changes nothing.
    ///
    /// The table covers a zero dimension, a dimension over 10 000, and a
    /// grid over the budget. A start with such a size starts no shell. A
    /// resize of a running pane to 65535 by 65535 keeps the pty size, and
    /// the shell sees no SIGWINCH. A legal resize reaches the pty, and the
    /// shell sees one SIGWINCH.
    ///
    /// Falsification: move the size check of `Pane::resize` after the
    /// ioctl. The pty then takes the new size, and the size assertion
    /// goes RED.
    #[tokio::test]
    async fn size_limits() {
        let refused = [
            (0, 24),
            (80, 0),
            (10_001, 24),
            (24, 10_001),
            (4000, 1000),
            (65535, 65535),
            (10_000, 10_000),
        ];
        for (cols, rows) in refused {
            let error = check_pane_size(cols, rows).expect_err("the size must be refused");
            assert_eq!(error.code(), ERR_SIZE_TOO_LARGE, "{cols}x{rows}");
        }
        let accepted = [
            (1, 1),
            (80, 24),
            (MAX_PANE_DIMENSION, 1),
            (1, MAX_PANE_DIMENSION),
            (3355, 1000),
        ];
        for (cols, rows) in accepted {
            assert_eq!(check_pane_size(cols, rows), Ok(()), "{cols}x{rows}");
        }
        // The budget line: 3 355 443 cells of 5 bytes fit, one more cell
        // does not.
        const { assert!(3356 * 1000 * 5 > PANE_BUDGET_BYTES) };
        assert!(check_pane_size(3356, 1000).is_err());

        let shell = Path::new("/bin/sh");
        let cwd = std::env::temp_dir();
        match Pane::start(shell, &cwd, 4000, 1000) {
            Err(StartError::Size(refused)) => {
                assert_eq!((refused.cols, refused.rows), (4000, 1000))
            }
            other => panic!("a start over the budget must fail, got {other:?}"),
        }

        let mut pane = Pane::start(shell, &cwd, 80, 24).expect("the pane must start");
        assert_eq!(pty_size(&pane), (80, 24));
        // The shell counts each SIGWINCH and prints the count on demand.
        type_text(
            &pane,
            "n=0; trap 'n=$((n+1))' WINCH; echo ready-$((40+2))\n",
        )
        .await;
        read_until(&pane, "ready-42").await;

        match pane.resize(65535, 65535) {
            Err(ResizeError::Size(refused)) => {
                assert_eq!(refused.code(), ERR_SIZE_TOO_LARGE)
            }
            other => panic!("the resize must be refused, got {other:?}"),
        }
        assert_eq!(pane.size(), (80, 24), "the pane keeps its size");
        assert_eq!(pty_size(&pane), (80, 24), "the pty keeps its size");
        // The marker comes from the arithmetic of the shell, so the echo
        // of the typed line never holds it.
        type_text(&pane, "echo winch=$n first-$((6*7))\n").await;
        let seen = read_until(&pane, "first-42").await;
        assert!(
            seen.contains("winch=0 first-42"),
            "no SIGWINCH may reach the shell: {seen}"
        );

        pane.resize(100, 30).expect("a legal resize must pass");
        assert_eq!(pty_size(&pane), (100, 30));
        type_text(&pane, "echo winch=$n second-$((6*7))\n").await;
        let seen = read_until(&pane, "second-42").await;
        assert!(
            seen.contains("winch=1 second-42"),
            "the shell sees one SIGWINCH: {seen}"
        );

        let mut child = pane.close();
        tokio::time::timeout(Duration::from_secs(10), child.wait())
            .await
            .expect("the shell must end after the hang up")
            .expect("the wait must pass");
    }
}
