//! The raw mode of the local terminal during an attach.
//!
//! The attach puts the terminal of the command line in raw mode, so every
//! key reaches the pane. It draws on the alternate screen of the local
//! terminal, so the screen of the local shell comes back after the
//! attach. The guard restores both on every exit path: a detach, the end
//! of the session, an error, and a panic.

use std::io::{self, Write};
use std::os::fd::RawFd;

/// The sequence that leaves every mode that a frame can set, shows the
/// cursor, and leaves the alternate screen.
///
/// The cursor gets the default style of the local terminal and no blink
/// mode, as the normal cursor of terminfo.
pub const LEAVE_SEQUENCE: &[u8] =
    b"\x1b[?2026l\x1b[0m\x1b(B\x1b)B\x0f\x1b[r\x1b[?6l\x1b[?7h\x1b[4l\
\x1b[?1l\x1b>\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1004l\x1b[?1005l\x1b[?1006l\x1b[?2004l\
\x1b[0 q\x1b[?12l\x1b[?25h\x1b[?1049l";

/// The sequence that enters the alternate screen of the local terminal.
pub const ENTER_SEQUENCE: &[u8] = b"\x1b[?1049h\x1b[H\x1b[2J";

/// Report whether a descriptor is a terminal.
pub fn is_terminal(fd: RawFd) -> bool {
    // SAFETY: `isatty` takes one number and touches no memory.
    unsafe { libc::isatty(fd) == 1 }
}

/// The size of the terminal of a descriptor: columns, then rows.
///
/// The answer is nothing when the descriptor is no terminal or reports a
/// size of zero.
pub fn terminal_size(fd: RawFd) -> Option<(u16, u16)> {
    // SAFETY: `winsize` holds four plain numbers. A zeroed value of that
    // shape is valid, and TIOCGWINSZ writes every field.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: `size` is a live local of the shape that TIOCGWINSZ writes.
    let answer = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ as _, &mut size) };
    if answer == -1 || size.ws_col == 0 || size.ws_row == 0 {
        return None;
    }
    Some((size.ws_col, size.ws_row))
}

/// The raw mode of the local terminal, while the value lives.
#[derive(Debug)]
pub struct RawMode {
    /// The descriptor of the terminal input.
    input: RawFd,
    /// The settings before the attach.
    saved: libc::termios,
}

impl RawMode {
    /// Put the terminal in raw mode and enter the alternate screen.
    ///
    /// `input` is the descriptor of the terminal input. The sequences go
    /// to the standard output.
    pub fn enter(input: RawFd) -> io::Result<Self> {
        // SAFETY: `termios` holds plain numbers and arrays. A zeroed value
        // of that shape is valid, and `tcgetattr` writes every field.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `saved` is a live local of the shape that `tcgetattr`
        // writes.
        if unsafe { libc::tcgetattr(input, &mut saved) } == -1 {
            return Err(io::Error::last_os_error());
        }
        let mut raw = saved;
        // SAFETY: `raw` is a live local of the shape that `cfmakeraw`
        // changes.
        unsafe { libc::cfmakeraw(&mut raw) };
        // SAFETY: `raw` is a live local of the shape that `tcsetattr`
        // reads.
        if unsafe { libc::tcsetattr(input, libc::TCSANOW, &raw) } == -1 {
            return Err(io::Error::last_os_error());
        }
        let guard = Self { input, saved };
        write_all(ENTER_SEQUENCE)?;
        Ok(guard)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = write_all(LEAVE_SEQUENCE);
        // SAFETY: `saved` holds the settings that `tcgetattr` wrote at the
        // start. `tcsetattr` reads it and touches no other memory.
        unsafe {
            libc::tcsetattr(self.input, libc::TCSANOW, &self.saved);
        }
    }
}

/// Write bytes to the standard output and flush them.
pub fn write_all(bytes: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(bytes)?;
    out.flush()
}
