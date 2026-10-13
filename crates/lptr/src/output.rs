//! The lines of `lptr` on the standard output and the standard error.
//!
//! A write to a stream can fail. A terminal that hung up gives EIO, and a
//! closed pipe gives EPIPE. The `println!` and `eprintln!` macros panic
//! at such a failure. The functions of this module ignore it. A command
//! that writes its lines through them thus ends with the exit code of its
//! own path.

use std::fmt::Display;
use std::io::{self, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};

/// Write one line to the standard output. A failed write is ignored.
pub fn print_line(line: impl Display) {
    write_line(&mut io::stdout().lock(), line);
}

/// Write one line to the standard error. A failed write is ignored.
pub fn eprint_line(line: impl Display) {
    write_line(&mut io::stderr().lock(), line);
}

/// Write one line to the standard output and report a failed write.
///
/// A program that reads the output as data can go away. The control
/// client of an attach then needs the failure, so it can end.
pub fn try_print_line(line: impl Display) -> io::Result<()> {
    write_line_checked(&mut io::stdout().lock(), line)
}

/// Write lines to the standard output, one at a time.
///
/// The first failed write ends the output, and the failure is ignored.
/// A long table thus ends quietly when its reader leaves.
pub fn print_lines<I>(lines: I)
where
    I: IntoIterator,
    I::Item: Display,
{
    let _ = write_lines(&mut io::stdout().lock(), lines);
}

/// Report whether the reader of the standard output went away.
///
/// The call writes nothing. A command that prints its last text on the
/// standard error calls it first. It then ends quietly when the reader
/// left, as it does at a failed write.
pub fn stdout_closed() -> bool {
    closed_for_write(io::stdout().as_fd())
}

/// Report whether the reader of a write end went away.
///
/// The call polls the descriptor once and does not wait. A pipe with no
/// reader reports an error flag or a hang-up flag. A file, a terminal,
/// or a pipe with a reader reports neither.
fn closed_for_write(fd: BorrowedFd<'_>) -> bool {
    let mut entry = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: `entry` is one valid `pollfd` that lives for the whole call,
    // and the count is 1. The borrowed descriptor stays open during the
    // call. The zero timeout returns at once. The call writes only
    // `entry.revents`.
    let ready = unsafe { libc::poll(&mut entry, 1, 0) };
    ready > 0 && entry.revents & (libc::POLLERR | libc::POLLHUP) != 0
}

/// Write lines to a writer, each with a line break, then flush.
///
/// The answer is the first failure. No line follows that failure.
pub fn write_lines<I>(writer: &mut impl Write, lines: I) -> io::Result<()>
where
    I: IntoIterator,
    I::Item: Display,
{
    for line in lines {
        writeln!(writer, "{line}")?;
    }
    writer.flush()
}

/// Write one line and a line break to a writer, then flush the writer.
///
/// A failed write or flush is ignored.
fn write_line(writer: &mut impl Write, line: impl Display) {
    let _ = write_line_checked(writer, line);
}

/// Write one line and a line break to a writer, then flush the writer.
///
/// The answer is the first failure of the write or the flush.
fn write_line_checked(writer: &mut impl Write, line: impl Display) -> io::Result<()> {
    writeln!(writer, "{line}")?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A writer that fails every write and every flush with EIO, as a
    /// terminal that hung up.
    struct HungUp {
        /// The number of writes that the writer refused.
        refused: usize,
    }

    impl Write for HungUp {
        fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
            self.refused += 1;
            Err(io::Error::from_raw_os_error(libc::EIO))
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::from_raw_os_error(libc::EIO))
        }
    }

    /// A line gets its text and one line break. A writer that fails every
    /// write gets the line, and the call returns without a panic.
    ///
    /// Falsification: let `write_line` panic at a failed write. The call
    /// on the failing writer then panics, and the test goes RED.
    #[test]
    fn a_failed_write_is_ignored() {
        let mut written = Vec::new();
        write_line(&mut written, format_args!("{}: {}", "error", "text"));
        assert_eq!(written, b"error: text\n");

        let mut hung_up = HungUp { refused: 0 };
        write_line(&mut hung_up, "the return line");
        assert!(hung_up.refused > 0, "the line must go to the writer");
    }

    /// A pipe reads as closed for write only after its reader went away.
    ///
    /// Falsification: test only `POLLOUT` in `closed_for_write`. The open
    /// pipe then reads as closed, and the first assertion goes RED.
    #[test]
    fn a_pipe_with_no_reader_is_closed() {
        let (reader, writer) = io::pipe().expect("a pipe");
        assert!(
            !closed_for_write(writer.as_fd()),
            "a pipe with a reader is open"
        );
        drop(reader);
        assert!(
            closed_for_write(writer.as_fd()),
            "a pipe with no reader is closed"
        );
    }

    /// The checked form gives the line to the writer and reports the
    /// failure of a writer that refuses it.
    ///
    /// Falsification: let `write_line_checked` ignore both results and
    /// answer `Ok`. The failing writer then reports no error, and the test
    /// goes RED.
    #[test]
    fn a_failed_checked_write_is_reported() {
        let mut written = Vec::new();
        write_line_checked(&mut written, "{\"v\":1}").expect("a buffer takes the line");
        assert_eq!(written, b"{\"v\":1}\n");

        let mut hung_up = HungUp { refused: 0 };
        let failed = write_line_checked(&mut hung_up, "a line");
        assert_eq!(
            failed.map_err(|error| error.raw_os_error()),
            Err(Some(libc::EIO))
        );
    }
}
