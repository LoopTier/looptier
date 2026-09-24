//! The lines of `lptr` on the standard output and the standard error.
//!
//! A write to a stream can fail. A terminal that hung up gives EIO, and a
//! closed pipe gives EPIPE. The `println!` and `eprintln!` macros panic
//! at such a failure. The functions of this module ignore it. A command
//! that writes its lines through them thus ends with the exit code of its
//! own path.

use std::fmt::Display;
use std::io::{self, Write};

/// Write one line to the standard output. A failed write is ignored.
pub fn print_line(line: impl Display) {
    write_line(&mut io::stdout().lock(), line);
}

/// Write one line to the standard error. A failed write is ignored.
pub fn eprint_line(line: impl Display) {
    write_line(&mut io::stderr().lock(), line);
}

/// Write one line and a line break to a writer, then flush the writer.
///
/// A failed write or flush is ignored.
fn write_line(writer: &mut impl Write, line: impl Display) {
    let _ = writeln!(writer, "{line}");
    let _ = writer.flush();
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
}
