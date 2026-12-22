//! The line reader of the log routes.
//!
//! The Go archive writes the log of a tunnel server and the log of a
//! node into a pipe. The readers of both pipes use the one rule of this
//! module: a reader gives whole lines only.

/// The longest log line that a reader takes, in bytes.
const LINE_BYTES: usize = 8 * 1024;

/// The cut of a log stream into whole lines.
///
/// The cut keeps at most [`LINE_BYTES`] of one line. It gives a
/// line only after its line end came. A longer line is dropped whole,
/// through its line end. So the sink never gets a part of a line.
struct LineCut {
    /// The bytes of the current line, without its line end.
    line: Vec<u8>,
    /// True while the current line is over the bound. The cut drops
    /// its bytes until the line end.
    skipping: bool,
}

impl LineCut {
    /// A cut with an empty line.
    fn new() -> Self {
        Self {
            line: Vec::with_capacity(LINE_BYTES),
            skipping: false,
        }
    }

    /// Take one chunk of the stream, and give each whole line to
    /// `each`. A line with a carriage return before its line end loses
    /// it. An empty line gives nothing.
    fn take(&mut self, mut chunk: &[u8], each: &mut impl FnMut(String)) {
        while !chunk.is_empty() {
            let (part, rest, ended) = match chunk.iter().position(|b| *b == b'\n') {
                Some(end) => (&chunk[..end], &chunk[end + 1..], true),
                None => (chunk, &chunk[chunk.len()..], false),
            };
            if !self.skipping {
                if self.line.len() + part.len() > LINE_BYTES {
                    self.skipping = true;
                    self.line.clear();
                } else {
                    self.line.extend_from_slice(part);
                }
            }
            if ended {
                let text = self.line.strip_suffix(b"\r").unwrap_or(&self.line);
                if !self.skipping && !text.is_empty() {
                    each(String::from_utf8_lossy(text).into_owned());
                }
                self.skipping = false;
                self.line.clear();
            }
            chunk = rest;
        }
    }
}

/// Read each whole line of a log route until the end of the stream.
///
/// The function gives each line that ends with a line end to `each`.
/// It drops a last line with no line end: the close of a route can cut
/// a line. It drops a line above [`LINE_BYTES`] whole, so it never
/// gives a part of a line. Its memory stays at that bound. The function
/// returns at the end of the stream and at a read error.
pub(crate) fn read_log_lines(mut reader: impl std::io::Read, mut each: impl FnMut(String)) {
    let mut cut = LineCut::new();
    let mut buf = [0u8; 4096];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => return,
            Ok(read) => cut.take(&buf[..read], &mut each),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{LINE_BYTES, LineCut, read_log_lines};

    /// A stream at the bound of 8192 bytes or over it with no line end
    /// gives no line. A line of 100,000 bytes with a line end gives
    /// nothing, and the next line arrives whole. A line of exactly 8192
    /// bytes arrives. A line of 8193 bytes with a line end gives nothing.
    /// The test names the bound as a number, so a change of the constant
    /// fails it.
    ///
    /// Falsification: give a full part of the bound to the callback.
    /// The first case then gets a line and goes RED.
    #[test]
    fn the_log_reader_gives_no_part_of_a_long_line() {
        for len in [8192, 8193] {
            let mut lines = Vec::new();
            read_log_lines(&vec![b'x'; len][..], |line| lines.push(line));
            assert!(
                lines.is_empty(),
                "a stream of {len} bytes with no line end gave {} lines",
                lines.len()
            );
        }
        let mut stream = vec![b'y'; 100_000];
        stream.push(b'\n');
        stream.extend_from_slice(b"after\n");
        stream.extend(vec![b'w'; 8192]);
        stream.push(b'\n');
        stream.extend(vec![b'v'; 8193]);
        stream.push(b'\n');
        stream.extend_from_slice(b"last\n");
        let mut lines = Vec::new();
        read_log_lines(&stream[..], |line| lines.push(line));
        assert_eq!(lines.len(), 3, "three whole lines: {:?}", lines.first());
        assert_eq!(lines[0], "after");
        assert_eq!(lines[1].len(), 8192, "a line of the bound arrives");
        assert_eq!(lines[2], "last", "a line of 8193 bytes gives nothing");
    }

    /// The buffer of the reader stays at the bound while a long line
    /// passes in many chunks.
    #[test]
    fn the_log_reader_keeps_a_bounded_buffer() {
        let mut cut = LineCut::new();
        let mut lines = Vec::new();
        for _ in 0..100 {
            cut.take(&[b'z'; 1000], &mut |line| lines.push(line));
            assert!(
                cut.line.capacity() <= LINE_BYTES,
                "the buffer grew to {}",
                cut.line.capacity()
            );
        }
        cut.take(b"\nend\n", &mut |line| lines.push(line));
        assert_eq!(lines, ["end"]);
    }

    /// Each whole line arrives, and a last line with no line end does
    /// not.
    ///
    /// Falsification: give the last part to the callback. The list then
    /// holds the cut part and goes RED.
    #[test]
    fn the_log_reader_drops_a_cut_last_line() {
        let mut lines = Vec::new();
        read_log_lines(&b"one\r\ntwo\n\nthree"[..], |line| lines.push(line));
        assert_eq!(lines, ["one", "two"]);
    }
}
