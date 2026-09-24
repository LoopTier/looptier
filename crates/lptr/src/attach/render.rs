//! The replica of the pane grid and its drawing on the local terminal.
//!
//! The attach keeps its own [`PaneGrid`]. A snapshot sets it up, and each
//! output event goes into it. The local terminal never gets the bytes of
//! the remote pty: it never answers a remote query, and a remote sequence
//! never changes it directly.
//!
//! A frame draws the whole replica. The frame resets the drawing state of
//! the local terminal, clears the screen, and writes the snapshot of the
//! replica through a filter. The filter passes the sequences that draw:
//! the text, the cursor moves, the colors, the character sets, the scroll
//! region, and the input modes that the keys of the pane need. It drops
//! every other sequence: the titles, the tab stops, the saved cursors,
//! and a cut sequence at the end. A switch of the pane to its alternate
//! screen becomes a clear of the screen: the whole attach draws on the
//! alternate screen of the local terminal. The frame runs inside one
//! synchronized update, so a terminal that knows that mode shows no half
//! frame.

use lptr_cap_terminal::session_msg::SessionMsg;
use lptr_grid::{PaneGrid, mode};

/// The start of a frame. It opens the synchronized update, hides the
/// cursor, and resets every mode that a frame can set.
const FRAME_START: &[u8] = b"\x1b[?2026h\x1b[?25l\x1b[0m\x1b(B\x1b)B\x0f\x1b[r\x1b[?6l\x1b[?7h\
\x1b[4l\x1b[?1l\x1b>\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1004l\x1b[?1005l\x1b[?1006l\
\x1b[?2004l\x1b[0 q\x1b[H\x1b[2J";

/// The end of a frame.
const FRAME_END: &[u8] = b"\x1b[?2026l";

/// The private modes that a frame passes to the local terminal.
///
/// The keys of the pane need the cursor key mode, the mouse modes, focus
/// reports, and bracketed paste. The drawing needs the origin mode, the
/// wrap mode, the cursor blink, and the cursor visibility.
const PASSED_PRIVATE_MODES: [u16; 12] = [1, 6, 7, 12, 25, 1000, 1002, 1003, 1004, 1005, 1006, 2004];

/// The private modes of a switch to the alternate screen.
const SCREEN_SWITCH_MODES: [u16; 3] = [47, 1047, 1049];

/// The replica of one pane grid.
#[derive(Default)]
pub struct Replica {
    /// The grid, once a snapshot set it up.
    grid: Option<PaneGrid>,
    /// A split snapshot that is not whole yet: its size and its bytes.
    partial: Option<((u16, u16), Vec<u8>)>,
    /// Whether the grid changed since the last frame.
    dirty: bool,
}

impl Replica {
    /// Build an empty replica.
    pub fn new() -> Self {
        Self::default()
    }

    /// Take one event of the pane.
    ///
    /// A whole snapshot builds a new grid. An output event feeds the grid.
    /// The replica ignores the answers of its grid: only the holder
    /// answers a query.
    pub fn take(&mut self, msg: &SessionMsg) {
        match msg {
            SessionMsg::Snapshot {
                cols,
                rows,
                data,
                more,
                ..
            } => {
                self.partial = Some(((*cols, *rows), data.clone()));
                if !more {
                    self.install();
                }
            }
            SessionMsg::SnapshotMore { data, more, .. } => {
                if let Some((_, bytes)) = self.partial.as_mut() {
                    bytes.extend_from_slice(data);
                }
                if !more {
                    self.install();
                }
            }
            SessionMsg::Output { data, .. } => {
                if let Some(grid) = self.grid.as_mut() {
                    let _ = grid.feed(data);
                    self.dirty = true;
                }
            }
            SessionMsg::Resized { cols, rows, .. } => {
                if let Some(grid) = self.grid.as_mut() {
                    grid.resize(*cols, *rows);
                    self.dirty = true;
                }
            }
            _ => {}
        }
    }

    /// Build the grid of a whole snapshot.
    fn install(&mut self) {
        if let Some(((cols, rows), bytes)) = self.partial.take() {
            let mut grid = PaneGrid::new(cols, rows, 0);
            let _ = grid.feed(&bytes);
            self.grid = Some(grid);
            self.dirty = true;
        }
    }

    /// Report whether the replica needs a new frame.
    pub fn dirty(&self) -> bool {
        self.dirty
    }

    /// Build one frame of the whole replica.
    ///
    /// `hint` is a line for the bottom row of the local terminal, and
    /// `rows` is the height of that terminal. The answer is nothing before
    /// the first snapshot.
    pub fn frame(&mut self, hint: Option<&str>, rows: u16) -> Option<Vec<u8>> {
        let grid = self.grid.as_ref()?;
        self.dirty = false;
        let snapshot = grid.snapshot();
        let mut out = FRAME_START.to_vec();
        out.extend_from_slice(&filter(&snapshot.data));
        if let Some(hint) = hint {
            // The hint row takes no part of the state. The cursor, the
            // pen, and the origin mode come back after it.
            out.extend_from_slice(b"\x1b7\x1b[?6l\x1b[");
            out.extend_from_slice(rows.max(1).to_string().as_bytes());
            out.extend_from_slice(b";1H\x1b[0;7m\x1b[2K");
            out.extend_from_slice(hint.as_bytes());
            out.extend_from_slice(b"\x1b[0m\x1b8");
        }
        if snapshot.modes & mode::CURSOR_VISIBLE != 0 {
            out.extend_from_slice(b"\x1b[?25h");
        }
        out.extend_from_slice(FRAME_END);
        Some(out)
    }
}

/// Filter the snapshot bytes of the replica for the local terminal.
///
/// The parser re-encodes each sequence that passes, so no byte of the
/// input reaches the output unread.
pub fn filter(bytes: &[u8]) -> Vec<u8> {
    let mut filter = Filter { out: Vec::new() };
    let mut parser = vte::Parser::new();
    parser.advance(&mut filter, bytes);
    filter.out
}

/// The sequences of a frame, rebuilt one by one.
struct Filter {
    /// The output for the local terminal.
    out: Vec<u8>,
}

impl Filter {
    /// Write one CSI sequence with its parameters.
    fn csi(&mut self, private: bool, params: &vte::Params, intermediates: &[u8], action: char) {
        self.out.extend_from_slice(b"\x1b[");
        if private {
            self.out.push(b'?');
        }
        for (index, group) in params.iter().enumerate() {
            if index > 0 {
                self.out.push(b';');
            }
            for (part, value) in group.iter().enumerate() {
                if part > 0 {
                    self.out.push(b':');
                }
                self.out.extend_from_slice(value.to_string().as_bytes());
            }
        }
        self.out.extend_from_slice(intermediates);
        let mut encoded = [0u8; 4];
        self.out
            .extend_from_slice(action.encode_utf8(&mut encoded).as_bytes());
    }

    /// Write one private mode.
    fn private_mode(&mut self, mode: u16, set: bool) {
        self.out.extend_from_slice(b"\x1b[?");
        self.out.extend_from_slice(mode.to_string().as_bytes());
        self.out.push(if set { b'h' } else { b'l' });
    }
}

impl vte::Perform for Filter {
    fn print(&mut self, c: char) {
        let mut encoded = [0u8; 4];
        self.out
            .extend_from_slice(c.encode_utf8(&mut encoded).as_bytes());
    }

    fn execute(&mut self, byte: u8) {
        // The shift of the character set passes. The encoder writes NUL
        // to end a print; the local terminal needs none.
        if matches!(byte, 0x0e | 0x0f) {
            self.out.push(byte);
        }
    }

    fn csi_dispatch(
        &mut self,
        params: &vte::Params,
        intermediates: &[u8],
        ignore: bool,
        action: char,
    ) {
        if ignore {
            return;
        }
        match (intermediates, action) {
            ([], 'H' | 'C' | 'B' | 'r' | 'm') => self.csi(false, params, &[], action),
            ([b' '], 'q') => self.csi(false, params, intermediates, action),
            ([], 'h' | 'l') if params.iter().all(|group| group == [4]) => {
                self.csi(false, params, &[], action);
            }
            ([b'?'], 'h' | 'l') => {
                let set = action == 'h';
                for group in params.iter() {
                    let Some(&mode) = group.first() else {
                        continue;
                    };
                    if SCREEN_SWITCH_MODES.contains(&mode) {
                        // The attach draws on one screen: a switch of the
                        // pane clears it.
                        if set {
                            self.out.extend_from_slice(b"\x1b[H\x1b[2J");
                        }
                    } else if PASSED_PRIVATE_MODES.contains(&mode) {
                        self.private_mode(mode, set);
                    }
                }
            }
            _ => {}
        }
    }

    fn esc_dispatch(&mut self, intermediates: &[u8], ignore: bool, byte: u8) {
        if ignore {
            return;
        }
        match (intermediates, byte) {
            ([b'(' | b')'], b'0' | b'B') | ([], b'=' | b'>') => {
                self.out.push(0x1b);
                self.out.extend_from_slice(intermediates);
                self.out.push(byte);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The filter passes the drawing and drops every other sequence.
    ///
    /// Titles, tab stops, saved cursors, and a screen switch never reach
    /// the local terminal. The synchronized update of the pane and a cut
    /// sequence at the end never reach it either. A switch to the alternate screen becomes a clear.
    ///
    /// Falsification: let the filter pass OSC strings. The title then
    /// reaches the output, and its assertion goes RED.
    #[test]
    fn filter_passes_the_drawing_only() {
        let input = b"\x1b]2;title\x1b\\\x1b[22;0t\x1b[3g\x1bH\x1b7\x1b8\
\x1b[1;1Hab\x1b[0;1;38:2::1:2:3m\xe6\xbc\xa2\x1b(0q\x1b(B\
\x1b[?1049h\x1b[?1h\x1b[?2026h\x1b[?47l\x1b[5 q\x1b[4h\x1b[2;3r\x1b=\0\x1b[6";
        let out = filter(input);
        let text = String::from_utf8_lossy(&out);
        assert_eq!(
            text,
            "\x1b[1;1Hab\x1b[0;1;38:2:0:1:2:3m漢\x1b(0q\x1b(B\x1b[H\x1b[2J\x1b[?1h\
\x1b[5 q\x1b[4h\x1b[2;3r\x1b="
        );
    }

    /// A frame draws the replica of the snapshot and its output.
    ///
    /// The frame holds the text of the pane and none of the queries of the
    /// pane. A split snapshot builds the grid only when it is whole.
    #[test]
    fn frame_draws_the_replica() {
        let mut source = PaneGrid::new(20, 4, 100);
        let _ = source.feed(b"hello\r\n\x1b[31mred\x1b[0m");
        let snapshot = source.snapshot();
        let (first, rest) = snapshot.data.split_at(3);
        let mut replica = Replica::new();
        replica.take(&SessionMsg::Snapshot {
            pane: 1,
            cols: 20,
            rows: 4,
            cursor: lptr_cap_terminal::session_msg::Cursor { col: 3, row: 1 },
            modes: snapshot.modes,
            data: first.to_vec(),
            more: true,
        });
        assert!(
            replica.frame(None, 4).is_none(),
            "no grid before the whole snapshot"
        );
        replica.take(&SessionMsg::SnapshotMore {
            pane: 1,
            data: rest.to_vec(),
            more: false,
        });
        replica.take(&SessionMsg::Output {
            pane: 1,
            data: b" world\x1b[6n\x1b[c".to_vec(),
        });
        assert!(replica.dirty());
        let frame = replica.frame(Some("detach: press d"), 4).expect("a frame");
        let mut screen = PaneGrid::new(20, 4, 0);
        let replies = screen.feed(&frame);
        assert!(replies.is_empty(), "a frame holds no query");
        let state = screen.state();
        assert_eq!(state.text(0), "hello");
        assert_eq!(state.text(1), "red world");
        assert_eq!(state.text(3), "detach: press d");
        assert!(!replica.dirty());
    }
}
