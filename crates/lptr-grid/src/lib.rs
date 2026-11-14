//! The pane grid of LoopTier: one terminal screen with its scrollback.
//!
//! A session holder feeds the bytes of a pseudo-terminal into a
//! [`PaneGrid`]. The grid parses them with the `vte` parser and keeps the
//! screen state: the rows, the cursor, the pen, the modes, and the
//! scrollback. The holder writes the [`Replies`] of [`PaneGrid::feed`] back
//! to the pseudo-terminal. A client that attaches later gets a
//! [`Snapshot`]. The bytes of the snapshot rebuild the same state in a new
//! grid of the same size. The client then feeds the next output into that
//! grid, and the two grids stay equal.
//!
//! # Design reference
//!
//! The design follows the tmux terminal multiplexer: the grid (`grid.c`,
//! `grid-view.c`), the screen (`screen.c`), the screen writer
//! (`screen-write.c`), and the input parser (`input.c`). tmux is under the
//! ISC license. This crate copies no tmux code; it takes the ideas only:
//!
//! - The cell encoding: a five-byte compact cell for plain text, and an
//!   extended cell for wide text, clusters, direct colors, and the other
//!   rare attributes.
//! - A wrap flag on each line.
//! - The scrollback with a line cap that drops the oldest ten percent at
//!   the cap. This crate adds a byte budget with the same rule.
//! - The rules for wide characters, combining marks, the pending wrap, the
//!   scroll region, the alternate screen, and a change of the height.
//!
//! The grid does not reflow text on a width change. It keeps the cells past
//! the new width and cuts them on read.
//!
//! # Differences from tmux
//!
//! A snapshot must rebuild every state exactly, so a few rules differ from
//! tmux. The comments of the code give the details.
//!
//! - A flag, a skin-tone modifier, or a character after a zero width
//!   joiner joins a cell only right after the print of that cell.
//! - A join that widens a cell needs room for the second column.
//! - An erase, an insert, or a delete that cuts a wide character clears
//!   both of its columns.
//! - ICH and IL with a large count clear all the cells or rows they move.
//! - In origin mode, a restored cursor stays above the region bottom.
//! - Any ESC ends a DCS string, as in the `vte` parser.
//! - A resize ends the repeat state of REP.
//! - In a pane of one row, a line feed at the bottom scrolls the row away,
//!   also with no scrollback. RI and SD at the top make the row empty.
//! - The grid keeps the new-line mode (LNM, mode 20).
//!
//! # The wrap sequence
//!
//! A snapshot marks the rows that wrapped with one private control
//! sequence: `CSI = Pn ; ... ; Pn z`. Each parameter is the number of a
//! row of the active screen, counted from 1 at the top of the screen. The
//! sequence sets the wrap flag of those rows. A row number of 0 or past the
//! last row has no effect.
//!
//! The sequence is in the private-use space of ECMA-48: its parameter
//! string starts with `=`, and its final byte is in the range 07/00 to
//! 07/14. Other terminals ignore it. Only this crate reads it, and no
//! client writes snapshot bytes to a terminal.
//!
//! # Mode bits
//!
//! [`Snapshot::modes`] is a bit set. The constants of the [`mode`] module
//! name the bits:
//!
//! | Bit | Constant | Mode |
//! | --- | --- | --- |
//! | 0 | [`mode::CURSOR_VISIBLE`] | the cursor is visible (DECTCEM, `?25`) |
//! | 1 | [`mode::INSERT`] | insert mode (IRM, `4`) |
//! | 2 | [`mode::APPLICATION_CURSOR_KEYS`] | application cursor keys (DECCKM, `?1`) |
//! | 3 | [`mode::APPLICATION_KEYPAD`] | application keypad (DECKPAM, `ESC =`) |
//! | 4 | [`mode::AUTOWRAP`] | automatic wrap (DECAWM, `?7`) |
//! | 5 | [`mode::MOUSE_NORMAL`] | mouse press reports (`?1000`) |
//! | 6 | [`mode::MOUSE_BUTTON_EVENT`] | mouse press and drag reports (`?1002`) |
//! | 7 | [`mode::MOUSE_ANY_EVENT`] | mouse reports of all motion (`?1003`) |
//! | 8 | [`mode::MOUSE_UTF8`] | UTF-8 mouse coordinates (`?1005`) |
//! | 9 | [`mode::MOUSE_SGR`] | SGR mouse reports (`?1006`) |
//! | 10 | [`mode::CURSOR_BLINKING`] | the cursor blinks (`?12`, DECSCUSR) |
//! | 11 | [`mode::NEW_LINE`] | new-line mode (LNM, `20`) |
//! | 12 | [`mode::BRACKETED_PASTE`] | bracketed paste (`?2004`) |
//! | 13 | [`mode::FOCUS_EVENTS`] | focus reports (`?1004`) |
//! | 14 | [`mode::ORIGIN`] | origin mode (DECOM, `?6`) |
//! | 15 | [`mode::SYNCHRONIZED_OUTPUT`] | synchronized output (`?2026`) |
//! | 16 | [`mode::ALTERNATE_SCREEN`] | the alternate screen is on (`?47`, `?1047`, `?1049`) |
//!
//! Bits 17 to 31 are not in use. At most one of the three mouse tracking
//! bits is set.

mod cell;
mod decode;
mod grid;
mod replies;
mod screen;
mod snapshot;
#[cfg(feature = "test-util")]
pub mod testing;
mod width;

use decode::Decoder;
use screen::{CursorShape, MODE_BLINKING, Screen};

pub use cell::{Cell, Color, attr};

/// The bits of [`Snapshot::modes`]. The crate documentation lists them.
pub mod mode {
    /// The cursor is visible (DECTCEM, private mode 25).
    pub const CURSOR_VISIBLE: u32 = 1 << 0;
    /// Insert mode (IRM, mode 4).
    pub const INSERT: u32 = 1 << 1;
    /// The cursor keys send the application form (DECCKM, private mode 1).
    pub const APPLICATION_CURSOR_KEYS: u32 = 1 << 2;
    /// The keypad sends the application form (DECKPAM, `ESC =`).
    pub const APPLICATION_KEYPAD: u32 = 1 << 3;
    /// Text wraps at the right margin (DECAWM, private mode 7).
    pub const AUTOWRAP: u32 = 1 << 4;
    /// Mouse reports of button presses and releases (private mode 1000).
    pub const MOUSE_NORMAL: u32 = 1 << 5;
    /// Also mouse reports of motion with a button down (private mode 1002).
    pub const MOUSE_BUTTON_EVENT: u32 = 1 << 6;
    /// Also mouse reports of all motion (private mode 1003).
    pub const MOUSE_ANY_EVENT: u32 = 1 << 7;
    /// Mouse reports use UTF-8 coordinates (private mode 1005).
    pub const MOUSE_UTF8: u32 = 1 << 8;
    /// Mouse reports use the SGR form (private mode 1006).
    pub const MOUSE_SGR: u32 = 1 << 9;
    /// The cursor blinks (private mode 12, or DECSCUSR).
    pub const CURSOR_BLINKING: u32 = 1 << 10;
    /// A line feed also returns to column 0 (LNM, mode 20).
    pub const NEW_LINE: u32 = 1 << 11;
    /// A paste comes between bracket marks (private mode 2004).
    pub const BRACKETED_PASTE: u32 = 1 << 12;
    /// The program wants focus reports (private mode 1004).
    pub const FOCUS_EVENTS: u32 = 1 << 13;
    /// Cursor rows count from the top of the scroll region (DECOM,
    /// private mode 6).
    pub const ORIGIN: u32 = 1 << 14;
    /// The program holds its output for one frame (private mode 2026).
    pub const SYNCHRONIZED_OUTPUT: u32 = 1 << 15;
    /// The alternate screen is on (private mode 47, 1047, or 1049).
    pub const ALTERNATE_SCREEN: u32 = 1 << 16;

    /// Every bit that a screen mode sets.
    pub(crate) const SCREEN_BITS: u32 = CURSOR_VISIBLE
        | INSERT
        | APPLICATION_CURSOR_KEYS
        | APPLICATION_KEYPAD
        | AUTOWRAP
        | MOUSE_NORMAL
        | MOUSE_BUTTON_EVENT
        | MOUSE_ANY_EVENT
        | MOUSE_UTF8
        | MOUSE_SGR
        | CURSOR_BLINKING
        | NEW_LINE
        | BRACKETED_PASTE
        | FOCUS_EVENTS
        | ORIGIN
        | SYNCHRONIZED_OUTPUT;
}

/// The default number of scrollback lines of a pane.
pub const DEFAULT_SCROLLBACK_LINES: usize = 5000;

/// The most scrollback lines of a pane. A larger value counts as this one.
pub const MAX_SCROLLBACK_LINES: usize = 10_000;

/// The byte budget of the scrollback lines of one pane.
///
/// The budget counts each scrollback line with the capacity of its
/// buffers. At the budget, the scrollback drops its oldest ten percent.
/// The visible screens do not count against the budget; the holder bounds
/// them by the size of the pane. The free slots of the list of scrollback
/// lines do not count either. The line cap bounds them.
pub const MEMORY_BUDGET_BYTES: usize = 16 * 1024 * 1024;

/// The largest snapshot of a pane of `cols` by `rows`, in bytes.
///
/// [`PaneGrid::snapshot`] never gives more bytes for a pane of that size.
/// A client that joins a split snapshot holds at most this many bytes.
/// Each cell of both screens counts 128 bytes: its SGR sequence, a NUL,
/// and its glyph. Each row adds 32 bytes, and each tab stop 16. The title
/// stack, the title, the working directory, and the open escape sequence
/// add at most 4128 bytes each. The rest takes at most 4096 bytes.
///
/// A pane of 80 by 24 gives about 552 KB. The largest pane that the
/// pane budget of the holder allows gives about 859 MB.
pub fn max_snapshot_bytes(cols: u16, rows: u16) -> usize {
    snapshot::max_bytes(cols, rows)
}

/// What a grid reports after a feed: the answers to the queries of a
/// program, and the bells.
///
/// The holder writes the bytes to the pseudo-terminal. A client grid
/// ignores them: only the holder answers a query.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Replies {
    pub(crate) bytes: Vec<u8>,
    pub(crate) bells: u32,
}

impl Replies {
    /// The reply bytes in the order of the queries.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Tells if no reply bytes came. A bell is not a reply byte.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Takes the reply bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// The number of bells (BEL, 0x07) in the fed bytes. A BEL that ends
    /// an OSC string is not a bell.
    pub fn bells(&self) -> u32 {
        self.bells
    }
}

/// The cursor position, counted from 0 at the top left.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    /// The column. It can equal the width: the next character then wraps
    /// to the next row first.
    pub col: u16,
    /// The row.
    pub row: u16,
}

/// The cursor style of DECSCUSR (`CSI Ps SP q`): a shape and its blink.
///
/// Each style has one value of Ps, which [`CursorStyle::decscusr`] gives.
/// A client sets the same style on its own terminal with `CSI Ps SP q`.
/// With [`CursorStyle::Default`], the terminal of the user chooses the
/// shape. The blink state is then the bit [`mode::CURSOR_BLINKING`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CursorStyle {
    /// Ps 0: the shape that the terminal of the user chooses.
    #[default]
    Default,
    /// Ps 1: a blinking block.
    BlinkingBlock,
    /// Ps 2: a steady block.
    SteadyBlock,
    /// Ps 3: a blinking underline.
    BlinkingUnderline,
    /// Ps 4: a steady underline.
    SteadyUnderline,
    /// Ps 5: a blinking vertical bar.
    BlinkingBar,
    /// Ps 6: a steady vertical bar.
    SteadyBar,
}

impl CursorStyle {
    /// The value of Ps in DECSCUSR for this style: 0 to 6.
    pub fn decscusr(self) -> u8 {
        match self {
            CursorStyle::Default => 0,
            CursorStyle::BlinkingBlock => 1,
            CursorStyle::SteadyBlock => 2,
            CursorStyle::BlinkingUnderline => 3,
            CursorStyle::SteadyUnderline => 4,
            CursorStyle::BlinkingBar => 5,
            CursorStyle::SteadyBar => 6,
        }
    }
}

/// The state of a grid for a client that attaches.
///
/// Feed [`Snapshot::data`] into a new grid of the same size. The new grid
/// then has the same rows, cursor, cursor style, pen, and modes. The scroll
/// region, the tab stops, the saved cursors, and both screens are also the
/// same. The wrap flag of every row is the same too, for every pane size.
/// The scrollback is not in the snapshot; a client fetches it with
/// [`PaneGrid::scrollback`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// The width in cells.
    pub cols: u16,
    /// The height in rows.
    pub rows: u16,
    /// The cursor position.
    pub cursor: Cursor,
    /// The modes as a bit set of the [`mode`] constants. The data sets
    /// the same modes; this field serves a client without a grid.
    pub modes: u32,
    /// The escape sequences that rebuild the state.
    pub data: Vec<u8>,
}

/// One terminal screen with its scrollback.
///
/// The grid holds no I/O. The holder feeds it the bytes of the
/// pseudo-terminal; a client feeds it a snapshot and the output events.
pub struct PaneGrid {
    decoder: Decoder,
    screen: Screen,
}

impl PaneGrid {
    /// Makes an empty grid of `cols` by `rows` cells.
    ///
    /// A size of 0 counts as 1. `scrollback_lines` is the line cap of the
    /// scrollback. A cap of 0 turns the scrollback off. A value above
    /// [`MAX_SCROLLBACK_LINES`] counts as that maximum.
    pub fn new(cols: u16, rows: u16, scrollback_lines: usize) -> PaneGrid {
        PaneGrid {
            decoder: Decoder::new(),
            screen: Screen::new(
                usize::from(cols),
                usize::from(rows),
                scrollback_lines.min(MAX_SCROLLBACK_LINES),
            ),
        }
    }

    /// Parses bytes of the pseudo-terminal and changes the state.
    ///
    /// The bytes can end anywhere, also inside a character or inside an
    /// escape sequence. The next call goes on from there. Returns the
    /// answers to the queries in the bytes and the count of bells.
    pub fn feed(&mut self, bytes: &[u8]) -> Replies {
        let mut replies = Replies::default();
        self.decoder.feed(&mut self.screen, bytes, &mut replies);
        replies
    }

    /// Changes the size, with no reflow.
    ///
    /// A lower screen moves its top rows into the scrollback; a taller
    /// screen takes them back. A narrower screen keeps the cells past the
    /// new width and cuts them on read. Every line keeps its wrap flag.
    pub fn resize(&mut self, cols: u16, rows: u16) {
        self.screen.resize(usize::from(cols), usize::from(rows));
    }

    /// Takes a snapshot of the state.
    pub fn snapshot(&self) -> Snapshot {
        let (cols, rows) = self.size();
        Snapshot {
            cols,
            rows,
            cursor: self.cursor(),
            modes: self.modes(),
            data: snapshot::encode(&self.screen, &self.decoder.tail()),
        }
    }

    /// The size in cells: the columns and the rows.
    pub fn size(&self) -> (u16, u16) {
        (to_u16(self.screen.cols), to_u16(self.screen.rows))
    }

    /// The cursor position.
    pub fn cursor(&self) -> Cursor {
        Cursor {
            col: to_u16(self.screen.cx),
            row: to_u16(self.screen.cy),
        }
    }

    /// The cursor style that a program set with DECSCUSR.
    ///
    /// Private mode 12 changes the blink of a set shape too. A snapshot
    /// keeps the style, so a client grid gives the same style.
    pub fn cursor_style(&self) -> CursorStyle {
        let blinking = self.screen.modes & MODE_BLINKING != 0;
        match (self.screen.shape, blinking) {
            (CursorShape::Default, _) => CursorStyle::Default,
            (CursorShape::Block, true) => CursorStyle::BlinkingBlock,
            (CursorShape::Block, false) => CursorStyle::SteadyBlock,
            (CursorShape::Underline, true) => CursorStyle::BlinkingUnderline,
            (CursorShape::Underline, false) => CursorStyle::SteadyUnderline,
            (CursorShape::Bar, true) => CursorStyle::BlinkingBar,
            (CursorShape::Bar, false) => CursorStyle::SteadyBar,
        }
    }

    /// The modes as a bit set of the [`mode`] constants.
    pub fn modes(&self) -> u32 {
        let mut modes = self.screen.modes & mode::SCREEN_BITS;
        if self.screen.alternate_on() {
            modes |= mode::ALTERNATE_SCREEN;
        }
        modes
    }

    /// Reads at most `count` visible cells of row `row`, from column `col`.
    ///
    /// A client draws a part of the pane with this view. A wide character
    /// gives its cell and then a padding cell of width 0. A part that
    /// starts on the second column of a wide character thus starts with a
    /// padding cell. A row or a column past the screen gives no cells.
    pub fn cells(&self, row: u16, col: u16, count: u16) -> Vec<Cell> {
        let screen = &self.screen;
        let (row, col) = (usize::from(row), usize::from(col));
        if row >= screen.rows {
            return Vec::new();
        }
        let end = col.saturating_add(usize::from(count)).min(screen.cols);
        (col..end)
            .map(|x| screen.clipped_cell(&screen.lines, x, row))
            .collect()
    }

    /// Returns scrollback lines as colored text, oldest first.
    ///
    /// Line 0 is the oldest line that the scrollback keeps. The result
    /// holds the lines from `start` on, at most `count` of them. A range
    /// past the end of the scrollback is cut to it. Each line starts and
    /// ends in the default style.
    pub fn scrollback(&self, start: usize, count: usize) -> Vec<Vec<u8>> {
        let history = &self.screen.history;
        let end = start.saturating_add(count).min(history.len());
        (start..end)
            .filter_map(|i| history.get(i))
            .map(snapshot::history_line)
            .collect()
    }

    /// Exports every scrollback line with its wrap flag, oldest first.
    ///
    /// The text of each line is the colored text of
    /// [`PaneGrid::scrollback`]. A cell that a print right after the cell
    /// before it would join gets a NUL before it. [`PaneGrid::load_history`]
    /// thus gives the same cells back. [`PaneGrid::history_scrolled`] gives
    /// the count that goes with the lines.
    pub fn history(&self) -> Vec<HistoryLine> {
        let history = &self.screen.history;
        (0..history.len())
            .filter_map(|i| history.get(i))
            .map(|line| HistoryLine {
                wrapped: line.wrapped,
                text: snapshot::history_export(line),
            })
            .collect()
    }

    /// The count of the newest scrollback lines that a taller screen can
    /// take back.
    ///
    /// The lines that left the top of the screen by a scroll or by a lower
    /// screen count. An erase of the screen into the scrollback sets the
    /// count to 0.
    pub fn history_scrolled(&self) -> usize {
        self.screen.history.scrolled
    }

    /// Replaces the scrollback with `lines`, oldest first.
    ///
    /// Each line keeps its cells, its colors, and its wrap flag. `scrolled`
    /// is the count of [`PaneGrid::history_scrolled`]. A taller screen then
    /// takes back the same lines as the grid of the export. The line cap
    /// and the byte budget apply as for any new line, so a smaller cap
    /// keeps fewer lines. A count above the number of lines counts as that
    /// number.
    ///
    /// Feed the snapshot first, then load the lines. The call reads the
    /// text and keeps no reference to `lines`; the caller owns that
    /// memory and wipes it.
    pub fn load_history(&mut self, lines: &[HistoryLine], scrolled: usize) {
        let history = &mut self.screen.history;
        history.clear();
        for saved in lines {
            let mut line = read_history_line(&saved.text);
            line.wrapped = saved.wrapped;
            history.push(line);
        }
        history.scrolled = scrolled.min(history.len());
    }

    /// The memory that the pane holds, in bytes.
    ///
    /// The count covers the fixed parts of the grid and the capacities of
    /// its buffers. These buffers are the rows of both screens, the
    /// scrollback, the tab stops, the titles, and the decoder buffers. The
    /// overhead of the allocator is not in it. The scrollback lines stay
    /// under [`MEMORY_BUDGET_BYTES`]; the visible rows can use more.
    pub fn memory_bytes(&self) -> usize {
        std::mem::size_of::<PaneGrid>() + self.screen.heap_bytes() + self.decoder.heap_bytes()
    }
}

/// One scrollback line of [`PaneGrid::history`].
///
/// The text holds screen content. The owner wipes it after use. The debug
/// form shows the wrap flag and the text length only.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct HistoryLine {
    /// The text of this line runs on in the next line: an automatic wrap
    /// at the right margin ended it.
    pub wrapped: bool,
    /// The colored text: SGR changes and the glyphs, from the default
    /// style to the default style. A NUL keeps two cells apart.
    pub text: Vec<u8>,
}

impl std::fmt::Debug for HistoryLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryLine")
            .field("wrapped", &self.wrapped)
            .field("text_bytes", &self.text.len())
            .finish()
    }
}

/// The most cells of one line that [`PaneGrid::load_history`] reads. A
/// pane is at most this wide, and a longer text writes over its last cell.
const MAX_LINE_CELLS: usize = u16::MAX as usize + 1;

/// Reads the colored text of one history line into a line of cells.
///
/// A screen of one row, wider than the text, reads it with no wrap. The
/// text gives at most one cell per byte, so every cell fits. A fresh
/// screen and parser read each line: no state of one line reaches the
/// next.
fn read_history_line(text: &[u8]) -> grid::Line {
    let cols = text.len().min(MAX_LINE_CELLS) + 1;
    let mut screen = Screen::new(cols, 1, 0);
    screen.modes &= !mode::AUTOWRAP;
    let mut replies = Replies::default();
    Decoder::new().feed(&mut screen, text, &mut replies);
    let lines = screen.saved_primary.take().unwrap_or(screen.lines);
    lines.into_iter().next().unwrap_or_default()
}

fn to_u16(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}
