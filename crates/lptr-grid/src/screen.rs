//! The screen: the visible rows, the cursor, the pen, the modes, and the
//! other state that the escape sequences change.
//!
//! Each public method of `Screen` is one typed operation. The decoder
//! calls them. The rules follow the tmux screen writer, with the
//! differences that the method comments name.

use crate::cell::{Cell, Color, Glyph, Style};
use crate::grid::{History, LINE_BYTES, Line};
use crate::mode;
use crate::width::{self, VS16, ZWJ};

// The mode bits of the screen. The public bits of `crate::mode` share
// their values, so a snapshot copies them with one mask.

/// The cursor is visible (DECTCEM, private mode 25).
pub(crate) const MODE_CURSOR: u32 = mode::CURSOR_VISIBLE;
/// Insert mode (IRM, mode 4).
pub(crate) const MODE_INSERT: u32 = mode::INSERT;
/// Application cursor keys (DECCKM, private mode 1).
pub(crate) const MODE_APP_CURSOR: u32 = mode::APPLICATION_CURSOR_KEYS;
/// Application keypad (DECKPAM, `ESC =`).
pub(crate) const MODE_APP_KEYPAD: u32 = mode::APPLICATION_KEYPAD;
/// Automatic wrap at the right margin (DECAWM, private mode 7).
pub(crate) const MODE_WRAP: u32 = mode::AUTOWRAP;
/// Mouse tracking of presses (private mode 1000).
pub(crate) const MODE_MOUSE_STANDARD: u32 = mode::MOUSE_NORMAL;
/// Mouse tracking of presses and drags (private mode 1002).
pub(crate) const MODE_MOUSE_BUTTON: u32 = mode::MOUSE_BUTTON_EVENT;
/// Mouse tracking of all motion (private mode 1003).
pub(crate) const MODE_MOUSE_ANY: u32 = mode::MOUSE_ANY_EVENT;
/// UTF-8 mouse coordinates (private mode 1005).
pub(crate) const MODE_MOUSE_UTF8: u32 = mode::MOUSE_UTF8;
/// SGR mouse reports (private mode 1006).
pub(crate) const MODE_MOUSE_SGR: u32 = mode::MOUSE_SGR;
/// The cursor blinks.
pub(crate) const MODE_BLINKING: u32 = mode::CURSOR_BLINKING;
/// Bracketed paste (private mode 2004).
pub(crate) const MODE_PASTE: u32 = mode::BRACKETED_PASTE;
/// Focus events (private mode 1004).
pub(crate) const MODE_FOCUS: u32 = mode::FOCUS_EVENTS;
/// Origin mode (DECOM, private mode 6).
pub(crate) const MODE_ORIGIN: u32 = mode::ORIGIN;
/// Synchronized output (private mode 2026).
pub(crate) const MODE_SYNC: u32 = mode::SYNCHRONIZED_OUTPUT;
/// New-line mode (LNM, mode 20): a line feed also returns to column 0.
pub(crate) const MODE_NEW_LINE: u32 = mode::NEW_LINE;
/// A program set the blink state (private mode 12). This bit is not
/// public; a client reads the blink state from `MODE_BLINKING`.
pub(crate) const MODE_BLINKING_SET: u32 = 1 << 31;

/// The three mouse tracking levels. At most one of them is set.
pub(crate) const MOUSE_LEVELS: u32 = MODE_MOUSE_STANDARD | MODE_MOUSE_BUTTON | MODE_MOUSE_ANY;

/// The modes of a new screen and of a reset screen.
pub(crate) const INITIAL_MODES: u32 = MODE_CURSOR | MODE_WRAP;

/// The most titles on the title stack.
pub(crate) const TITLE_STACK: usize = 10;

/// A character set for G0 or G1.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) enum Charset {
    /// US ASCII.
    #[default]
    Ascii,
    /// The DEC special graphics set: the line-drawing characters.
    DecSpecial,
}

/// The pen: the style of the next character and the character sets.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct Pen {
    /// The attributes and colors.
    pub(crate) style: Style,
    /// The G0 set.
    pub(crate) g0: Charset,
    /// The G1 set.
    pub(crate) g1: Charset,
    /// Shift out is on: G1 is the active set.
    pub(crate) shifted: bool,
}

/// The state that DECSC saves and DECRC restores.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct SavedCursor {
    /// The column, at most the last column.
    pub(crate) x: usize,
    /// The row.
    pub(crate) y: usize,
    /// The pen.
    pub(crate) pen: Pen,
    /// The origin mode.
    pub(crate) origin: bool,
}

/// The state that private mode 1049 saves for the return from the
/// alternate screen.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct AltSaved {
    /// The cursor. Only mode 1049 saves it.
    pub(crate) cursor: Option<(usize, usize)>,
    /// The style of the pen. Modes 47, 1047, and 1049 save it.
    pub(crate) style: Style,
}

/// The cursor shape of DECSCUSR.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) enum CursorShape {
    /// The shape that the terminal of the user chooses.
    #[default]
    Default,
    /// A block.
    Block,
    /// An underline.
    Underline,
    /// A vertical bar.
    Bar,
}

/// The cell of the last print, when no other action came after it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct LastPrint {
    /// The column of the cell that the print wrote or extended.
    pub(crate) x: usize,
    /// The row of that cell.
    pub(crate) y: usize,
    /// The character that REP repeats, as the program sent it. A print
    /// that joined a cell leaves `None`.
    pub(crate) ch: Option<char>,
}

enum Combine {
    /// The character joined the cell at this column before the cursor.
    Joined(usize),
    /// The character has no width and no cell to join.
    Dropped,
    /// The character takes its own cell.
    Apart,
}

/// Decides if the character `c` of width `w` joins the cell `base`.
/// Returns `Some(widen)` for a join; `widen` asks for two columns.
///
/// A zero-width character joins any cell; VS16 also widens it. The other
/// joins need `fresh`: the last action was the print that wrote or
/// extended `base`. A skin-tone modifier joins a cell two columns wide. A
/// regional indicator joins a cell that holds one other regional indicator.
/// The two make a flag two columns wide. Any other character joins a cell
/// that ends with a zero width joiner. An ASCII character never joins.
///
/// tmux has no `fresh` rule. Without it, a snapshot could join two cells
/// that a program wrote with a cursor move between them. The snapshot
/// prints such cells one after the other.
pub(crate) fn joins(base: &Cell, c: char, w: u8, fresh: bool) -> Option<bool> {
    if c.is_ascii() || base.padding {
        return None;
    }
    if w == 0 {
        return Some(c == VS16);
    }
    if !fresh {
        return None;
    }
    if width::is_skin_tone(c) {
        return (base.width == 2).then_some(false);
    }
    if width::is_regional(c) {
        let flag = base.width == 1 && base.glyph.single().is_some_and(width::is_regional);
        return flag.then_some(true);
    }
    (base.glyph.last() == Some(ZWJ)).then_some(false)
}

/// The tab stops of a screen `cols` wide: every eighth column.
pub(crate) fn default_tabs(cols: usize) -> Vec<bool> {
    (0..cols).map(|x| x > 0 && x % 8 == 0).collect()
}

/// The DEC special graphics set: the glyphs of the codes 0o137 to 0o176.
///
/// The source is table 3-9, "Special Graphics Characters", in chapter 3 of
/// the DEC VT100 User Guide (EK-VT100-UG). Entry `n` is the glyph of the
/// code 0o137 + `n`. Each comment gives the octal code and the glyph name
/// of that table. Then it gives the name of the Unicode character. The
/// Unicode name matches the glyph name. Unicode encodes the four scan lines
/// of the set as U+23BA to U+23BD.
const DEC_SPECIAL: [char; 32] = [
    ' ',        // 137 Blank: SPACE
    '\u{25C6}', // 140 Diamond: BLACK DIAMOND
    '\u{2592}', // 141 Checkerboard (error indicator): MEDIUM SHADE
    '\u{2409}', // 142 Horizontal tab: SYMBOL FOR HORIZONTAL TABULATION
    '\u{240C}', // 143 Form Feed: SYMBOL FOR FORM FEED
    '\u{240D}', // 144 Carriage return: SYMBOL FOR CARRIAGE RETURN
    '\u{240A}', // 145 Line feed: SYMBOL FOR LINE FEED
    '\u{00B0}', // 146 Degree symbol: DEGREE SIGN
    '\u{00B1}', // 147 Plus/minus: PLUS-MINUS SIGN
    '\u{2424}', // 150 New line: SYMBOL FOR NEWLINE
    '\u{240B}', // 151 Vertical tab: SYMBOL FOR VERTICAL TABULATION
    '\u{2518}', // 152 Lower-right corner: BOX DRAWINGS LIGHT UP AND LEFT
    '\u{2510}', // 153 Upper-right corner: BOX DRAWINGS LIGHT DOWN AND LEFT
    '\u{250C}', // 154 Upper-left corner: BOX DRAWINGS LIGHT DOWN AND RIGHT
    '\u{2514}', // 155 Lower-left corner: BOX DRAWINGS LIGHT UP AND RIGHT
    '\u{253C}', // 156 Crossing lines: BOX DRAWINGS LIGHT VERTICAL AND HORIZONTAL
    '\u{23BA}', // 157 Horizontal line - Scan 1: HORIZONTAL SCAN LINE-1
    '\u{23BB}', // 160 Horizontal line - Scan 3: HORIZONTAL SCAN LINE-3
    '\u{2500}', // 161 Horizontal line - Scan 5: BOX DRAWINGS LIGHT HORIZONTAL
    '\u{23BC}', // 162 Horizontal line - Scan 7: HORIZONTAL SCAN LINE-7
    '\u{23BD}', // 163 Horizontal line - Scan 9: HORIZONTAL SCAN LINE-9
    '\u{251C}', // 164 Left "T": BOX DRAWINGS LIGHT VERTICAL AND RIGHT
    '\u{2524}', // 165 Right "T": BOX DRAWINGS LIGHT VERTICAL AND LEFT
    '\u{2534}', // 166 Bottom "T": BOX DRAWINGS LIGHT UP AND HORIZONTAL
    '\u{252C}', // 167 Top "T": BOX DRAWINGS LIGHT DOWN AND HORIZONTAL
    '\u{2502}', // 170 Vertical bar: BOX DRAWINGS LIGHT VERTICAL
    '\u{2264}', // 171 Less than or equal to: LESS-THAN OR EQUAL TO
    '\u{2265}', // 172 Greater than or equal to: GREATER-THAN OR EQUAL TO
    '\u{03C0}', // 173 Pi: GREEK SMALL LETTER PI
    '\u{2260}', // 174 Not equal to: NOT EQUAL TO
    '\u{00A3}', // 175 UK pound sign: POUND SIGN
    '\u{00B7}', // 176 Centered dot: MIDDLE DOT
];

/// Translates a character with the DEC special graphics set. A character
/// outside the codes of [`DEC_SPECIAL`] does not change.
pub(crate) fn dec_special(c: char) -> char {
    let index = u32::from(c).wrapping_sub(0o137);
    usize::try_from(index)
        .ok()
        .and_then(|i| DEC_SPECIAL.get(i))
        .copied()
        .unwrap_or(c)
}

/// Changes the height of a set of rows.
///
/// A lower screen first drops the rows below the cursor, then moves rows
/// from the top into the history. Without a history, the top rows go
/// away. A taller screen first takes back rows that scrolled into the
/// history, then adds empty rows at the bottom. `cy` follows the row of
/// the cursor.
fn resize_rows(
    lines: &mut Vec<Line>,
    mut history: Option<&mut History>,
    rows: usize,
    cy: &mut usize,
) {
    let old = lines.len();
    if rows < old {
        let mut needed = old - rows;
        let below = old - 1 - (*cy).min(old - 1);
        let eat = below.min(needed);
        lines.truncate(old - eat);
        needed -= eat;
        if needed > 0 {
            match history.as_deref_mut() {
                Some(history) => {
                    for line in lines.drain(..needed) {
                        history.push(line);
                    }
                    history.note_scrolled(needed);
                    *cy = cy.saturating_sub(needed);
                }
                None => {
                    let take = (*cy).min(needed);
                    lines.drain(..take);
                    *cy -= take;
                    lines.truncate(rows);
                }
            }
        }
    } else if rows > old {
        let mut needed = rows - old;
        if let Some(history) = history {
            let scrolled = history.scrolled;
            let pull = scrolled.min(needed);
            let mut back = Vec::with_capacity(pull);
            for _ in 0..pull {
                if let Some(line) = history.pop_newest() {
                    back.push(line);
                }
            }
            let got = back.len();
            history.scrolled = (scrolled - got).min(history.len());
            back.reverse();
            lines.splice(0..0, back);
            *cy += got;
            needed -= got;
        }
        lines.extend((0..needed).map(|_| Line::new()));
    }
    *cy = (*cy).min(rows - 1);
}

/// The screen state of one pane.
pub(crate) struct Screen {
    /// The width in cells.
    pub(crate) cols: usize,
    /// The height in rows.
    pub(crate) rows: usize,
    /// The visible rows: the primary rows, or the alternate rows while the
    /// alternate screen is on.
    pub(crate) lines: Vec<Line>,
    /// The primary rows while the alternate screen is on.
    pub(crate) saved_primary: Option<Vec<Line>>,
    /// The scrollback of the primary screen.
    pub(crate) history: History,
    /// The cursor column. It can equal `cols`: the next character then
    /// wraps first (the pending wrap).
    pub(crate) cx: usize,
    /// The cursor row.
    pub(crate) cy: usize,
    /// The pen.
    pub(crate) pen: Pen,
    /// The mode bits (`MODE_*`).
    pub(crate) modes: u32,
    /// The top row of the scroll region.
    pub(crate) top: usize,
    /// The bottom row of the scroll region.
    pub(crate) bottom: usize,
    /// One tab stop flag per column.
    pub(crate) tabs: Vec<bool>,
    /// The DECSC state.
    pub(crate) saved: SavedCursor,
    /// The state of private mode 1049.
    pub(crate) alt_saved: AltSaved,
    /// The cursor shape.
    pub(crate) shape: CursorShape,
    /// The window title (OSC 0 and 2).
    pub(crate) title: String,
    /// The title stack (CSI 22 t and 23 t); the last entry is the top.
    pub(crate) titles: Vec<String>,
    /// The working directory (OSC 7).
    pub(crate) path: String,
    /// The last character that REP can repeat.
    pub(crate) last: Option<LastPrint>,
}

impl Screen {
    /// A new screen with a history of at most `history_limit` lines.
    pub(crate) fn new(cols: usize, rows: usize, history_limit: usize) -> Screen {
        let cols = cols.max(1);
        let rows = rows.max(1);
        Screen {
            cols,
            rows,
            lines: (0..rows).map(|_| Line::new()).collect(),
            saved_primary: None,
            history: History::new(history_limit),
            cx: 0,
            cy: 0,
            pen: Pen::default(),
            modes: INITIAL_MODES,
            top: 0,
            bottom: rows - 1,
            tabs: default_tabs(cols),
            saved: SavedCursor::default(),
            alt_saved: AltSaved::default(),
            shape: CursorShape::Default,
            title: String::new(),
            titles: Vec::new(),
            path: String::new(),
            last: None,
        }
    }

    /// The bytes that the buffers of the screen hold. These buffers are the
    /// rows of both screens, the history, the tab stops, and the titles.
    pub(crate) fn heap_bytes(&self) -> usize {
        let rows = |lines: &Vec<Line>| {
            lines.capacity() * LINE_BYTES + lines.iter().map(Line::heap_bytes).sum::<usize>()
        };
        let titles = self.titles.capacity() * std::mem::size_of::<String>()
            + self.titles.iter().map(String::capacity).sum::<usize>();
        rows(&self.lines)
            + self.saved_primary.as_ref().map_or(0, rows)
            + self.history.heap_bytes()
            + self.tabs.capacity()
            + self.title.capacity()
            + self.path.capacity()
            + titles
    }

    /// Tells if the alternate screen is on.
    pub(crate) fn alternate_on(&self) -> bool {
        self.saved_primary.is_some()
    }

    /// Tells if a line that leaves the top goes into the history.
    fn history_on(&self) -> bool {
        self.saved_primary.is_none() && self.history.enabled()
    }

    fn has(&self, mode: u32) -> bool {
        self.modes & mode != 0
    }

    fn set_flag(&mut self, mode: u32, on: bool) {
        if on {
            self.modes |= mode;
        } else {
            self.modes &= !mode;
        }
    }

    /// Reads the visible cell at (`x`, `y`) of the rows `lines`.
    ///
    /// A wide character that the right margin cuts reads as an empty cell.
    /// This happens after the screen became narrower.
    pub(crate) fn clipped_cell(&self, lines: &[Line], x: usize, y: usize) -> Cell {
        let Some(line) = lines.get(y) else {
            return Cell::DEFAULT;
        };
        let cell = line.get(x);
        if !cell.padding && x + usize::from(cell.width) > self.cols {
            return Cell::DEFAULT;
        }
        cell
    }

    // ----------------------------------------------------------------
    // Printing
    // ----------------------------------------------------------------

    /// Prints one character at the cursor.
    pub(crate) fn print(&mut self, c: char) {
        let charset = if self.pen.shifted {
            self.pen.g1
        } else {
            self.pen.g0
        };
        let shown = match charset {
            Charset::DecSpecial => dec_special(c),
            Charset::Ascii => c,
        };
        let w = width::width(shown);
        match self.combine(shown, w) {
            Combine::Joined(x) => {
                self.last = Some(LastPrint {
                    x,
                    y: self.cy,
                    ch: None,
                });
                return;
            }
            Combine::Dropped => {
                self.last = None;
                return;
            }
            Combine::Apart => {}
        }
        let cell = Cell {
            glyph: Glyph::from_char(shown),
            width: w,
            style: self.pen.style,
            padding: false,
        };
        self.last = self
            .write_cell(&cell)
            .map(|(x, y)| LastPrint { x, y, ch: Some(c) });
    }

    /// Joins `c` to the cell before the cursor when [`joins`] allows it.
    ///
    /// Nothing joins at column 0. A join that widens a cell needs room for
    /// the second column; without room, the character does not join. The
    /// width of a cell then follows from its text alone, wherever the cell
    /// is. tmux widens the cell past the margin instead.
    fn combine(&mut self, c: char, w: u8) -> Combine {
        let refuse = if w == 0 {
            Combine::Dropped
        } else {
            Combine::Apart
        };
        let (cx, y) = (self.cx, self.cy);
        if c.is_ascii() || cx == 0 {
            return refuse;
        }
        let Some(line) = self.lines.get(y) else {
            return refuse;
        };
        let n = if cx >= 2 && line.is_padding(cx - 1) {
            2
        } else {
            1
        };
        let bx = cx - n;
        let base = line.get(bx);
        if base.padding || usize::from(base.width) != n {
            return refuse;
        }
        let fresh = self.last.is_some_and(|l| (l.x, l.y) == (bx, y));
        let Some(widen) = joins(&base, c, w, fresh) else {
            return refuse;
        };
        let widen = widen && base.width == 1;
        if widen && bx + 2 > self.cols {
            return refuse;
        }
        let mut cell = base;
        if !cell.glyph.push(c) {
            return refuse;
        }
        if widen {
            cell.width = 2;
            self.erase_wide_tail(bx + 1, y);
        }
        let Some(line) = self.lines.get_mut(y) else {
            return refuse;
        };
        line.set(bx, &cell);
        if widen {
            line.set_padding(bx + 1);
            self.cx = bx + 2;
        }
        Combine::Joined(bx)
    }

    /// Erases the padding cells of a wide character that starts at `x`.
    fn erase_wide_tail(&mut self, x: usize, y: usize) {
        let Some(line) = self.lines.get_mut(y) else {
            return;
        };
        if line.width_at(x) < 2 {
            return;
        }
        let mut xx = x + 1;
        while line.is_padding(xx) {
            line.set_default(xx);
            xx += 1;
        }
    }

    /// Writes a cell at the cursor and moves the cursor. Returns the place
    /// of the cell, or `None` when the cell did not fit.
    fn write_cell(&mut self, cell: &Cell) -> Option<(usize, usize)> {
        let cols = self.cols;
        let w = usize::from(cell.width);
        let wrap = self.has(MODE_WRAP);
        if !wrap && w > 1 && (w > cols || (self.cx != cols && self.cx + w > cols)) {
            return None;
        }
        if self.has(MODE_INSERT) && self.cx < cols {
            let x = self.cx;
            if let Some(line) = self.lines.get_mut(self.cy) {
                line.shift_right(x, w, cols, Color::Default);
                line.repair_wide();
            }
        }
        if wrap && self.cx + w > cols {
            self.linefeed(true, Color::Default);
            self.cx = 0;
        }
        let (x, y) = (self.cx, self.cy);
        if x + w > cols || y >= self.rows {
            return None;
        }
        self.overwrite(x, y, w);
        let line = self.lines.get_mut(y)?;
        for k in 1..w {
            line.set_padding(x + k);
        }
        line.set(x, cell);
        let stop = cols - usize::from(!wrap);
        self.cx = if x + w <= stop { x + w } else { stop };
        Some((x, y))
    }

    /// Erases the rest of each wide character that a write of `w` cells
    /// at `x` covers in part. This is the tmux rule.
    ///
    /// The padding cells go also past the right margin. After a narrower
    /// screen becomes wide again, no padding cell then stays without its
    /// character. tmux stops at the margin.
    fn overwrite(&mut self, x: usize, y: usize, w: usize) {
        let Some(line) = self.lines.get_mut(y) else {
            return;
        };
        let old = line.get(x);
        if old.padding {
            let mut xx = x;
            while xx > 0 && line.is_padding(xx) {
                line.set_default(xx);
                xx -= 1;
            }
            line.set_default(xx);
        }
        if w != 1 || old.width != 1 || old.padding {
            let mut xx = x + w;
            while line.is_padding(xx) {
                line.set_default(xx);
                xx += 1;
            }
        }
    }

    /// Repeats the last printed character `n` times (REP).
    pub(crate) fn repeat(&mut self, n: usize) {
        let n = n.min(self.cols.saturating_sub(self.cx));
        if let Some(LastPrint { ch: Some(ch), .. }) = self.last {
            for _ in 0..n {
                self.print(ch);
            }
        }
        self.last = None;
    }

    /// Forgets the last printed character. Every action other than a
    /// print does this.
    pub(crate) fn clear_last(&mut self) {
        self.last = None;
    }

    // ----------------------------------------------------------------
    // Control characters
    // ----------------------------------------------------------------

    /// BS: one column left. At column 0 the cursor goes to the end of the
    /// row above when that row wrapped.
    pub(crate) fn backspace(&mut self) {
        if self.cx == 0 {
            if self.cy == 0 {
                return;
            }
            if self.lines.get(self.cy - 1).is_some_and(|l| l.wrapped) {
                self.cy -= 1;
                self.cx = self.cols - 1;
            }
        } else {
            self.cx -= 1;
        }
    }

    /// HT: to the next tab stop, or to the last column.
    pub(crate) fn tab(&mut self) {
        if self.cx + 1 >= self.cols {
            return;
        }
        let mut x = self.cx + 1;
        while x < self.cols - 1 && !self.tabs.get(x).copied().unwrap_or(false) {
            x += 1;
        }
        self.cx = x;
    }

    /// LF, VT, FF, and IND: one row down, or a scroll at the bottom of the
    /// scroll region. `wrapped` marks the row that an automatic wrap left.
    pub(crate) fn linefeed(&mut self, wrapped: bool, bg: Color) {
        if wrapped && let Some(line) = self.lines.get_mut(self.cy) {
            line.wrapped = true;
        }
        if self.cy == self.bottom {
            self.scroll_region_up(bg);
        } else if self.cy + 1 < self.rows {
            self.cy += 1;
        }
    }

    /// CR: to column 0.
    pub(crate) fn carriage_return(&mut self) {
        self.cx = 0;
    }

    /// SO and SI: select G1 or G0.
    pub(crate) fn shift(&mut self, out: bool) {
        self.pen.shifted = out;
    }

    // ----------------------------------------------------------------
    // Scrolling and line moves
    // ----------------------------------------------------------------

    /// Scrolls the scroll region up one row.
    ///
    /// With the history on, the top row of the region goes into the
    /// history. As in tmux, this also holds for a small region.
    /// The row above the region loses its wrap flag with and without a
    /// history. The visible state then does not depend on the scrollback
    /// cap, so a client grid can use any cap.
    fn scroll_region_up(&mut self, bg: Color) {
        let (top, bottom) = (self.top, self.bottom);
        if bottom >= self.lines.len() || top > bottom {
            return;
        }
        let line = self.lines.remove(top);
        self.lines.insert(bottom, Line::blank(self.cols, bg));
        if top > 0 {
            self.lines[top - 1].wrapped = false;
        }
        if self.history_on() {
            self.history.push(line);
            self.history.note_scrolled(1);
        }
    }

    /// Scrolls the scroll region down one row. Nothing goes into the
    /// history. In a pane of one row, the row becomes empty.
    ///
    /// DECSTBM refuses a region of one row. Thus `top == bottom` holds only
    /// in a pane of one row, where `top` is 0.
    fn scroll_region_down(&mut self, bg: Color) {
        let (top, bottom) = (self.top, self.bottom);
        if bottom >= self.lines.len() || top > bottom {
            return;
        }
        if top == bottom {
            self.lines[top] = Line::blank(self.cols, bg);
            return;
        }
        self.move_lines(top + 1, top, bottom - top, bg);
    }

    /// Moves `ny` rows from `py` to `dy`. The rows that the move leaves
    /// become empty with the background `bg`. The row before the target
    /// and the row before the source lose their wrap flag, as in tmux.
    fn move_lines(&mut self, dy: usize, py: usize, ny: usize, bg: Color) {
        let rows = self.lines.len();
        if ny == 0 || py == dy || py + ny > rows || dy + ny > rows {
            return;
        }
        if dy > 0 {
            self.lines[dy - 1].wrapped = false;
        }
        let blank = Line::blank(self.cols, bg);
        let moved: Vec<Line> = (py..py + ny)
            .map(|i| std::mem::replace(&mut self.lines[i], blank.clone()))
            .collect();
        for (k, line) in moved.into_iter().enumerate() {
            self.lines[dy + k] = line;
        }
        if py > 0 && (py < dy || py >= dy + ny) {
            self.lines[py - 1].wrapped = false;
        }
    }

    /// The rows that IL and DL change. These are the rows of the scroll
    /// region when the cursor is in it. Else they are the rows from the
    /// cursor to the bottom.
    fn line_span(&self) -> (usize, usize) {
        if self.cy < self.top || self.cy > self.bottom {
            (self.cy, self.rows - 1)
        } else {
            (self.cy, self.bottom)
        }
    }

    /// IL: inserts `n` empty rows at the cursor row.
    ///
    /// tmux leaves some rows as they were when `n` is more than half of
    /// the rows below the cursor. This grid clears them, as the standard
    /// asks.
    pub(crate) fn insert_lines(&mut self, n: usize, bg: Color) {
        let (y, end) = self.line_span();
        let n = n.max(1).min(end + 1 - y);
        if end >= self.lines.len() {
            return;
        }
        self.lines.drain(end + 1 - n..=end);
        let cols = self.cols;
        self.lines
            .splice(y..y, (0..n).map(|_| Line::blank(cols, bg)));
        if y > 0 {
            self.lines[y - 1].wrapped = false;
        }
    }

    /// DL: deletes `n` rows at the cursor row.
    pub(crate) fn delete_lines(&mut self, n: usize, bg: Color) {
        let (y, end) = self.line_span();
        let n = n.max(1).min(end + 1 - y);
        if end >= self.lines.len() {
            return;
        }
        self.lines.drain(y..y + n);
        let at = end + 1 - n;
        let cols = self.cols;
        self.lines
            .splice(at..at, (0..n).map(|_| Line::blank(cols, bg)));
        if y > 0 {
            self.lines[y - 1].wrapped = false;
        }
        if at > 0 {
            self.lines[at - 1].wrapped = false;
        }
    }

    /// SU: scrolls the region up `n` rows, into the history when it is on.
    pub(crate) fn scroll_up(&mut self, n: usize, bg: Color) {
        let n = n.max(1).min(self.bottom - self.top + 1);
        for _ in 0..n {
            self.scroll_region_up(bg);
        }
    }

    /// SD: scrolls the region down `n` rows.
    pub(crate) fn scroll_down(&mut self, n: usize, bg: Color) {
        let n = n.max(1).min(self.bottom - self.top + 1);
        for _ in 0..n {
            self.scroll_region_down(bg);
        }
    }

    /// RI: one row up, or a scroll down at the top of the region.
    pub(crate) fn reverse_index(&mut self, bg: Color) {
        if self.cy == self.top {
            self.scroll_region_down(bg);
        } else if self.cy > 0 {
            self.cy -= 1;
        }
    }

    /// DECSTBM: sets the scroll region from 1-based rows. A region of one
    /// row is refused. The cursor goes to the top left corner of the
    /// screen, as in tmux.
    pub(crate) fn set_region(&mut self, top: usize, bottom: usize) {
        let top = top.saturating_sub(1).min(self.rows - 1);
        let bottom = bottom.saturating_sub(1).min(self.rows - 1);
        if top >= bottom {
            return;
        }
        self.cx = 0;
        self.cy = 0;
        self.top = top;
        self.bottom = bottom;
    }

    // ----------------------------------------------------------------
    // Cursor moves
    // ----------------------------------------------------------------

    /// Moves the cursor. `None` keeps a coordinate. With `origin` and the
    /// origin mode on, the row counts from the top of the region.
    pub(crate) fn cursor_move(&mut self, x: Option<usize>, y: Option<usize>, origin: bool) {
        let mut y = y;
        if origin && self.has(MODE_ORIGIN) {
            y = y.map(|y| {
                if y > self.bottom - self.top {
                    self.bottom
                } else {
                    y + self.top
                }
            });
        }
        if let Some(x) = x {
            self.cx = x.min(self.cols - 1);
        }
        if let Some(y) = y {
            self.cy = y.min(self.rows - 1);
        }
    }

    /// CUU: up `n` rows, not past the top of the region.
    pub(crate) fn cursor_up(&mut self, n: usize) {
        let limit = if self.cy < self.top {
            self.cy
        } else {
            self.cy - self.top
        };
        let n = n.max(1).min(limit);
        if self.cx >= self.cols {
            self.cx = self.cols - 1;
        }
        self.cy -= n;
    }

    /// CUD: down `n` rows, not past the bottom of the region.
    pub(crate) fn cursor_down(&mut self, n: usize) {
        let limit = if self.cy > self.bottom {
            self.rows - 1 - self.cy
        } else {
            self.bottom - self.cy
        };
        let n = n.max(1).min(limit);
        if self.cx >= self.cols {
            self.cx = self.cols - 1;
        }
        self.cy += n;
    }

    /// CUF: right `n` columns, not past the last column.
    pub(crate) fn cursor_forward(&mut self, n: usize) {
        if self.cx >= self.cols {
            self.cx = self.cols - 1;
            return;
        }
        let n = n.max(1).min(self.cols - 1 - self.cx);
        self.cx += n;
    }

    /// CUB: left `n` columns, not past column 0.
    pub(crate) fn cursor_back(&mut self, n: usize) {
        let n = n.max(1).min(self.cx);
        self.cx -= n;
    }

    /// CBT: back `n` tab stops.
    pub(crate) fn back_tab(&mut self, n: usize) {
        let mut x = self.cx.min(self.cols - 1);
        let mut n = n.max(1);
        while x > 0 && n > 0 {
            n -= 1;
            loop {
                x -= 1;
                if x == 0 || self.tabs.get(x).copied().unwrap_or(false) {
                    break;
                }
            }
        }
        self.cx = x;
    }

    // ----------------------------------------------------------------
    // Tab stops
    // ----------------------------------------------------------------

    /// HTS: a tab stop at the cursor column.
    pub(crate) fn set_tab_stop(&mut self) {
        if let Some(stop) = self.tabs.get_mut(self.cx) {
            *stop = true;
        }
    }

    /// TBC 0: clears the tab stop at the cursor column.
    pub(crate) fn clear_tab_stop(&mut self) {
        if let Some(stop) = self.tabs.get_mut(self.cx) {
            *stop = false;
        }
    }

    /// TBC 3: clears every tab stop.
    pub(crate) fn clear_all_tab_stops(&mut self) {
        self.tabs.iter_mut().for_each(|stop| *stop = false);
    }

    // ----------------------------------------------------------------
    // Erase, insert, and delete
    // ----------------------------------------------------------------

    /// Erases a rectangle with the background `bg`. A rectangle as wide as
    /// the screen replaces the rows and clears the wrap flag of the row
    /// above.
    fn clear_area(&mut self, px: usize, py: usize, nx: usize, ny: usize, bg: Color) {
        if nx == 0 || ny == 0 || py >= self.rows {
            return;
        }
        let ny = ny.min(self.rows - py);
        if px == 0 && nx >= self.cols {
            for y in py..py + ny {
                self.lines[y] = Line::blank(self.cols, bg);
            }
            if py > 0 {
                self.lines[py - 1].wrapped = false;
            }
            return;
        }
        for line in &mut self.lines[py..py + ny] {
            line.clear(px, nx, bg);
            line.repair_wide();
        }
    }

    /// EL: erases part of the cursor row. `mode` is 0 (to the end), 1 (to
    /// the start), or 2 (the whole row).
    pub(crate) fn erase_line(&mut self, mode: u16, bg: Color) {
        match mode {
            0 => {
                if self.cx == 0 {
                    self.clear_row(bg);
                    return;
                }
                let (x, y) = (self.cx, self.cy);
                let len = self.lines.get(y).map_or(0, Line::len);
                if x > self.cols - 1 || (x >= len && bg == Color::Default) {
                    return;
                }
                self.clear_area(x, y, self.cols - x, 1, bg);
            }
            1 => {
                if self.cx >= self.cols - 1 {
                    self.clear_row(bg);
                    return;
                }
                self.clear_area(0, self.cy, self.cx + 1, 1, bg);
            }
            2 => self.clear_row(bg),
            _ => {}
        }
    }

    fn clear_row(&mut self, bg: Color) {
        let y = self.cy;
        if self.lines.get(y).is_some_and(|l| l.len() == 0) && bg == Color::Default {
            return;
        }
        self.clear_area(0, y, self.cols, 1, bg);
    }

    /// ED: erases part of the screen. `mode` is 0 (to the end), 1 (to the
    /// start), 2 (all), or 3 (the history, when `second` is 0).
    pub(crate) fn erase_display(&mut self, mode: u16, second: u16, bg: Color) {
        match mode {
            0 => {
                if self.cx == 0 && self.cy == 0 && self.history_on() {
                    self.clear_into_history(bg);
                    return;
                }
                let (x, y) = (self.cx, self.cy);
                if x < self.cols {
                    self.clear_area(x, y, self.cols - x, 1, bg);
                }
                self.clear_area(0, y + 1, self.cols, self.rows - (y + 1), bg);
            }
            1 => {
                let (x, y) = (self.cx, self.cy);
                if y > 0 {
                    self.clear_area(0, 0, self.cols, y, bg);
                }
                if x > self.cols - 1 {
                    self.clear_area(0, y, self.cols, 1, bg);
                } else {
                    self.clear_area(0, y, x + 1, 1, bg);
                }
            }
            2 => self.clear_screen(bg),
            3 if second == 0 => self.history.clear(),
            _ => {}
        }
    }

    /// Clears the whole screen. With the history on, the rows move into
    /// the history first (the tmux option `scroll-on-clear`).
    fn clear_screen(&mut self, bg: Color) {
        if self.history_on() {
            self.clear_into_history(bg);
        } else {
            self.clear_area(0, 0, self.cols, self.rows, bg);
        }
    }

    /// Moves the rows down to the last row with content into the history,
    /// then clears the screen.
    fn clear_into_history(&mut self, bg: Color) {
        let last = self
            .lines
            .iter()
            .rposition(|l| !l.is_blank())
            .map_or(0, |i| i + 1);
        if last == 0 {
            self.clear_area(0, 0, self.cols, self.rows, bg);
            return;
        }
        for _ in 0..last {
            let line = self.lines.remove(0);
            self.history.push(line);
            self.lines.push(Line::blank(self.cols, bg));
        }
        if last < self.rows {
            self.clear_area(0, 0, self.cols, self.rows - last, bg);
        }
        self.history.scrolled = 0;
    }

    /// ECH: erases `n` cells from the cursor.
    pub(crate) fn erase_chars(&mut self, n: usize, bg: Color) {
        if self.cx > self.cols - 1 {
            return;
        }
        let n = n.max(1).min(self.cols - self.cx);
        self.clear_area(self.cx, self.cy, n, 1, bg);
    }

    /// ICH: inserts `n` empty cells at the cursor.
    ///
    /// tmux leaves some cells as they were when `n` is more than half of
    /// the cells right of the cursor. This grid clears them, as the
    /// standard asks.
    pub(crate) fn insert_chars(&mut self, n: usize, bg: Color) {
        if self.cx > self.cols - 1 {
            return;
        }
        let n = n.max(1).min(self.cols - self.cx);
        let (x, cols) = (self.cx, self.cols);
        if let Some(line) = self.lines.get_mut(self.cy) {
            line.shift_right(x, n, cols, bg);
            line.repair_wide();
        }
    }

    /// DCH: deletes `n` cells at the cursor.
    pub(crate) fn delete_chars(&mut self, n: usize, bg: Color) {
        if self.cx > self.cols - 1 {
            return;
        }
        let n = n.max(1).min(self.cols - self.cx);
        let (x, cols) = (self.cx, self.cols);
        if let Some(line) = self.lines.get_mut(self.cy) {
            line.shift_left(x, n, cols, bg);
            line.repair_wide();
        }
    }

    // ----------------------------------------------------------------
    // Modes
    // ----------------------------------------------------------------

    /// SM and RM: the ANSI modes IRM (4) and LNM (20).
    pub(crate) fn set_ansi_mode(&mut self, mode: u16, on: bool) {
        match mode {
            4 => self.set_flag(MODE_INSERT, on),
            20 => self.set_flag(MODE_NEW_LINE, on),
            _ => {}
        }
    }

    /// LF, VT, and FF: a line feed, and in new-line mode a return to
    /// column 0 too.
    pub(crate) fn new_line(&mut self, bg: Color) {
        self.linefeed(false, bg);
        if self.has(MODE_NEW_LINE) {
            self.carriage_return();
        }
    }

    /// The private wrap sequence: sets the wrap flag of the row `row`,
    /// counted from 1. Other numbers have no effect.
    pub(crate) fn mark_wrapped(&mut self, row: usize) {
        if let Some(line) = row.checked_sub(1).and_then(|y| self.lines.get_mut(y)) {
            line.wrapped = true;
        }
    }

    /// DECSET and DECRST: the private modes.
    pub(crate) fn set_private_mode(&mut self, mode: u16, on: bool) {
        match mode {
            1 => self.set_flag(MODE_APP_CURSOR, on),
            6 => {
                self.set_flag(MODE_ORIGIN, on);
                self.cursor_move(Some(0), Some(0), true);
            }
            7 => self.set_flag(MODE_WRAP, on),
            12 => {
                self.set_flag(MODE_BLINKING, on);
                self.set_flag(MODE_BLINKING_SET, true);
            }
            25 => self.set_flag(MODE_CURSOR, on),
            1000 | 1002 | 1003 if on => {
                self.modes &= !MOUSE_LEVELS;
                self.modes |= match mode {
                    1000 => MODE_MOUSE_STANDARD,
                    1002 => MODE_MOUSE_BUTTON,
                    _ => MODE_MOUSE_ANY,
                };
            }
            1000..=1003 if !on => self.modes &= !MOUSE_LEVELS,
            1004 => self.set_flag(MODE_FOCUS, on),
            1005 => self.set_flag(MODE_MOUSE_UTF8, on),
            1006 => self.set_flag(MODE_MOUSE_SGR, on),
            47 | 1047 => {
                if on {
                    self.alternate_enter(false);
                } else {
                    self.alternate_exit(false);
                }
            }
            1049 => {
                if on {
                    self.alternate_enter(true);
                } else {
                    self.alternate_exit(true);
                }
            }
            2004 => self.set_flag(MODE_PASTE, on),
            2026 => self.set_flag(MODE_SYNC, on),
            _ => {}
        }
    }

    /// DECKPAM and DECKPNM: the application keypad.
    pub(crate) fn set_keypad(&mut self, on: bool) {
        self.set_flag(MODE_APP_KEYPAD, on);
    }

    /// DECSCUSR: the cursor shape and its blink state.
    pub(crate) fn set_cursor_style(&mut self, n: u16) {
        let (shape, blink) = match n {
            0 => {
                self.shape = CursorShape::Default;
                self.modes &= !MODE_BLINKING_SET;
                return;
            }
            1 => (CursorShape::Block, true),
            2 => (CursorShape::Block, false),
            3 => (CursorShape::Underline, true),
            4 => (CursorShape::Underline, false),
            5 => (CursorShape::Bar, true),
            6 => (CursorShape::Bar, false),
            _ => return,
        };
        self.shape = shape;
        self.set_flag(MODE_BLINKING, blink);
    }

    // ----------------------------------------------------------------
    // The alternate screen
    // ----------------------------------------------------------------

    /// Turns the alternate screen on. The primary rows wait aside, and the
    /// history receives nothing until the return.
    fn alternate_enter(&mut self, save_cursor: bool) {
        if self.saved_primary.is_some() {
            return;
        }
        let blank = (0..self.rows).map(|_| Line::new()).collect();
        let primary = std::mem::replace(&mut self.lines, blank);
        self.saved_primary = Some(primary);
        if save_cursor {
            self.alt_saved.cursor = Some((self.cx.min(self.cols - 1), self.cy));
        }
        self.alt_saved.style = self.pen.style;
    }

    /// Turns the alternate screen off and brings the primary rows back.
    ///
    /// With `restore_cursor`, the cursor and the style that mode 1049 saved
    /// come back. As in tmux, this also happens when the alternate screen
    /// was off.
    fn alternate_exit(&mut self, restore_cursor: bool) {
        if restore_cursor && let Some((x, y)) = self.alt_saved.cursor {
            self.cx = x;
            self.cy = y;
            self.pen.style = self.alt_saved.style;
        }
        if let Some(primary) = self.saved_primary.take() {
            self.lines = primary;
        }
        self.cx = self.cx.min(self.cols - 1);
        self.cy = self.cy.min(self.rows - 1);
        self.keep_origin_row();
    }

    /// In origin mode, a restored cursor stays above the bottom of the
    /// scroll region, as in xterm. tmux does not cut it. In origin mode,
    /// no escape sequence of a snapshot reaches a row below the region. So
    /// the grid never holds that state.
    fn keep_origin_row(&mut self) {
        if self.has(MODE_ORIGIN) && self.cy > self.bottom {
            self.cy = self.bottom;
        }
    }

    // ----------------------------------------------------------------
    // Saved cursor and reset
    // ----------------------------------------------------------------

    /// DECSC: saves the cursor, the pen, and the origin mode.
    pub(crate) fn save_cursor(&mut self) {
        self.saved = SavedCursor {
            x: self.cx.min(self.cols - 1),
            y: self.cy,
            pen: self.pen,
            origin: self.has(MODE_ORIGIN),
        };
    }

    /// DECRC: restores the state of DECSC.
    pub(crate) fn restore_cursor(&mut self) {
        let saved = self.saved;
        self.pen = saved.pen;
        self.set_flag(MODE_ORIGIN, saved.origin);
        self.cursor_move(Some(saved.x), Some(saved.y), false);
        self.keep_origin_row();
    }

    /// RIS: resets the screen.
    ///
    /// As in tmux, a reset keeps the alternate screen, the titles, and the
    /// cursor shape. The rows move into the history when it is on.
    pub(crate) fn reset(&mut self) {
        self.pen = Pen::default();
        self.saved = SavedCursor::default();
        self.last = None;
        self.tabs = default_tabs(self.cols);
        self.top = 0;
        self.bottom = self.rows - 1;
        self.modes = INITIAL_MODES;
        self.clear_screen(Color::Default);
        self.cx = 0;
        self.cy = 0;
    }

    /// Designates `charset` as G0 (`g1` false) or G1 (`g1` true).
    pub(crate) fn designate(&mut self, g1: bool, charset: Charset) {
        if g1 {
            self.pen.g1 = charset;
        } else {
            self.pen.g0 = charset;
        }
    }

    // ----------------------------------------------------------------
    // Titles
    // ----------------------------------------------------------------

    /// OSC 0 and 2: the window title.
    pub(crate) fn set_title(&mut self, title: String) {
        self.title = title;
    }

    /// OSC 7: the working directory.
    pub(crate) fn set_path(&mut self, path: String) {
        self.path = path;
    }

    /// CSI 22 t: pushes the title. The stack keeps the newest ten.
    pub(crate) fn push_title(&mut self) {
        self.titles.push(self.title.clone());
        if self.titles.len() > TITLE_STACK {
            self.titles.remove(0);
        }
    }

    /// CSI 23 t: pops the title.
    pub(crate) fn pop_title(&mut self) {
        if let Some(title) = self.titles.pop() {
            self.title = title;
        }
    }

    // ----------------------------------------------------------------
    // Size
    // ----------------------------------------------------------------

    /// Changes the size of the screen, with no reflow.
    ///
    /// A width change keeps the cells past the new width. A read then cuts
    /// them. The tab stops go back to the default. A height change moves
    /// rows into or out of the history and resets the scroll region.
    /// While the alternate screen is on, the primary rows change size at
    /// once, with the cursor that mode 1049 saved.
    ///
    /// A resize also ends the repeat state of REP. tmux keeps it, but the
    /// cell of the last print can move, and a snapshot cannot carry it.
    pub(crate) fn resize(&mut self, cols: usize, rows: usize) {
        let cols = cols.max(1);
        let rows = rows.max(1);
        self.last = None;
        if cols != self.cols {
            self.cols = cols;
            self.tabs = default_tabs(cols);
            self.cx = self.cx.min(cols - 1);
        }
        if rows != self.rows {
            let history_enabled = self.history.enabled();
            match self.saved_primary.as_mut() {
                Some(primary) => {
                    let mut pcy = self.alt_saved.cursor.map_or(self.cy, |(_, y)| y);
                    let history = history_enabled.then_some(&mut self.history);
                    resize_rows(primary, history, rows, &mut pcy);
                    if let Some((_, y)) = self.alt_saved.cursor.as_mut() {
                        *y = pcy;
                    }
                    let mut cy = self.cy;
                    resize_rows(&mut self.lines, None, rows, &mut cy);
                    self.cy = cy;
                }
                None => {
                    let mut cy = self.cy;
                    let history = history_enabled.then_some(&mut self.history);
                    resize_rows(&mut self.lines, history, rows, &mut cy);
                    self.cy = cy;
                }
            }
            self.rows = rows;
            self.top = 0;
            self.bottom = rows - 1;
        }
        // A restore cuts a saved cursor to the screen. The cut happens here
        // at once, so a snapshot can carry the saved cursors.
        self.saved.x = self.saved.x.min(self.cols - 1);
        self.saved.y = self.saved.y.min(self.rows - 1);
        if let Some((x, y)) = self.alt_saved.cursor.as_mut() {
            *x = (*x).min(self.cols - 1);
            *y = (*y).min(self.rows - 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::dec_special;

    #[test]
    fn dec_special_graphics_follow_the_vt100_table() {
        // The codes and the names of table 3-9 of the VT100 User Guide.
        let cases = [
            ('^', '^'),        // 136 is outside the set.
            ('_', ' '),        // 137 Blank
            ('`', '\u{25C6}'), // 140 Diamond
            ('a', '\u{2592}'), // 141 Checkerboard
            ('h', '\u{2424}'), // 150 New line
            ('j', '\u{2518}'), // 152 Lower-right corner
            ('n', '\u{253C}'), // 156 Crossing lines
            ('o', '\u{23BA}'), // 157 Horizontal line - Scan 1
            ('q', '\u{2500}'), // 161 Horizontal line - Scan 5
            ('s', '\u{23BD}'), // 163 Horizontal line - Scan 9
            ('t', '\u{251C}'), // 164 Left "T"
            ('w', '\u{252C}'), // 167 Top "T"
            ('x', '\u{2502}'), // 170 Vertical bar
            ('}', '\u{00A3}'), // 175 UK pound sign
            ('~', '\u{00B7}'), // 176 Centered dot
            ('\u{7f}', '\u{7f}'),
            ('A', 'A'),
            ('\u{2500}', '\u{2500}'),
        ];
        for (code, glyph) in cases {
            assert_eq!(dec_special(code), glyph, "U+{:04X}", u32::from(code));
        }
    }
}
