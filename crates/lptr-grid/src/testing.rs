//! A view of the inner state of a grid, for tests.
//!
//! The `test-util` feature turns this module on. The view is not a stable
//! interface. Two grids with equal views behave the same for all later
//! input, apart from the scrollback.

use crate::PaneGrid;
use crate::cell::{
    ALL_UNDERLINES, BLINK, BOLD, Cell, DIM, HIDDEN, ITALIC, OVERLINE, REVERSE, STRIKE, Style,
    UNDERLINE, UNDERLINE_CURLY, UNDERLINE_DASHED, UNDERLINE_DOTTED, UNDERLINE_DOUBLE,
};
use crate::grid::Line;
use crate::screen::{
    Charset, MODE_APP_CURSOR, MODE_APP_KEYPAD, MODE_BLINKING, MODE_BLINKING_SET, MODE_CURSOR,
    MODE_FOCUS, MODE_INSERT, MODE_MOUSE_ANY, MODE_MOUSE_BUTTON, MODE_MOUSE_SGR,
    MODE_MOUSE_STANDARD, MODE_MOUSE_UTF8, MODE_ORIGIN, MODE_PASTE, MODE_SYNC, MODE_WRAP, Pen,
    Screen,
};

pub use crate::cell::Color;

/// The attributes and colors of a cell or of the pen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StyleView {
    /// SGR 1.
    pub bold: bool,
    /// SGR 2.
    pub dim: bool,
    /// SGR 3.
    pub italic: bool,
    /// The underline: 0 none, 1 single, 2 double, 3 curly, 4 dotted, 5
    /// dashed.
    pub underline: u8,
    /// SGR 5.
    pub blink: bool,
    /// SGR 7.
    pub reverse: bool,
    /// SGR 8.
    pub hidden: bool,
    /// SGR 9.
    pub strikethrough: bool,
    /// SGR 53.
    pub overline: bool,
    /// The text color.
    pub fg: Color,
    /// The background color.
    pub bg: Color,
    /// The underline color.
    pub underline_color: Color,
}

impl StyleView {
    fn of(style: &Style) -> StyleView {
        let a = style.attr;
        let underline = match a & ALL_UNDERLINES {
            UNDERLINE => 1,
            UNDERLINE_DOUBLE => 2,
            UNDERLINE_CURLY => 3,
            UNDERLINE_DOTTED => 4,
            UNDERLINE_DASHED => 5,
            _ => 0,
        };
        StyleView {
            bold: a & BOLD != 0,
            dim: a & DIM != 0,
            italic: a & ITALIC != 0,
            underline,
            blink: a & BLINK != 0,
            reverse: a & REVERSE != 0,
            hidden: a & HIDDEN != 0,
            strikethrough: a & STRIKE != 0,
            overline: a & OVERLINE != 0,
            fg: style.fg,
            bg: style.bg,
            underline_color: style.us,
        }
    }
}

/// One visible cell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CellView {
    /// The text: a character, or a base with its marks.
    pub text: String,
    /// The columns: 1 or 2, and 0 for a padding cell.
    pub width: u8,
    /// The second column of a wide character.
    pub padding: bool,
    /// The attributes and colors.
    pub style: StyleView,
}

impl CellView {
    fn of(cell: &Cell) -> CellView {
        CellView {
            text: cell.glyph.as_str().to_owned(),
            width: cell.width,
            padding: cell.padding,
            style: StyleView::of(&cell.style),
        }
    }
}

/// One visible row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowView {
    /// The row ended by an automatic wrap.
    pub wrapped: bool,
    /// The cells, as wide as the screen.
    pub cells: Vec<CellView>,
}

impl RowView {
    /// The text of the row without the padding cells and without the
    /// trailing spaces.
    pub fn text(&self) -> String {
        let text: String = self
            .cells
            .iter()
            .filter(|c| !c.padding)
            .map(|c| c.text.as_str())
            .collect();
        text.trim_end_matches(' ').to_owned()
    }
}

/// The pen: the style and the character sets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PenView {
    /// The style of the next character.
    pub style: StyleView,
    /// G0 is the line-drawing set.
    pub g0_line_drawing: bool,
    /// G1 is the line-drawing set.
    pub g1_line_drawing: bool,
    /// Shift out: G1 is active.
    pub shifted: bool,
}

impl PenView {
    fn of(pen: &Pen) -> PenView {
        PenView {
            style: StyleView::of(&pen.style),
            g0_line_drawing: pen.g0 == Charset::DecSpecial,
            g1_line_drawing: pen.g1 == Charset::DecSpecial,
            shifted: pen.shifted,
        }
    }
}

/// The inner state of a grid without its scrollback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    /// The width.
    pub cols: usize,
    /// The height.
    pub rows: usize,
    /// The cursor (column, row). The column can equal the width.
    pub cursor: (usize, usize),
    /// The visible rows: the alternate rows while the alternate screen is
    /// on.
    pub screen: Vec<RowView>,
    /// The primary rows while the alternate screen is on.
    pub primary: Option<Vec<RowView>>,
    /// The pen.
    pub pen: PenView,
    /// The names of the modes that are on.
    pub modes: Vec<&'static str>,
    /// The scroll region (top, bottom).
    pub region: (usize, usize),
    /// The columns with a tab stop.
    pub tabs: Vec<usize>,
    /// The DECSC state: column, row, pen, origin mode.
    pub saved_cursor: (usize, usize, PenView, bool),
    /// The cursor that private mode 1049 saved.
    pub alternate_cursor: Option<(usize, usize)>,
    /// The style that the alternate screen modes saved.
    pub alternate_style: StyleView,
    /// The cursor shape of DECSCUSR.
    pub cursor_shape: String,
    /// The title.
    pub title: String,
    /// The title stack; the last entry is the top.
    pub titles: Vec<String>,
    /// The working directory of OSC 7.
    pub path: String,
    /// The cell of the last print and the character that REP repeats.
    pub last_print: Option<(usize, usize, Option<char>)>,
    /// The bytes of the open escape sequence or character.
    pub parser_tail: Vec<u8>,
}

impl State {
    /// The text of visible row `y`.
    pub fn text(&self, y: usize) -> String {
        self.screen.get(y).map(RowView::text).unwrap_or_default()
    }

    /// The visible cell at column `x` and row `y`.
    pub fn cell(&self, x: usize, y: usize) -> Option<&CellView> {
        self.screen.get(y).and_then(|row| row.cells.get(x))
    }

    /// Describes the first difference to `other`, or `None` when the two
    /// states are equal.
    pub fn difference(&self, other: &State) -> Option<String> {
        if self == other {
            return None;
        }
        for (name, a, b) in [
            ("screen", Some(&self.screen), Some(&other.screen)),
            ("primary", self.primary.as_ref(), other.primary.as_ref()),
        ] {
            match (a, b) {
                (Some(a), Some(b)) => {
                    for (y, (ra, rb)) in a.iter().zip(b).enumerate() {
                        if ra != rb {
                            return Some(format!(
                                "{name} row {y}:\n  left  {:?} wrapped {}\n  right {:?} wrapped {}\n  first cell difference: {:?}",
                                ra.text(),
                                ra.wrapped,
                                rb.text(),
                                rb.wrapped,
                                ra.cells
                                    .iter()
                                    .zip(&rb.cells)
                                    .enumerate()
                                    .find(|(_, (x, y))| x != y)
                            ));
                        }
                    }
                }
                (None, None) => {}
                _ => return Some(format!("{name}: only one side has it")),
            }
        }
        let mut a = self.clone();
        let mut b = other.clone();
        a.screen.clear();
        b.screen.clear();
        a.primary = None;
        b.primary = None;
        Some(format!("left  {a:?}\nright {b:?}"))
    }
}

fn rows_of(screen: &Screen, lines: &[Line]) -> Vec<RowView> {
    (0..screen.rows)
        .map(|y| RowView {
            wrapped: lines.get(y).is_some_and(|l| l.wrapped),
            cells: (0..screen.cols)
                .map(|x| CellView::of(&screen.clipped_cell(lines, x, y)))
                .collect(),
        })
        .collect()
}

fn mode_names(modes: u32) -> Vec<&'static str> {
    [
        (MODE_CURSOR, "cursor"),
        (MODE_INSERT, "insert"),
        (MODE_APP_CURSOR, "application_cursor"),
        (MODE_APP_KEYPAD, "application_keypad"),
        (MODE_WRAP, "wrap"),
        (MODE_MOUSE_STANDARD, "mouse_standard"),
        (MODE_MOUSE_BUTTON, "mouse_button"),
        (MODE_MOUSE_ANY, "mouse_any"),
        (MODE_MOUSE_UTF8, "mouse_utf8"),
        (MODE_MOUSE_SGR, "mouse_sgr"),
        (MODE_BLINKING, "blinking"),
        (MODE_BLINKING_SET, "blinking_set"),
        (MODE_PASTE, "bracketed_paste"),
        (MODE_FOCUS, "focus"),
        (MODE_ORIGIN, "origin"),
        (MODE_SYNC, "synchronized"),
    ]
    .into_iter()
    .filter(|(bit, _)| modes & bit != 0)
    .map(|(_, name)| name)
    .collect()
}

impl PaneGrid {
    /// The inner state without the scrollback.
    pub fn state(&self) -> State {
        let screen = &self.screen;
        State {
            cols: screen.cols,
            rows: screen.rows,
            cursor: (screen.cx, screen.cy),
            screen: rows_of(screen, &screen.lines),
            primary: screen
                .saved_primary
                .as_ref()
                .map(|lines| rows_of(screen, lines)),
            pen: PenView::of(&screen.pen),
            modes: mode_names(screen.modes),
            region: (screen.top, screen.bottom),
            tabs: screen
                .tabs
                .iter()
                .enumerate()
                .filter(|(_, stop)| **stop)
                .map(|(x, _)| x)
                .collect(),
            saved_cursor: (
                screen.saved.x,
                screen.saved.y,
                PenView::of(&screen.saved.pen),
                screen.saved.origin,
            ),
            alternate_cursor: screen.alt_saved.cursor,
            alternate_style: StyleView::of(&screen.alt_saved.style),
            cursor_shape: format!("{:?}", screen.shape),
            title: screen.title.clone(),
            titles: screen.titles.clone(),
            path: screen.path.clone(),
            last_print: screen.last.map(|l| (l.x, l.y, l.ch)),
            parser_tail: self.decoder.tail(),
        }
    }

    /// The number of scrollback lines.
    pub fn history_len(&self) -> usize {
        self.screen.history.len()
    }

    /// The bytes of the scrollback that the budget bounds.
    pub fn history_bytes(&self) -> usize {
        self.screen.history.bytes()
    }

    /// The count of the newest scrollback lines that a taller screen can
    /// take back.
    pub fn history_scrolled(&self) -> usize {
        self.screen.history.scrolled
    }
}

/// Makes a new grid of the same size and feeds it the snapshot of `grid`.
pub fn replay(grid: &PaneGrid, scrollback_lines: usize) -> PaneGrid {
    let snapshot = grid.snapshot();
    let mut copy = PaneGrid::new(snapshot.cols, snapshot.rows, scrollback_lines);
    copy.feed(&snapshot.data);
    copy
}

/// Removes the escape sequences from `bytes` and returns the text.
pub fn strip_escapes(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('[') => {
                for c in chars.by_ref() {
                    if ('\u{40}'..='\u{7e}').contains(&c) {
                        break;
                    }
                }
            }
            Some(']') => {
                while let Some(c) = chars.next() {
                    if c == '\u{7}' {
                        break;
                    }
                    if c == '\u{1b}' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            _ => {}
        }
    }
    out
}
