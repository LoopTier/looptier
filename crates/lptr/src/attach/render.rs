//! The replica of the pane grid and its drawing on the local terminal.
//!
//! The attach keeps its own [`PaneGrid`]. A snapshot sets it up, and each
//! output event goes into it. The local terminal never gets the bytes of
//! the remote pty: it never answers a remote query, and a remote sequence
//! never changes it directly.
//!
//! A frame draws the part of the replica that the local terminal shows.
//! It reads the cells of that part with [`PaneGrid::cells`] and writes
//! each row that changed since the last frame. It then sets the input
//! modes that the keys of the pane need, and places the cursor. The whole
//! attach draws on the alternate screen of the local terminal. The frame
//! runs inside one synchronized update, so a terminal that knows that
//! mode shows no half frame.
//!
//! When the pane and the local terminal have other sizes, the view rule
//! of tmux applies (`tty_window_offset1` in `tty.c`). A smaller terminal
//! shows the part of the pane that holds the cursor. [`view_offset`]
//! gives the rule for each axis. With a hidden cursor the terminal shows
//! the top-left part. A larger terminal shows the pane at the top left,
//! and the rest stays blank. The keys module of the attach translates
//! the mouse reports of the local terminal by the same offset.
//!
//! The frame also gives the cursor style of the pane to the local
//! terminal. The raw mode guard restores the default style at the end.

use lptr_cap_terminal::session_msg::SessionMsg;
use lptr_grid::{Cell, Color, Cursor, CursorStyle, PaneGrid, attr, mode};

use super::mouse::{MouseEncoding, MouseView};

/// The start of a frame. It opens the synchronized update, hides the
/// cursor, and turns off the automatic wrap: each row starts with a
/// cursor move.
const FRAME_START: &[u8] = b"\x1b[?2026h\x1b[?25l\x1b[?7l";

/// The end of a frame.
const FRAME_END: &[u8] = b"\x1b[?2026l";

/// The reset of a whole redraw. It sets the default pen and the ASCII
/// character sets. The scroll region becomes the whole screen, and the
/// screen becomes empty.
const FULL_RESET: &[u8] = b"\x1b[0m\x1b(B\x1b)B\x0f\x1b[r\x1b[?6l\x1b[4l\x1b[H\x1b[2J";

/// The input modes of the pane that the local terminal takes over, with
/// their private mode numbers.
///
/// The keys of the pane need the cursor key mode, the mouse modes, focus
/// reports, and bracketed paste. The cursor blink is a mode of the
/// drawing. The keypad mode has an escape sequence of its own.
const PASSED_MODES: [(u32, u16); 9] = [
    (mode::APPLICATION_CURSOR_KEYS, 1),
    (mode::CURSOR_BLINKING, 12),
    (mode::MOUSE_NORMAL, 1000),
    (mode::MOUSE_BUTTON_EVENT, 1002),
    (mode::MOUSE_ANY_EVENT, 1003),
    (mode::FOCUS_EVENTS, 1004),
    (mode::MOUSE_UTF8, 1005),
    (mode::MOUSE_SGR, 1006),
    (mode::BRACKETED_PASTE, 2004),
];

/// The replica of one pane grid and the drawing state of the local
/// terminal.
#[derive(Default)]
pub struct Replica {
    /// The grid, once a snapshot set it up.
    grid: Option<PaneGrid>,
    /// A split snapshot that is not whole yet: its size and its bytes.
    partial: Option<((u16, u16), Vec<u8>)>,
    /// Whether the grid changed since the last frame.
    dirty: bool,
    /// The bells of the output that the local terminal did not ring yet.
    bells: u32,
    /// What the local terminal shows now.
    painter: Painter,
}

impl Replica {
    /// Build an empty replica.
    pub fn new() -> Self {
        Self::default()
    }

    /// Take one event of the pane.
    ///
    /// A whole snapshot builds a new grid. An output event feeds the grid
    /// and counts its bells. The replica ignores the answers of its grid:
    /// only the holder answers a query.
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
                    let replies = grid.feed(data);
                    self.bells = self.bells.saturating_add(replies.bells());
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
    ///
    /// The next frame draws every row: a snapshot also repairs a local
    /// screen that another program wrote on.
    fn install(&mut self) {
        if let Some(((cols, rows), bytes)) = self.partial.take() {
            let mut grid = PaneGrid::new(cols, rows, 0);
            let _ = grid.feed(&bytes);
            self.grid = Some(grid);
            self.dirty = true;
            self.painter.full = true;
        }
    }

    /// Report whether the replica needs a new frame.
    pub fn dirty(&self) -> bool {
        self.dirty
    }

    /// Take the number of bells that came since the last call.
    pub fn take_bells(&mut self) -> u32 {
        std::mem::take(&mut self.bells)
    }

    /// Build one frame for a local terminal of `size` (columns, rows).
    ///
    /// `hint` is a line for the bottom row of the local terminal. The
    /// answer is nothing before the first snapshot.
    pub fn frame(&mut self, hint: Option<&str>, size: (u16, u16)) -> Option<Vec<u8>> {
        let grid = self.grid.as_ref()?;
        self.dirty = false;
        Some(self.painter.frame(grid, hint, size))
    }

    /// The view that the local terminal shows now, for the translation
    /// of its mouse reports.
    ///
    /// The facts come from the last frame: the offset, the pane size, and
    /// the mouse modes of the local terminal. Before the first frame the
    /// local terminal sends no mouse report.
    pub fn mouse_view(&self) -> MouseView {
        let modes = self.painter.modes.unwrap_or(0);
        MouseView {
            offset: self.painter.offset,
            pane: self.painter.pane,
            encoding: MouseEncoding::of_modes(modes),
        }
    }
}

/// The part of a pane that a local terminal shows.
///
/// The answer is the pane column and the pane row at the top left of
/// that part. `pane` and `local` are sizes in columns and rows.
///
/// The rule is the rule of tmux, on each axis:
///
/// 1. The offset is 0 while the cursor fits in the view.
/// 2. When the cursor is within one view of the far edge, the view ends
///    at that edge. The offset is then the pane size minus the view size.
/// 3. Else the cursor column is in the center of the view. The cursor row
///    is the last row of the view.
///
/// A hidden cursor gives the top-left part.
pub fn view_offset(
    pane: (u16, u16),
    cursor: Cursor,
    visible: bool,
    local: (u16, u16),
) -> (u16, u16) {
    if !visible {
        return (0, 0);
    }
    // A cursor at the pending wrap stands on the last column.
    let col = cursor.col.min(pane.0.saturating_sub(1));
    let row = cursor.row.min(pane.1.saturating_sub(1));
    let (cols, rows) = (local.0.max(1), local.1.max(1));
    let x = axis_offset(col, pane.0, cols, col.saturating_sub(cols / 2));
    let y = axis_offset(row, pane.1, rows, row.saturating_sub(rows - 1));
    (x, y)
}

/// The offset of a view on one axis.
///
/// `at` is the cursor, and `pane` and `view` are sizes. `inner` is the
/// offset when the cursor is far from both edges.
fn axis_offset(at: u16, pane: u16, view: u16, inner: u16) -> u16 {
    if at < view {
        0
    } else if at > pane.saturating_sub(view) {
        pane.saturating_sub(view)
    } else {
        inner
    }
}

/// One row of the local terminal as the last frame drew it.
#[derive(Clone, PartialEq, Eq)]
enum Row {
    /// Cells of the pane from the first column on. Past them the row is
    /// blank.
    Cells(Vec<Cell>),
    /// The hint line.
    Hint(String),
}

/// The drawing state of the local terminal.
#[derive(Default)]
struct Painter {
    /// The rows of the last frame, one per row of the local terminal.
    shown: Vec<Row>,
    /// The size of the local terminal at the last frame.
    size: (u16, u16),
    /// The input modes that the local terminal has now, once a frame set
    /// them.
    modes: Option<u32>,
    /// The cursor style that the local terminal has now, once a frame set
    /// it.
    style: Option<CursorStyle>,
    /// The offset of the view of the last frame.
    offset: (u16, u16),
    /// The pane size of the last frame.
    pane: (u16, u16),
    /// Whether the next frame draws every row.
    full: bool,
}

impl Painter {
    /// Build the frame of one grid.
    fn frame(&mut self, grid: &PaneGrid, hint: Option<&str>, size: (u16, u16)) -> Vec<u8> {
        let (cols, rows) = (size.0.max(1), size.1.max(1));
        let mut out = FRAME_START.to_vec();
        if self.full || self.size != (cols, rows) {
            out.extend_from_slice(FULL_RESET);
            self.shown.clear();
            self.modes = None;
            self.style = None;
            self.full = false;
            self.size = (cols, rows);
        }

        let pane = grid.size();
        let modes = grid.modes();
        let visible = modes & mode::CURSOR_VISIBLE != 0;
        let cursor = grid.cursor();
        let (x, y) = view_offset(pane, cursor, visible, (cols, rows));
        self.offset = (x, y);
        self.pane = pane;
        let width = cols.min(pane.0.saturating_sub(x));
        for line in 0..rows {
            let row = match hint {
                Some(hint) if line + 1 == rows => Row::Hint(hint.to_string()),
                _ => Row::Cells(grid.cells(y.saturating_add(line), x, width)),
            };
            let index = usize::from(line);
            if self.shown.get(index) == Some(&row) {
                continue;
            }
            draw_row(&mut out, line, &row, cols);
            if index < self.shown.len() {
                self.shown[index] = row;
            } else {
                self.shown.push(row);
            }
        }

        let passed = modes
            & PASSED_MODES
                .iter()
                .fold(mode::APPLICATION_KEYPAD, |all, m| all | m.0);
        let style = grid.cursor_style();
        if self.style != Some(style) {
            out.extend_from_slice(format!("\x1b[{} q", style.decscusr()).as_bytes());
            // DECSCUSR sets the blink too. The blink mode of the pane
            // comes after it, so the local blink matches the pane.
            let blinking = passed & mode::CURSOR_BLINKING != 0;
            out.extend_from_slice(if blinking { b"\x1b[?12h" } else { b"\x1b[?12l" });
            self.modes = self
                .modes
                .map(|known| (known & !mode::CURSOR_BLINKING) | (passed & mode::CURSOR_BLINKING));
            self.style = Some(style);
        }
        if self.modes != Some(passed) {
            write_modes(&mut out, self.modes, passed);
            self.modes = Some(passed);
        }

        if visible {
            let col = cursor.col.min(pane.0.saturating_sub(1));
            let row = cursor.row.min(pane.1.saturating_sub(1));
            if let (Some(col), Some(row)) = (col.checked_sub(x), row.checked_sub(y))
                && col < cols
                && row < rows
            {
                push_cup(&mut out, row, col);
                out.extend_from_slice(b"\x1b[?25h");
            }
        }
        out.extend_from_slice(FRAME_END);
        out
    }
}

/// Write one row of the local terminal.
///
/// The row starts in the default pen. After its last cell that is not a
/// plain blank, one erase clears the rest of the row.
fn draw_row(out: &mut Vec<u8>, line: u16, row: &Row, cols: u16) {
    push_cup(out, line, 0);
    out.extend_from_slice(b"\x1b[0m");
    match row {
        Row::Hint(text) => {
            out.extend_from_slice(b"\x1b[7m\x1b[2K");
            out.extend_from_slice(text.as_bytes());
            out.extend_from_slice(b"\x1b[0m");
        }
        Row::Cells(cells) => {
            let end = cells
                .iter()
                .rposition(|cell| !is_blank(cell))
                .map_or(0, |last| last + 1);
            let mut pen = Pen::default();
            for (index, cell) in cells[..end].iter().enumerate() {
                let wide = cell.width() == 2;
                let fits = index + 1 < cells.len() && index + 1 < usize::from(cols);
                // A padding cell draws nothing: its wide character covers
                // it. Where the view starts on it, a blank takes its place.
                // A wide character without room for its second column
                // becomes a blank too.
                let text = if cell.is_padding() {
                    if index > 0 {
                        continue;
                    }
                    " "
                } else if wide && !fits {
                    " "
                } else {
                    cell.text()
                };
                let next = Pen::of(cell);
                if next != pen {
                    push_sgr(out, &next);
                    pen = next;
                }
                out.extend_from_slice(text.as_bytes());
            }
            if end < usize::from(cols) {
                out.extend_from_slice(b"\x1b[0m\x1b[K");
            }
        }
    }
}

/// Report whether a cell is a blank in the default style.
fn is_blank(cell: &Cell) -> bool {
    !cell.is_padding() && cell.text() == " " && Pen::of(cell) == Pen::default()
}

/// The style of a cell as the local terminal draws it.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
struct Pen {
    /// The attribute bits.
    attrs: u16,
    /// The text color.
    fg: Color,
    /// The background color.
    bg: Color,
    /// The underline color.
    underline: Color,
}

impl Pen {
    /// The pen of one cell.
    fn of(cell: &Cell) -> Self {
        Self {
            attrs: cell.attrs(),
            fg: cell.fg(),
            bg: cell.bg(),
            underline: cell.underline_color(),
        }
    }
}

/// Write the SGR sequence of one pen. It starts from the default pen.
fn push_sgr(out: &mut Vec<u8>, pen: &Pen) {
    const ATTRS: [(u16, &str); 12] = [
        (attr::BOLD, "1"),
        (attr::DIM, "2"),
        (attr::ITALIC, "3"),
        (attr::UNDERLINE, "4"),
        (attr::UNDERLINE_DOUBLE, "4:2"),
        (attr::UNDERLINE_CURLY, "4:3"),
        (attr::UNDERLINE_DOTTED, "4:4"),
        (attr::UNDERLINE_DASHED, "4:5"),
        (attr::BLINK, "5"),
        (attr::REVERSE, "7"),
        (attr::HIDDEN, "8"),
        (attr::STRIKE, "9"),
    ];
    let mut text = String::from("\x1b[0");
    for (bit, code) in ATTRS {
        if pen.attrs & bit != 0 {
            text.push(';');
            text.push_str(code);
        }
    }
    if pen.attrs & attr::OVERLINE != 0 {
        text.push_str(";53");
    }
    push_color(&mut text, pen.fg, 30, 90, 38);
    push_color(&mut text, pen.bg, 40, 100, 48);
    push_color(&mut text, pen.underline, 0, 0, 58);
    text.push('m');
    out.extend_from_slice(text.as_bytes());
}

/// Add the parameters of one color to an SGR sequence.
///
/// `basic` and `bright` are the first codes of the eight colors of each
/// group. The value 0 means that the group has no codes of its own.
/// `extended` is the code of the palette and direct forms.
fn push_color(text: &mut String, color: Color, basic: u8, bright: u8, extended: u8) {
    let part = match color {
        Color::Default => return,
        Color::Basic(n) if basic > 0 => format!(";{}", basic + n.min(7)),
        Color::Bright(n) if bright > 0 => format!(";{}", bright + n.min(7)),
        Color::Basic(n) => format!(";{extended};5;{}", n.min(7)),
        Color::Bright(n) => format!(";{extended};5;{}", 8 + n.min(7)),
        Color::Palette(n) => format!(";{extended};5;{n}"),
        Color::Rgb(r, g, b) => format!(";{extended};2;{r};{g};{b}"),
    };
    text.push_str(&part);
}

/// Write the changes of the input modes.
///
/// `before` is nothing when the local terminal state is not known: every
/// mode is then written.
fn write_modes(out: &mut Vec<u8>, before: Option<u32>, after: u32) {
    for (bit, number) in PASSED_MODES {
        let now = after & bit != 0;
        if before.is_some_and(|before| (before & bit != 0) == now) {
            continue;
        }
        out.extend_from_slice(format!("\x1b[?{number}{}", if now { 'h' } else { 'l' }).as_bytes());
    }
    let keypad = after & mode::APPLICATION_KEYPAD != 0;
    if before.is_none_or(|before| (before & mode::APPLICATION_KEYPAD != 0) != keypad) {
        out.extend_from_slice(if keypad { b"\x1b=" } else { b"\x1b>" });
    }
}

/// Write a cursor move to a row and a column, both counted from 0.
fn push_cup(out: &mut Vec<u8>, row: u16, col: u16) {
    out.extend_from_slice(
        format!("\x1b[{};{}H", u32::from(row) + 1, u32::from(col) + 1).as_bytes(),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a replica with the snapshot of a source grid.
    fn replica_of(source: &PaneGrid) -> Replica {
        let snapshot = source.snapshot();
        let mut replica = Replica::new();
        replica.take(&SessionMsg::Snapshot {
            pane: 1,
            cols: snapshot.cols,
            rows: snapshot.rows,
            cursor: lptr_cap_terminal::session_msg::Cursor {
                col: snapshot.cursor.col,
                row: snapshot.cursor.row,
            },
            modes: snapshot.modes,
            data: snapshot.data,
            more: false,
        });
        replica
    }

    /// The part of the pane that a local terminal of another size shows.
    ///
    /// The cases follow the rule of tmux on each axis. The offset is 0
    /// while the cursor fits. Within one view of the far edge, the view
    /// ends at that edge. Else the cursor column is in the center, and the
    /// cursor row is the last row. A hidden cursor gives the top-left
    /// part, and so does a larger terminal.
    ///
    /// Falsification: drop the far-edge branch of `axis_offset`. The
    /// cursor at column 90 of a 100-column pane then gives the offset 60,
    /// and the first case goes RED.
    #[test]
    fn view_follows_the_cursor() {
        let at = |col, row| Cursor { col, row };
        // A pane of less than two views: the cursor fits, or the view
        // ends at the far edge.
        assert_eq!(view_offset((100, 30), at(90, 28), true, (60, 20)), (40, 10));
        assert_eq!(view_offset((100, 30), at(50, 10), true, (60, 20)), (0, 0));
        assert_eq!(view_offset((100, 30), at(59, 19), true, (60, 20)), (0, 0));
        assert_eq!(view_offset((100, 30), at(60, 20), true, (60, 20)), (40, 10));
        // A pane of more than two views: the inner rule and both edges.
        assert_eq!(
            view_offset((200, 50), at(100, 30), true, (60, 20)),
            (70, 11)
        );
        assert_eq!(
            view_offset((200, 50), at(140, 30), true, (60, 20)),
            (110, 11)
        );
        assert_eq!(
            view_offset((200, 50), at(141, 31), true, (60, 20)),
            (140, 30)
        );
        assert_eq!(
            view_offset((200, 50), at(199, 49), true, (60, 20)),
            (140, 30)
        );
        // A hidden cursor and a larger terminal.
        assert_eq!(view_offset((100, 30), at(90, 28), false, (60, 20)), (0, 0));
        assert_eq!(view_offset((100, 30), at(90, 28), true, (140, 40)), (0, 0));
        // A cursor at the pending wrap stands on the last column.
        assert_eq!(view_offset((100, 30), at(100, 0), true, (60, 20)), (40, 0));
        // One axis fits and the other does not.
        assert_eq!(view_offset((100, 30), at(90, 25), true, (140, 20)), (0, 10));
        assert_eq!(view_offset((200, 50), at(90, 25), true, (60, 60)), (60, 0));
    }

    /// A frame draws the replica of the snapshot and its output.
    ///
    /// The cells of the local screen equal the cells of the pane: text,
    /// wide characters, the attributes, and the colors. The frame holds
    /// none of the queries of the pane. A split snapshot builds the grid
    /// only when it is whole. A second frame of the same state draws no
    /// row, and a change draws only its row.
    ///
    /// Falsification: let `draw_row` drop the pen of the cells. The cells
    /// of the colored row then differ, and the cell assertion goes RED.
    #[test]
    fn frame_draws_the_replica() {
        let mut source = PaneGrid::new(20, 4, 100);
        let _ = source.feed(
            b"hello\r\n\x1b[1;31mred\x1b[0m \x1b[4:3;38;2;1;2;3;48;5;200mx\x1b[0m \xe6\xbc\xa2\r\n\x1b[7mrev",
        );
        let snapshot = source.snapshot();
        let (first, rest) = snapshot.data.split_at(3);
        let mut replica = Replica::new();
        replica.take(&SessionMsg::Snapshot {
            pane: 1,
            cols: 20,
            rows: 4,
            cursor: lptr_cap_terminal::session_msg::Cursor { col: 3, row: 2 },
            modes: snapshot.modes,
            data: first.to_vec(),
            more: true,
        });
        assert!(
            replica.frame(None, (20, 4)).is_none(),
            "no grid before the whole snapshot"
        );
        replica.take(&SessionMsg::SnapshotMore {
            pane: 1,
            data: rest.to_vec(),
            more: false,
        });
        let output = b" world\x1b[6n\x1b[c";
        let _ = source.feed(output);
        replica.take(&SessionMsg::Output {
            pane: 1,
            data: output.to_vec(),
        });
        assert!(replica.dirty());
        let frame = replica.frame(None, (20, 4)).expect("a frame");
        assert!(!replica.dirty());
        let mut screen = PaneGrid::new(20, 4, 0);
        let replies = screen.feed(&frame);
        assert!(replies.is_empty(), "a frame holds no query");
        for row in 0..4 {
            assert_eq!(
                screen.cells(row, 0, 20),
                source.cells(row, 0, 20),
                "row {row}"
            );
        }
        assert_eq!(screen.cursor(), source.cursor());

        let again = replica.frame(None, (20, 4)).expect("a frame");
        let mut expected = FRAME_START.to_vec();
        let cursor = source.cursor();
        push_cup(&mut expected, cursor.row, cursor.col);
        expected.extend_from_slice(b"\x1b[?25h");
        expected.extend_from_slice(FRAME_END);
        assert_eq!(again, expected, "an unchanged state draws no row");

        replica.take(&SessionMsg::Output {
            pane: 1,
            data: b"\x1b[1;1HHELLO".to_vec(),
        });
        let changed = replica.frame(None, (20, 4)).expect("a frame");
        let text = String::from_utf8_lossy(&changed);
        assert!(text.contains("\x1b[1;1H"), "the changed row is drawn");
        for row in 2..=4 {
            assert!(
                !text.contains(&format!("\x1b[{row};1H")),
                "row {row} is not drawn"
            );
        }
        let _ = screen.feed(&changed);
        assert_eq!(text_of(&screen, 0), "HELLO");

        let hinted = replica
            .frame(Some("detach: press d"), (20, 4))
            .expect("a frame");
        let _ = screen.feed(&hinted);
        assert_eq!(text_of(&screen, 3), "detach: press d");
        let back = replica.frame(None, (20, 4)).expect("a frame");
        let _ = screen.feed(&back);
        assert_eq!(
            text_of(&screen, 3),
            text_of(&source, 3),
            "the row after the hint"
        );
    }

    /// A frame clips the pane to the view of a local terminal.
    ///
    /// Every cell of a 100 by 30 pane holds a character of a pattern. A
    /// 60 by 20 terminal and the cursor at column 90 and row 28 give the
    /// view of the columns 40 to 99. The rows are 10 to 29. The cursor at column 50
    /// and row 10 fits, so the view starts at the top left. A hidden
    /// cursor gives the top-left part too. A 140 by 40 terminal shows the
    /// pane at the top left. The text of an earlier frame outside the
    /// pane goes away.
    ///
    /// Falsification: let the frame read the cells from column 0 always.
    /// The clipped rows then differ, and the first view assertion goes
    /// RED.
    #[test]
    fn frame_clips_to_the_view() {
        let mut source = PaneGrid::new(100, 30, 0);
        let _ = source.feed(&pattern(100, 30));
        let _ = source.feed(b"\x1b[29;91H");
        let mut replica = replica_of(&source);
        let feed = |replica: &mut Replica, source: &mut PaneGrid, bytes: &[u8]| {
            let _ = source.feed(bytes);
            replica.take(&SessionMsg::Output {
                pane: 1,
                data: bytes.to_vec(),
            });
        };

        let mut small = PaneGrid::new(60, 20, 0);
        let _ = small.feed(&replica.frame(None, (60, 20)).expect("a frame"));
        assert_view(&small, (40, 10));
        assert_eq!(small.cursor(), Cursor { col: 50, row: 18 });
        assert_ne!(small.modes() & mode::CURSOR_VISIBLE, 0);

        feed(&mut replica, &mut source, b"\x1b[11;51H");
        let _ = small.feed(&replica.frame(None, (60, 20)).expect("a frame"));
        assert_view(&small, (0, 0));
        assert_eq!(small.cursor(), Cursor { col: 50, row: 10 });

        feed(&mut replica, &mut source, b"\x1b[29;91H\x1b[?25l");
        let _ = small.feed(&replica.frame(None, (60, 20)).expect("a frame"));
        assert_view(&small, (0, 0));
        assert_eq!(
            small.modes() & mode::CURSOR_VISIBLE,
            0,
            "the cursor stays hidden"
        );

        feed(&mut replica, &mut source, b"\x1b[?25h");
        let mut large = PaneGrid::new(140, 40, 0);
        let _ = large.feed(b"\x1b[35;120HSTALE\x1b[5;130HOLD");
        let _ = large.feed(&replica.frame(None, (140, 40)).expect("a frame"));
        assert_view(&large, (0, 0));
        assert_eq!(large.cursor(), Cursor { col: 90, row: 28 });
    }

    /// The frame gives the cursor style of the pane to the local terminal.
    ///
    /// The style goes out when it changes, and not again. The blink mode
    /// of the pane follows it, so the local blink equals the blink of the
    /// pane. A second grid that reads the output of the pane gives the
    /// expected state.
    ///
    /// Falsification: let the frame never write the style. The local
    /// style then stays the default, and the first style assertion goes
    /// RED.
    #[test]
    fn frame_sets_the_cursor_style() {
        let mut source = PaneGrid::new(20, 4, 0);
        let mut replica = replica_of(&source);
        let mut screen = PaneGrid::new(20, 4, 0);
        let _ = screen.feed(&replica.frame(None, (20, 4)).expect("a frame"));
        assert_eq!(screen.cursor_style(), CursorStyle::Default);
        for bytes in [
            b"\x1b[4 q".as_slice(),
            b"\x1b[?12h",
            b"\x1b[6 q",
            b"\x1b[0 q",
            b"\x1b[?12l",
        ] {
            let _ = source.feed(bytes);
            replica.take(&SessionMsg::Output {
                pane: 1,
                data: bytes.to_vec(),
            });
            let frame = replica.frame(None, (20, 4)).expect("a frame");
            let _ = screen.feed(&frame);
            assert_eq!(screen.cursor_style(), source.cursor_style(), "{bytes:?}");
            assert_eq!(
                screen.modes() & mode::CURSOR_BLINKING,
                source.modes() & mode::CURSOR_BLINKING,
                "the blink after {bytes:?}"
            );
            let again = replica.frame(None, (20, 4)).expect("a frame");
            assert!(
                !String::from_utf8_lossy(&again).contains(" q"),
                "an unchanged style is not written again"
            );
        }
        assert_eq!(screen.cursor_style(), CursorStyle::Default);
    }

    /// The bytes that fill a grid with the pattern of the view tests.
    fn pattern(cols: u16, rows: u16) -> Vec<u8> {
        let mut bytes = Vec::new();
        for row in 0..rows {
            bytes.extend_from_slice(format!("\x1b[{};1H", row + 1).as_bytes());
            bytes.extend_from_slice(pattern_row(row, cols).as_bytes());
        }
        bytes
    }

    /// The text of one row of the pattern. No two nearby cells match.
    fn pattern_row(row: u16, cols: u16) -> String {
        const SIGNS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
        (0..usize::from(cols))
            .map(|col| char::from(SIGNS[(col + 11 * usize::from(row)) % SIGNS.len()]))
            .collect()
    }

    /// Check that a local screen shows the 100 by 30 pattern pane at an
    /// offset. The cells outside the pane must be blank.
    fn assert_view(screen: &PaneGrid, offset: (u16, u16)) {
        let (cols, rows) = screen.size();
        for row in 0..rows {
            let pane_row = offset.1 + row;
            let expected = if pane_row < 30 {
                let start = usize::from(offset.0);
                let end = (start + usize::from(cols)).min(100);
                pattern_row(pane_row, 100)[start..end].to_string()
            } else {
                String::new()
            };
            assert_eq!(text_of(screen, row), expected, "row {row}");
        }
    }

    /// The text of one row of a grid, without the blanks at its end.
    fn text_of(grid: &PaneGrid, row: u16) -> String {
        let (cols, _) = grid.size();
        let text: String = grid
            .cells(row, 0, cols)
            .iter()
            .filter(|cell| !cell.is_padding())
            .map(Cell::text)
            .collect();
        text.trim_end().to_string()
    }
}
