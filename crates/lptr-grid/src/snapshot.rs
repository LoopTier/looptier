//! The snapshot encoder and the colored text of history lines.
//!
//! A snapshot is a byte sequence of standard escape sequences, plus the
//! private wrap sequence of the crate doc for the wrap flags. Fed into a
//! new grid of the same size, it gives the same state: the rows of both
//! screens with their wrap flags, the cursor, the pen, the modes, the
//! scroll region, the tab stops, the saved cursors, the titles, and the
//! open escape sequence.
//!
//! The order of the steps matters. The saved states come first, because
//! each one needs a cursor move. The rows come next. The modes, the
//! region, the cursor, and the pen come last.

use crate::cell::{
    BLINK, BOLD, Cell, Color, DIM, Glyph, HIDDEN, ITALIC, OVERLINE, REVERSE, STRIKE, Style,
    UNDERLINE, UNDERLINE_CURLY, UNDERLINE_DASHED, UNDERLINE_DOTTED, UNDERLINE_DOUBLE,
};
use crate::decode::{OSC_MAX, OSC_PARAMS};
use crate::grid::Line;
use crate::replies::push_num;
use crate::screen::{
    AltSaved, Charset, CursorShape, MODE_APP_CURSOR, MODE_APP_KEYPAD, MODE_BLINKING,
    MODE_BLINKING_SET, MODE_CURSOR, MODE_FOCUS, MODE_INSERT, MODE_MOUSE_ANY, MODE_MOUSE_BUTTON,
    MODE_MOUSE_SGR, MODE_MOUSE_STANDARD, MODE_MOUSE_UTF8, MODE_NEW_LINE, MODE_ORIGIN, MODE_PASTE,
    MODE_SYNC, MODE_WRAP, Pen, SavedCursor, Screen, TITLE_STACK, dec_special, default_tabs, joins,
};
use crate::width;

/// The most bytes of one cell in a snapshot.
///
/// A cell gives its SGR sequence, a NUL that keeps two cells apart, and
/// its glyph. The longest SGR sequence sets every attribute and three
/// direct colors: 90 bytes. A glyph takes at most 32 bytes. A run of
/// default cells gives one cursor move of at most 9 bytes. That is less
/// than one cell of the run.
const CELL_BYTES: usize = 128;

/// The most bytes that one row adds. A cursor move takes at most 14
/// bytes, and the row number in a wrap sequence takes the rest.
const ROW_BYTES: usize = 32;

/// The most bytes of one tab stop: a cursor move and HTS.
const TAB_BYTES: usize = 16;

/// The most bytes of one OSC string, and of the open escape sequence.
///
/// The body of either holds at most [`OSC_MAX`] bytes and [`OSC_PARAMS`]
/// separators. The rest is the framing of the string.
const STRING_BYTES: usize = OSC_MAX + OSC_PARAMS + 16;

/// The most bytes of the steps of a fixed size.
///
/// These steps are the saved cursors, the alternate screen, and the
/// modes. The region, the cursor, the pen, and the final print follow.
const FIXED_BYTES: usize = 4096;

/// The largest snapshot of a pane of `cols` by `rows`, in bytes.
///
/// A snapshot draws the cells of both screens. The title stack, the
/// title, the working directory, and the open escape sequence add one
/// string each. The tab stops and the steps of a fixed size add the rest.
/// The arithmetic saturates, so the answer never wraps.
pub(crate) fn max_bytes(cols: u16, rows: u16) -> usize {
    let (cols, rows) = (usize::from(cols), usize::from(rows));
    let screen = cols
        .saturating_mul(rows)
        .saturating_mul(CELL_BYTES)
        .saturating_add(rows.saturating_mul(ROW_BYTES));
    screen
        .saturating_mul(2)
        .saturating_add(cols.saturating_mul(TAB_BYTES))
        .saturating_add((TITLE_STACK + 3).saturating_mul(STRING_BYTES))
        .saturating_add(FIXED_BYTES)
}

/// The most rows in one wrap sequence. The parser takes at most 32
/// parameters, so each sequence stays well under that limit.
const WRAP_ROWS: usize = 16;

/// Writes the SGR sequence that sets `style` from the default style.
fn write_sgr(out: &mut Vec<u8>, style: &Style) {
    out.extend_from_slice(b"\x1b[0");
    let codes: [(u16, &[u8]); 13] = [
        (BOLD, b";1"),
        (DIM, b";2"),
        (ITALIC, b";3"),
        (UNDERLINE, b";4"),
        (UNDERLINE_DOUBLE, b";4:2"),
        (UNDERLINE_CURLY, b";4:3"),
        (UNDERLINE_DOTTED, b";4:4"),
        (UNDERLINE_DASHED, b";4:5"),
        (BLINK, b";5"),
        (REVERSE, b";7"),
        (HIDDEN, b";8"),
        (STRIKE, b";9"),
        (OVERLINE, b";53"),
    ];
    for (bit, code) in codes {
        if style.attr & bit != 0 {
            out.extend_from_slice(code);
        }
    }
    write_color(out, style.fg, 30, 90, 38);
    write_color(out, style.bg, 40, 100, 48);
    write_color(out, style.us, 0, 0, 58);
    out.push(b'm');
}

/// Writes the SGR codes of one color. `basic` and `bright` are the first
/// codes of the eight-color forms, `extended` is 38, 48, or 58.
fn write_color(out: &mut Vec<u8>, color: Color, basic: usize, bright: usize, extended: usize) {
    let mut code = |n: usize| {
        out.push(b';');
        push_num(out, n);
    };
    match color {
        Color::Default => {}
        Color::Basic(n) if basic > 0 => code(basic + usize::from(n)),
        Color::Bright(n) if bright > 0 => code(bright + usize::from(n)),
        Color::Basic(n) | Color::Bright(n) | Color::Palette(n) => {
            code(extended);
            code(5);
            code(usize::from(n));
        }
        Color::Rgb(r, g, b) => {
            code(extended);
            code(2);
            code(usize::from(r));
            code(usize::from(g));
            code(usize::from(b));
        }
    }
}

/// The colored text of one history line: SGR changes and the glyphs.
///
/// The line starts in the default style and ends in it. A wide character
/// appears once.
pub(crate) fn history_line(line: &Line) -> Vec<u8> {
    colored_text(line, false)
}

/// The colored text of one history line for a load into a new grid.
///
/// The text is the text of [`history_line`]. A cell that would join the
/// cell before it gets a NUL first, as in a snapshot. The load then gives
/// the same cells.
pub(crate) fn history_export(line: &Line) -> Vec<u8> {
    colored_text(line, true)
}

/// The colored text of `line`. With `apart`, a NUL keeps two cells apart
/// that a print one after the other would join.
fn colored_text(line: &Line, apart: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut style = Style::default();
    let mut prev: Option<Cell> = None;
    for x in 0..line.len() {
        let cell = line.get(x);
        if cell.padding {
            continue;
        }
        if cell.style != style {
            write_sgr(&mut out, &cell.style);
            style = cell.style;
            prev = None;
        }
        if apart
            && let (Some(prev), Some(first)) = (prev, cell.glyph.first())
            && joins(&prev, first, width::width(first), true).is_some()
        {
            out.push(0);
        }
        out.extend_from_slice(cell.glyph.as_bytes());
        prev = Some(cell);
    }
    if style != Style::default() {
        out.extend_from_slice(b"\x1b[0m");
    }
    out
}

/// The output of the encoder and the state that the new grid will have.
struct Emitter {
    out: Vec<u8>,
    style: Style,
    g0: Charset,
    g1: Charset,
    shifted: bool,
    /// The last output was a printed character.
    printed: bool,
    /// The cell of the last print, when no other output came after it.
    prev: Option<Cell>,
}

impl Emitter {
    fn new() -> Emitter {
        Emitter {
            out: Vec::new(),
            style: Style::default(),
            g0: Charset::Ascii,
            g1: Charset::Ascii,
            shifted: false,
            printed: false,
            prev: None,
        }
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
        self.printed = false;
        self.prev = None;
    }

    fn num(&mut self, n: usize) {
        push_num(&mut self.out, n);
    }

    /// CUP to the 0-based column `x` and row `y`.
    fn cup(&mut self, x: usize, y: usize) {
        self.bytes(b"\x1b[");
        self.num(y + 1);
        self.out.push(b';');
        self.num(x + 1);
        self.out.push(b'H');
    }

    fn csi_count(&mut self, n: usize, final_byte: u8) {
        self.bytes(b"\x1b[");
        self.num(n);
        self.out.push(final_byte);
    }

    /// The private wrap sequence for the rows `rows`, counted from 1.
    fn wrap_rows(&mut self, rows: &[usize]) {
        self.bytes(b"\x1b[=");
        for (k, row) in rows.iter().enumerate() {
            if k > 0 {
                self.out.push(b';');
            }
            self.num(*row);
        }
        self.out.push(b'z');
    }

    /// DECSTBM with the 0-based rows `top` and `bottom`.
    fn region(&mut self, top: usize, bottom: usize) {
        self.bytes(b"\x1b[");
        self.num(top + 1);
        self.out.push(b';');
        self.num(bottom + 1);
        self.out.push(b'r');
    }

    fn private(&mut self, mode: usize, on: bool) {
        self.bytes(b"\x1b[?");
        self.num(mode);
        self.out.push(if on { b'h' } else { b'l' });
    }

    fn osc(&mut self, number: usize, text: &str) {
        self.bytes(b"\x1b]");
        self.num(number);
        self.out.push(b';');
        self.out.extend_from_slice(text.as_bytes());
        self.out.extend_from_slice(b"\x1b\\");
    }

    fn sgr(&mut self, style: &Style) {
        if *style == self.style {
            return;
        }
        write_sgr(&mut self.out, style);
        self.style = *style;
        self.printed = false;
        self.prev = None;
    }

    fn charsets(&mut self, g0: Charset, g1: Charset, shifted: bool) {
        let code = |set: Charset| match set {
            Charset::Ascii => b'B',
            Charset::DecSpecial => b'0',
        };
        if g0 != self.g0 {
            self.bytes(&[0x1b, b'(', code(g0)]);
            self.g0 = g0;
        }
        if g1 != self.g1 {
            self.bytes(&[0x1b, b')', code(g1)]);
            self.g1 = g1;
        }
        if shifted != self.shifted {
            self.bytes(if shifted { b"\x0e" } else { b"\x0f" });
            self.shifted = shifted;
        }
    }

    /// Prints a cell in its style.
    ///
    /// A cell that would join the cell of the print before it gets a NUL
    /// first. The NUL ends the print state, so the two cells stay apart.
    fn cell(&mut self, cell: &Cell) {
        self.sgr(&cell.style);
        if let (Some(prev), Some(first)) = (self.prev, cell.glyph.first())
            && joins(&prev, first, width::width(first), true).is_some()
        {
            self.bytes(b"\0");
        }
        self.text(cell.glyph.as_bytes());
        self.prev = Some(*cell);
    }

    fn text(&mut self, text: &[u8]) {
        self.out.extend_from_slice(text);
        self.printed = true;
    }
}

/// Where the final print starts.
#[derive(Clone, Copy)]
enum Start {
    /// At this column of the row of the print.
    At(usize),
    /// At the pending wrap after the cell, which prints again first.
    Pending,
}

/// The last print, done again as the last action of the snapshot. The new
/// grid then repeats with REP and joins characters as the old grid does.
struct FinalPrint {
    /// The column of the cell of the print.
    x: usize,
    /// The row of that cell.
    y: usize,
    /// The cell as the rows show it before the final print. `None` means
    /// the cell of the old grid.
    before: Option<Cell>,
    /// Where the final print starts.
    start: Start,
    /// The characters to print.
    text: String,
    /// In insert mode, the print moves the row by this count first. The
    /// rows are drawn with these cells taken out.
    shift: usize,
}

/// Translates `c` with the active character set of `pen`.
fn shown(pen: &Pen, c: char) -> char {
    let charset = if pen.shifted { pen.g1 } else { pen.g0 };
    match charset {
        Charset::DecSpecial => dec_special(c),
        Charset::Ascii => c,
    }
}

/// Returns the final print when it rebuilds the cell and the cursor
/// exactly.
///
/// After a print that took its own cell, the character prints again. After
/// a join, the cell prints again from its first zero-width character. The
/// rows show the cell without that tail, and the tail joins it at the
/// cursor. A cell with no such character prints again as a whole. Its
/// joins needed the print before them, so the cell has the pen style.
fn final_print(screen: &Screen) -> Option<FinalPrint> {
    let last = screen.last?;
    let pen = screen.pen;
    let (x, y) = (last.x, last.y);
    let cell = screen.clipped_cell(&screen.lines, x, y);
    if cell.padding {
        return None;
    }
    let chars: Vec<char> = cell.glyph.as_str().chars().collect();
    let tail_at = chars
        .iter()
        .skip(1)
        .position(|&c| width::width(c) == 0)
        .map(|i| i + 1);
    // The tail joins at the cursor after the cell. A join that widens the
    // cell moves the cursor after its second column. Else the first
    // character moves the cursor, but not past the last column without
    // the wrap mode.
    let width = usize::from(cell.width);
    let first = usize::from(width::width(*chars.first()?));
    let stop = screen.cols - usize::from(screen.modes & MODE_WRAP == 0);
    let lands = if tail_at.is_some() || width > first {
        x + width
    } else if x + first <= stop {
        x + first
    } else {
        stop
    };
    if (lands, y) != (screen.cx, screen.cy) {
        return None;
    }
    match (last.ch, tail_at) {
        (Some(ch), _) => {
            let shown = shown(&pen, ch);
            if cell.style != pen.style || chars != [shown] {
                return None;
            }
            Some(FinalPrint {
                x,
                y,
                before: None,
                start: Start::At(x),
                text: ch.to_string(),
                shift: usize::from(width::width(shown)),
            })
        }
        (None, None) => {
            let first = *chars.first()?;
            if cell.style != pen.style {
                return None;
            }
            Some(FinalPrint {
                x,
                y,
                before: None,
                start: Start::At(x),
                text: cell.glyph.as_str().to_owned(),
                shift: usize::from(width::width(first)),
            })
        }
        (None, Some(at)) => {
            let keep: String = chars[..at].iter().collect();
            let tail: String = chars[at..].iter().collect();
            let flag = at == 2 && chars[..2].iter().all(|&c| width::is_regional(c));
            let keep_width = if flag { 2 } else { first };
            let before = Cell {
                glyph: Glyph::from_bytes(keep.as_bytes()),
                width: u8::try_from(keep_width).ok()?,
                style: cell.style,
                padding: false,
            };
            let after = x + keep_width;
            let start = if after < screen.cols {
                Start::At(after)
            } else {
                Start::Pending
            };
            Some(FinalPrint {
                x,
                y,
                before: Some(before),
                start,
                text: tail,
                shift: 0,
            })
        }
    }
}

/// The visible cells of row `y`, cut at the right margin.
fn row_cells(screen: &Screen, lines: &[Line], y: usize) -> Vec<Cell> {
    (0..screen.cols)
        .map(|x| screen.clipped_cell(lines, x, y))
        .collect()
}

/// Makes every padding cell that no wide character covers an empty cell.
/// The drawing moves over each such cell like over any empty cell.
fn drop_loose_padding(cells: &mut [Cell]) {
    let mut x = 0;
    while let Some(cell) = cells.get_mut(x) {
        if cell.padding {
            *cell = Cell::DEFAULT;
            x += 1;
        } else {
            x += usize::from(cell.width).max(1);
        }
    }
}

/// Draws the rows of one screen. `plan` is the final print on these rows:
/// its cell shows as it was before that print.
fn draw(em: &mut Emitter, screen: &Screen, lines: &[Line], plan: Option<&FinalPrint>) {
    let (cols, rows) = (screen.cols, screen.rows);
    let insert = screen.modes & MODE_INSERT != 0;
    let cells_of = |y: usize| {
        let mut cells = row_cells(screen, lines, y);
        if let Some(plan) = plan.filter(|p| p.y == y) {
            if let (Some(before), Some(cell)) = (plan.before, cells.get_mut(plan.x)) {
                *cell = before;
            }
            if insert && plan.shift > 0 {
                let end = (plan.x + plan.shift).min(cells.len());
                cells.drain(plan.x.min(end)..end);
                cells.resize(cols, Cell::DEFAULT);
            }
        }
        drop_loose_padding(&mut cells);
        cells
    };
    let mut wrapped = Vec::new();
    for y in 0..rows {
        if lines.get(y).is_some_and(|l| l.wrapped) {
            wrapped.push(y + 1);
        }
        let cells = cells_of(y);
        let end = cells
            .iter()
            .rposition(|c| !c.is_default())
            .map_or(0, |i| i + 1);
        let Some(mut x) = cells[..end].iter().position(|c| !c.is_default()) else {
            continue;
        };
        em.cup(x, y);
        while x < end {
            let Some(cell) = cells.get(x) else {
                break;
            };
            if cell.is_default() {
                let next = cells[x..end]
                    .iter()
                    .position(|c| !c.is_default())
                    .map_or(end, |k| x + k);
                em.csi_count(next - x, b'C');
                x = next;
                continue;
            }
            em.cell(cell);
            x += usize::from(cell.width).max(1);
        }
    }
    // The wrap flags go in the private wrap sequence, some rows at a time.
    for group in wrapped.chunks(WRAP_ROWS) {
        em.wrap_rows(group);
    }
}

/// Moves the cursor of the new grid to (`x`, `y`) after the region and
/// the origin mode are set.
fn place(em: &mut Emitter, screen: &Screen, x: usize, y: usize) {
    if screen.modes & MODE_ORIGIN == 0 {
        em.cup(x, y);
        return;
    }
    let (top, bottom) = (screen.top, screen.bottom);
    if (top..=bottom).contains(&y) {
        em.cup(x, y - top);
    } else if y < top {
        // DECSTBM puts the cursor in the top left corner of the screen.
        // From there, CUD and CUF reach a row above the region.
        em.region(top, bottom);
        if y > 0 {
            em.csi_count(y, b'B');
        }
        if x > 0 {
            em.csi_count(x, b'C');
        }
    } else {
        // The screen keeps the cursor above the region bottom in origin
        // mode, so this case does not occur. The bottom row is the nearest.
        em.cup(x, bottom - top);
    }
}

/// Sets the DECSC state of the new grid.
fn saved_cursor(em: &mut Emitter, screen: &Screen) {
    let saved = screen.saved;
    if saved == SavedCursor::default() {
        return;
    }
    if saved.origin {
        // The region is the whole screen here, so the rows count from 0.
        em.private(6, true);
    }
    em.cup(saved.x, saved.y);
    em.sgr(&saved.pen.style);
    em.charsets(saved.pen.g0, saved.pen.g1, saved.pen.shifted);
    em.bytes(b"\x1b7");
    if saved.origin {
        em.private(6, false);
    }
    em.charsets(Charset::Ascii, Charset::Ascii, false);
    em.sgr(&Style::default());
}

/// Sets the state of private mode 1049 while the alternate screen is off.
/// A switch to the alternate screen and back saves it.
fn alt_saved_off(em: &mut Emitter, screen: &Screen) {
    let alt = screen.alt_saved;
    if alt == AltSaved::default() {
        return;
    }
    match alt.cursor {
        Some((x, y)) => {
            em.cup(x, y);
            em.sgr(&alt.style);
            em.private(1049, true);
        }
        None => {
            em.sgr(&alt.style);
            em.private(47, true);
        }
    }
    em.private(47, false);
    em.sgr(&Style::default());
}

/// Switches the new grid to the alternate screen with the saved state of
/// the old grid.
fn enter_alternate(em: &mut Emitter, screen: &Screen) {
    let alt = screen.alt_saved;
    match alt.cursor {
        Some((x, y)) => {
            em.cup(x, y);
            em.sgr(&alt.style);
            em.private(1049, true);
        }
        None => {
            em.sgr(&alt.style);
            em.private(1047, true);
        }
    }
    em.sgr(&Style::default());
}

/// Sets the titles and the working directory.
fn titles(em: &mut Emitter, screen: &Screen) {
    for title in &screen.titles {
        em.osc(2, title);
        em.bytes(b"\x1b[22;0t");
    }
    if !screen.title.is_empty() || !screen.titles.is_empty() {
        em.osc(2, &screen.title);
    }
    if !screen.path.is_empty() {
        em.osc(7, &screen.path);
    }
}

/// Sets the tab stops when they differ from the default.
fn tabs(em: &mut Emitter, screen: &Screen) {
    if screen.tabs == default_tabs(screen.cols) {
        return;
    }
    em.bytes(b"\x1b[3g");
    for (x, _) in screen.tabs.iter().enumerate().filter(|(_, stop)| **stop) {
        em.cup(x, 0);
        em.bytes(b"\x1bH");
    }
}

/// Sets the modes that do not change the drawing.
fn modes(em: &mut Emitter, screen: &Screen) {
    let m = screen.modes;
    let flags: [(u32, usize); 9] = [
        (MODE_APP_CURSOR, 1),
        (MODE_MOUSE_STANDARD, 1000),
        (MODE_MOUSE_BUTTON, 1002),
        (MODE_MOUSE_ANY, 1003),
        (MODE_FOCUS, 1004),
        (MODE_MOUSE_UTF8, 1005),
        (MODE_MOUSE_SGR, 1006),
        (MODE_PASTE, 2004),
        (MODE_SYNC, 2026),
    ];
    for (bit, mode) in flags {
        if m & bit != 0 {
            em.private(mode, true);
        }
    }
    if m & MODE_APP_KEYPAD != 0 {
        em.bytes(b"\x1b=");
    }
    if m & MODE_NEW_LINE != 0 {
        em.bytes(b"\x1b[20h");
    }
    let blinking = m & MODE_BLINKING != 0;
    let blink_set = m & MODE_BLINKING_SET != 0;
    let code = match screen.shape {
        CursorShape::Default => None,
        CursorShape::Block => Some(1),
        CursorShape::Underline => Some(3),
        CursorShape::Bar => Some(5),
    };
    match code {
        Some(code) => {
            em.bytes(b"\x1b[");
            em.num(code + usize::from(!blinking));
            em.out.extend_from_slice(b" q");
        }
        None if blinking && !blink_set => {
            // DECSCUSR 1 sets the blink; DECSCUSR 0 keeps it and resets the
            // shape.
            em.bytes(b"\x1b[1 q\x1b[0 q");
        }
        None => {}
    }
    if blink_set {
        em.private(12, blinking);
    }
    if m & MODE_CURSOR == 0 {
        em.private(25, false);
    }
}

/// Sets the region, the origin mode, the cursor, the pen, and the modes
/// that change a print. The last print makes REP work in the new grid.
fn finish(em: &mut Emitter, screen: &Screen, last: Option<FinalPrint>) {
    let (cols, rows) = (screen.cols, screen.rows);
    if (screen.top, screen.bottom) != (0, rows - 1) {
        em.region(screen.top, screen.bottom);
    }
    if screen.modes & MODE_ORIGIN != 0 {
        em.private(6, true);
    }
    let pen = screen.pen;
    let print_modes = |em: &mut Emitter| {
        em.charsets(pen.g0, pen.g1, pen.shifted);
        em.sgr(&pen.style);
        if screen.modes & MODE_WRAP == 0 {
            em.private(7, false);
        }
        if screen.modes & MODE_INSERT != 0 {
            em.bytes(b"\x1b[4h");
        }
    };
    if let Some(plan) = last {
        match plan.start {
            Start::At(x) => {
                place(em, screen, x, plan.y);
                print_modes(em);
            }
            Start::Pending => {
                if let Some(before) = plan.before {
                    place(em, screen, plan.x, plan.y);
                    em.cell(&before);
                }
                print_modes(em);
            }
        }
        em.text(plan.text.as_bytes());
        return;
    }
    let (cx, cy) = (screen.cx, screen.cy);
    if cx >= cols {
        // A pending wrap: print the last cell of the row again.
        let last = screen.clipped_cell(&screen.lines, cols - 1, cy);
        let head = if last.padding && cols >= 2 {
            cols - 2
        } else {
            cols - 1
        };
        let cell = screen.clipped_cell(&screen.lines, head, cy);
        place(em, screen, head, cy);
        em.cell(&cell);
    } else {
        place(em, screen, cx, cy);
    }
    print_modes(em);
    if em.printed {
        // NUL ends the repeat state of the print above.
        em.bytes(b"\0");
    }
}

/// Encodes the state of `screen`; `tail` is the open escape sequence.
pub(crate) fn encode(screen: &Screen, tail: &[u8]) -> Vec<u8> {
    let mut em = Emitter::new();
    titles(&mut em, screen);
    tabs(&mut em, screen);
    saved_cursor(&mut em, screen);
    let last = final_print(screen);
    match &screen.saved_primary {
        Some(primary) => {
            draw(&mut em, screen, primary, None);
            enter_alternate(&mut em, screen);
            draw(&mut em, screen, &screen.lines, last.as_ref());
        }
        None => {
            alt_saved_off(&mut em, screen);
            draw(&mut em, screen, &screen.lines, last.as_ref());
        }
    }
    modes(&mut em, screen);
    finish(&mut em, screen, last);
    em.out.extend_from_slice(tail);
    em.out
}
