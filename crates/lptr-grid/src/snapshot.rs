//! The snapshot encoder and the colored text of history lines.
//!
//! A snapshot is a byte sequence of standard escape sequences. Fed into a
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
use crate::grid::Line;
use crate::replies::push_num;
use crate::screen::{
    AltSaved, Charset, CursorShape, MODE_APP_CURSOR, MODE_APP_KEYPAD, MODE_BLINKING,
    MODE_BLINKING_SET, MODE_CURSOR, MODE_FOCUS, MODE_INSERT, MODE_MOUSE_ANY, MODE_MOUSE_BUTTON,
    MODE_MOUSE_SGR, MODE_MOUSE_STANDARD, MODE_MOUSE_UTF8, MODE_ORIGIN, MODE_PASTE, MODE_SYNC,
    MODE_WRAP, SavedCursor, Screen, dec_special, default_tabs,
};
use crate::width;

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
    let mut out = Vec::new();
    let mut style = Style::default();
    for x in 0..line.len() {
        let cell = line.get(x);
        if cell.padding {
            continue;
        }
        if cell.style != style {
            write_sgr(&mut out, &cell.style);
            style = cell.style;
        }
        out.extend_from_slice(cell.glyph.as_bytes());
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
        }
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
        self.printed = false;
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
    fn cell(&mut self, cell: &Cell) {
        self.sgr(&cell.style);
        self.text(cell.glyph.as_bytes());
    }

    fn text(&mut self, text: &[u8]) {
        self.out.extend_from_slice(text);
        self.printed = true;
    }
}

/// The plan to print the last character again at the end. The new grid
/// can then repeat it with REP, as the old grid can.
#[derive(Clone, Copy)]
struct RepPlan {
    ch: char,
    x: usize,
    y: usize,
    width: usize,
}

/// Returns the plan when a new print can repeat the last print exactly.
/// The cell must hold the character in the pen style. A print there must
/// land on the cursor.
fn rep_plan(screen: &Screen) -> Option<RepPlan> {
    let last = screen.last?;
    let pen = screen.pen;
    let charset = if pen.shifted { pen.g1 } else { pen.g0 };
    let shown = match charset {
        Charset::DecSpecial => dec_special(last.ch),
        Charset::Ascii => last.ch,
    };
    let width = usize::from(width::width(shown));
    let cell = screen.clipped_cell(&screen.lines, last.x, last.y);
    let expected = Cell {
        glyph: Glyph::from_char(shown),
        width: u8::try_from(width).ok()?,
        style: pen.style,
        padding: false,
    };
    if cell != expected || width == 0 {
        return None;
    }
    let stop = screen.cols - usize::from(screen.modes & MODE_WRAP == 0);
    let lands = if last.x + width <= stop {
        last.x + width
    } else {
        stop
    };
    if (lands, last.y) != (screen.cx, screen.cy) {
        return None;
    }
    Some(RepPlan {
        ch: last.ch,
        x: last.x,
        y: last.y,
        width,
    })
}

/// The visible cells of row `y`, cut at the right margin.
fn row_cells(screen: &Screen, lines: &[Line], y: usize) -> Vec<Cell> {
    (0..screen.cols)
        .map(|x| screen.clipped_cell(lines, x, y))
        .collect()
}

/// Draws the rows of one screen. `shift` removes the cells of a print that
/// the final print in insert mode puts back.
fn draw(em: &mut Emitter, screen: &Screen, lines: &[Line], shift: Option<RepPlan>) {
    let (cols, rows) = (screen.cols, screen.rows);
    let cells_of = |y: usize| {
        let mut cells = row_cells(screen, lines, y);
        if let Some(plan) = shift.filter(|p| p.y == y) {
            let end = (plan.x + plan.width).min(cells.len());
            cells.drain(plan.x.min(end)..end);
            cells.resize(cols, Cell::DEFAULT);
        }
        cells
    };
    // The cursor waits at the pending wrap of the row above.
    let mut chained = false;
    for y in 0..rows {
        let cells = cells_of(y);
        let wrapped = lines.get(y).is_some_and(|l| l.wrapped);
        // A wrapped row is drawn to its end. The first print of the next
        // row then wraps, and the wrap sets the flag again.
        let chain_next = wrapped && y + 1 < rows;
        let content = cells
            .iter()
            .rposition(|c| !c.is_default())
            .map_or(0, |i| i + 1);
        let mut end = if chain_next { cols } else { content };
        let mut x = 0;
        if chained {
            end = end.max(1);
        } else {
            if end == 0 {
                continue;
            }
            if !chain_next {
                x = cells.iter().position(|c| !c.is_default()).unwrap_or(0);
            }
            em.cup(x, y);
        }
        while x < end {
            let Some(cell) = cells.get(x) else {
                break;
            };
            let must_print = chain_next || (chained && x == 0);
            if cell.padding {
                x += 1;
                continue;
            }
            if cell.is_default() && !must_print {
                let next = cells[x..end]
                    .iter()
                    .position(|c| !c.is_default())
                    .map_or(end, |k| x + k);
                if next < end {
                    em.csi_count(next - x, b'C');
                }
                x = next;
                continue;
            }
            em.cell(cell);
            x += usize::from(cell.width).max(1);
        }
        chained = chain_next;
    }
    // The wrap flag of the bottom row needs a print past its end. A scroll
    // region above the row keeps that print from a scroll.
    let bottom = rows - 1;
    if rows >= 3 && lines.get(bottom).is_some_and(|l| l.wrapped) {
        let cells = cells_of(bottom);
        em.region(0, bottom - 1);
        em.cup(0, bottom);
        let mut x = 0;
        while let Some(cell) = cells.get(x) {
            if !cell.padding {
                em.cell(cell);
            }
            x += usize::from(cell.width).max(1);
        }
        if let Some(first) = cells.first() {
            em.cell(first);
        }
        em.region(0, bottom);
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
        // In origin mode no move reaches a row below the region. The
        // cursor goes to the bottom row of the region.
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
fn finish(em: &mut Emitter, screen: &Screen, rep: Option<RepPlan>) {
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
    if let Some(plan) = rep {
        place(em, screen, plan.x, plan.y);
        print_modes(em);
        let mut buf = [0; 4];
        em.text(plan.ch.encode_utf8(&mut buf).as_bytes());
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
    let rep = rep_plan(screen);
    let shift = rep.filter(|_| screen.modes & MODE_INSERT != 0);
    match &screen.saved_primary {
        Some(primary) => {
            draw(&mut em, screen, primary, None);
            enter_alternate(&mut em, screen);
            draw(&mut em, screen, &screen.lines, shift);
        }
        None => {
            alt_saved_off(&mut em, screen);
            draw(&mut em, screen, &screen.lines, shift);
        }
    }
    modes(&mut em, screen);
    finish(&mut em, screen, rep);
    em.out.extend_from_slice(tail);
    em.out
}
