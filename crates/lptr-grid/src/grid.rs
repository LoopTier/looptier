//! The stored form of the grid: compact cells, extended cells, lines, and
//! the scrollback history.
//!
//! The encoding follows the tmux grid. A compact cell takes five bytes: one
//! ASCII character, eight attribute bits, and a palette index for each
//! color. Any other cell sets a flag in its compact entry and keeps its
//! data in an extended cell of the same line. Plain ASCII text with 16 or
//! 256 colors thus costs five bytes per cell.

use std::collections::VecDeque;
use std::mem::size_of;

use crate::cell::{Cell, Color, Glyph, MAX_GLYPH, Style};

/// The compact entry points to an extended cell.
const F_EXTENDED: u8 = 0x01;
/// The cell is the second column of a wide character.
const F_PADDING: u8 = 0x02;
/// The text color byte is a palette index.
const F_FG256: u8 = 0x04;
/// The background color byte is a palette index.
const F_BG256: u8 = 0x08;

/// The bit of an extended text that marks a cluster of several characters.
const CLUSTER: u32 = 1 << 31;
/// The largest offset into the cluster bytes of one line.
const CLUSTER_OFFSET_MAX: usize = (1 << 24) - 1;

/// A compact cell: `[character, attributes, text color, background]` and
/// the flags. An extended cell keeps its index in the four data bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Compact {
    data: [u8; 4],
    flags: u8,
}

impl Compact {
    /// An empty cell in the default style.
    const DEFAULT: Compact = Compact {
        data: [b' ', 0, 8, 8],
        flags: 0,
    };

    /// The second column of a wide character.
    const PADDING: Compact = Compact {
        data: [b' ', 0, 8, 8],
        flags: F_PADDING,
    };

    fn extended(index: usize) -> Compact {
        Compact {
            data: u32::try_from(index).unwrap_or(u32::MAX).to_le_bytes(),
            flags: F_EXTENDED,
        }
    }

    fn index(self) -> Option<usize> {
        if self.flags & F_EXTENDED == 0 {
            return None;
        }
        usize::try_from(u32::from_le_bytes(self.data)).ok()
    }

    fn is_padding(self) -> bool {
        self.flags & F_PADDING != 0
    }
}

/// An extended cell. The text holds one Unicode scalar value, or a
/// cluster reference with the `CLUSTER` bit. Bits 24 to 29 of a reference
/// hold the length. Bits 0 to 23 hold the offset into the cluster bytes
/// of the line.
///
/// `repr(C)` keeps the field order, so the layout is stable. The fields
/// are four `u32` words, one `u16`, and one `u8`: 20 bytes with the padding.
#[derive(Clone, Copy)]
#[repr(C)]
struct Extended {
    text: u32,
    fg: u32,
    bg: u32,
    us: u32,
    attr: u16,
    width: u8,
}

/// The bytes of one compact cell.
pub(crate) const COMPACT_BYTES: usize = size_of::<Compact>();
/// The bytes of one extended cell.
pub(crate) const EXTENDED_BYTES: usize = size_of::<Extended>();
/// The bytes of a line without its cells.
pub(crate) const LINE_BYTES: usize = size_of::<Line>();

/// The most bytes that one visible line of `cols` cells can take.
///
/// A line keeps at most one extended cell and one cluster per cell. The
/// bound thus holds for every visible line.
pub(crate) fn line_bound(cols: usize) -> usize {
    LINE_BYTES + cols * (COMPACT_BYTES + EXTENDED_BYTES + MAX_GLYPH) + MAX_GLYPH
}

fn color_byte(color: Color) -> Option<(u8, bool)> {
    match color {
        Color::Default => Some((8, false)),
        Color::Basic(n) => Some((n, false)),
        Color::Bright(n) => Some((90 + n, false)),
        Color::Palette(n) => Some((n, true)),
        Color::Rgb(..) => None,
    }
}

fn byte_color(byte: u8, palette: bool) -> Color {
    match (palette, byte) {
        (true, n) => Color::Palette(n),
        (false, n @ 0..=7) => Color::Basic(n),
        (false, n @ 90..=97) => Color::Bright(n - 90),
        (false, _) => Color::Default,
    }
}

fn color_word(color: Color) -> u32 {
    match color {
        Color::Default => 8,
        Color::Basic(n) => u32::from(n),
        Color::Bright(n) => 90 + u32::from(n),
        Color::Palette(n) => 0x0100_0000 | u32::from(n),
        Color::Rgb(r, g, b) => 0x0200_0000 | u32::from(r) << 16 | u32::from(g) << 8 | u32::from(b),
    }
}

fn word_color(word: u32) -> Color {
    let low = |shift: u32| u8::try_from((word >> shift) & 0xff).unwrap_or(0);
    match word >> 24 {
        1 => Color::Palette(low(0)),
        2 => Color::Rgb(low(16), low(8), low(0)),
        _ => match word {
            0..=7 => Color::Basic(low(0)),
            90..=97 => Color::Bright(low(0) - 90),
            _ => Color::Default,
        },
    }
}

/// The compact form of `cell`, when the cell has one.
fn compact_of(cell: &Cell) -> Option<Compact> {
    if cell.padding {
        return Some(Compact::PADDING);
    }
    let ch = cell.glyph.ascii()?;
    let attr = u8::try_from(cell.style.attr).ok()?;
    if cell.width != 1 || cell.style.us != Color::Default {
        return None;
    }
    let (fg, fg256) = color_byte(cell.style.fg)?;
    let (bg, bg256) = color_byte(cell.style.bg)?;
    let mut flags = 0;
    if fg256 {
        flags |= F_FG256;
    }
    if bg256 {
        flags |= F_BG256;
    }
    Some(Compact {
        data: [ch, attr, fg, bg],
        flags,
    })
}

/// One row of cells with its wrap flag.
///
/// Cells past the end of the vector read as empty default cells. A width
/// change keeps every cell, so a line can hold cells past the width of
/// the screen.
#[derive(Clone, Default)]
pub(crate) struct Line {
    cells: Vec<Compact>,
    extended: Vec<Extended>,
    clusters: Vec<u8>,
    /// The text of this line runs on in the next line. An automatic wrap
    /// at the right margin ended the line.
    pub(crate) wrapped: bool,
}

impl Line {
    /// An empty line.
    pub(crate) fn new() -> Line {
        Line::default()
    }

    /// An empty line that an erase with the background `bg` wrote.
    pub(crate) fn blank(cols: usize, bg: Color) -> Line {
        let mut line = Line::new();
        if bg != Color::Default {
            line.clear(0, cols, bg);
        }
        line
    }

    /// The number of stored cells.
    pub(crate) fn len(&self) -> usize {
        self.cells.len()
    }

    /// Reads the cell at `x`.
    pub(crate) fn get(&self, x: usize) -> Cell {
        let Some(&compact) = self.cells.get(x) else {
            return Cell::DEFAULT;
        };
        if compact.is_padding() {
            return Cell::PADDING;
        }
        let Some(index) = compact.index() else {
            let [ch, attr, fg, bg] = compact.data;
            return Cell {
                glyph: Glyph::from_char(char::from(ch)),
                width: 1,
                style: Style {
                    attr: u16::from(attr),
                    fg: byte_color(fg, compact.flags & F_FG256 != 0),
                    bg: byte_color(bg, compact.flags & F_BG256 != 0),
                    us: Color::Default,
                },
                padding: false,
            };
        };
        let Some(ext) = self.extended.get(index) else {
            return Cell::DEFAULT;
        };
        Cell {
            glyph: self.text_glyph(ext.text),
            width: ext.width,
            style: Style {
                attr: ext.attr,
                fg: word_color(ext.fg),
                bg: word_color(ext.bg),
                us: word_color(ext.us),
            },
            padding: false,
        }
    }

    fn text_glyph(&self, text: u32) -> Glyph {
        if text & CLUSTER == 0 {
            return char::from_u32(text).map_or(Glyph::SPACE, Glyph::from_char);
        }
        let len = usize::try_from((text >> 24) & 0x3f).unwrap_or(0);
        let start = usize::try_from(text & 0x00ff_ffff).unwrap_or(0);
        match self.clusters.get(start..start + len) {
            Some(bytes) => Glyph::from_bytes(bytes),
            None => Glyph::SPACE,
        }
    }

    /// Tells if the cell at `x` is the second column of a wide character.
    pub(crate) fn is_padding(&self, x: usize) -> bool {
        self.cells.get(x).is_some_and(|c| c.is_padding())
    }

    /// The width of the cell at `x`: 0 for a padding cell.
    pub(crate) fn width_at(&self, x: usize) -> u8 {
        match self.cells.get(x) {
            None => 1,
            Some(c) if c.is_padding() => 0,
            Some(c) => match c.index() {
                None => 1,
                Some(i) => self.extended.get(i).map_or(1, |e| e.width),
            },
        }
    }

    /// Writes `cell` at `x`.
    pub(crate) fn set(&mut self, x: usize, cell: &Cell) {
        if self.cells.len() <= x {
            if cell.is_default() {
                return;
            }
            self.cells.resize(x + 1, Compact::DEFAULT);
        }
        if let Some(compact) = compact_of(cell) {
            self.cells[x] = compact;
            return;
        }
        // The cell points to its slot before a compaction can run, so the
        // compaction keeps the slot.
        match self.cells[x].index() {
            Some(i) if i < self.extended.len() => {
                // Drop the reference to an old cluster of this cell.
                self.extended[i].text = u32::from(' ');
            }
            _ => {
                let slot = self.new_slot();
                self.cells[x] = Compact::extended(slot);
            }
        }
        let text = self.store_text(&cell.glyph);
        // A compaction in `store_text` renumbers the slots.
        let Some(slot) = self.cells[x].index() else {
            return;
        };
        if let Some(entry) = self.extended.get_mut(slot) {
            *entry = Extended {
                text,
                fg: color_word(cell.style.fg),
                bg: color_word(cell.style.bg),
                us: color_word(cell.style.us),
                attr: cell.style.attr,
                width: cell.width,
            };
        }
    }

    /// Writes the second column of a wide character at `x`.
    pub(crate) fn set_padding(&mut self, x: usize) {
        self.set(x, &Cell::PADDING);
    }

    /// Makes the cell at `x` an empty default cell.
    pub(crate) fn set_default(&mut self, x: usize) {
        if let Some(c) = self.cells.get_mut(x) {
            *c = Compact::DEFAULT;
        }
    }

    /// Stores the text of a glyph. A cluster goes into the cluster bytes.
    fn store_text(&mut self, glyph: &Glyph) -> u32 {
        if let Some(c) = glyph.single() {
            return u32::from(c);
        }
        let bytes = glyph.as_bytes();
        if self.clusters.len() + bytes.len() > self.cells.len() * MAX_GLYPH
            || self.clusters.len() + bytes.len() > CLUSTER_OFFSET_MAX
        {
            self.compact();
        }
        let start = self.clusters.len();
        if start + bytes.len() > CLUSTER_OFFSET_MAX {
            return u32::from(char::REPLACEMENT_CHARACTER);
        }
        self.clusters.extend_from_slice(bytes);
        let len = u32::try_from(bytes.len()).unwrap_or(0);
        let offset = u32::try_from(start).unwrap_or(0);
        CLUSTER | len << 24 | offset
    }

    /// Takes a new extended slot. A full slot list is compacted first.
    fn new_slot(&mut self) -> usize {
        if self.extended.len() >= self.cells.len() {
            self.compact();
        }
        self.extended.push(Extended {
            text: u32::from(' '),
            fg: 8,
            bg: 8,
            us: 8,
            attr: 0,
            width: 1,
        });
        self.extended.len() - 1
    }

    /// Drops the extended cells and the cluster bytes that no cell uses.
    fn compact(&mut self) {
        let mut extended = Vec::new();
        let mut clusters = Vec::new();
        for compact in &mut self.cells {
            let Some(index) = compact.index() else {
                continue;
            };
            let Some(mut ext) = self.extended.get(index).copied() else {
                *compact = Compact::DEFAULT;
                continue;
            };
            if ext.text & CLUSTER != 0 {
                let len = usize::try_from((ext.text >> 24) & 0x3f).unwrap_or(0);
                let start = usize::try_from(ext.text & 0x00ff_ffff).unwrap_or(0);
                let offset = u32::try_from(clusters.len()).unwrap_or(0);
                match self.clusters.get(start..start + len) {
                    Some(bytes) => clusters.extend_from_slice(bytes),
                    None => {
                        *compact = Compact::DEFAULT;
                        continue;
                    }
                }
                ext.text = CLUSTER | (ext.text & 0x3f00_0000) | offset;
            }
            *compact = Compact::extended(extended.len());
            extended.push(ext);
        }
        self.extended = extended;
        self.clusters = clusters;
    }

    /// Erases `n` cells from `x` with the background `bg`.
    ///
    /// With the default background, the erase does not add cells past the
    /// end of the line.
    pub(crate) fn clear(&mut self, x: usize, n: usize, bg: Color) {
        let end = x.saturating_add(n);
        if bg == Color::Default {
            if x >= self.cells.len() {
                return;
            }
            if end >= self.cells.len() {
                self.cells.truncate(x);
                return;
            }
            for i in x..end {
                self.set_default(i);
            }
            return;
        }
        let blank = Cell::blank(bg);
        for i in x..end {
            self.set(i, &blank);
        }
    }

    /// Moves the cells of `[x, end - n)` right by `n` and erases the `n`
    /// cells from `x`. The cells past `end` do not change.
    pub(crate) fn shift_right(&mut self, x: usize, n: usize, end: usize, bg: Color) {
        if n == 0 || x >= end {
            return;
        }
        let n = n.min(end - x);
        let moved: Vec<Cell> = (x..end - n).map(|i| self.get(i)).collect();
        for (k, cell) in moved.iter().enumerate() {
            self.put(x + n + k, cell);
        }
        self.erase_cells(x, x + n, bg);
    }

    /// Moves the cells of `[x + n, end)` left by `n` and erases the last
    /// `n` cells before `end`. The cells past `end` do not change.
    pub(crate) fn shift_left(&mut self, x: usize, n: usize, end: usize, bg: Color) {
        if n == 0 || x >= end {
            return;
        }
        let n = n.min(end - x);
        let moved: Vec<Cell> = (x + n..end).map(|i| self.get(i)).collect();
        for (k, cell) in moved.iter().enumerate() {
            self.put(x + k, cell);
        }
        self.erase_cells(end - n, end, bg);
    }

    /// Writes `cell` at `x`, but adds no default cell past the end.
    fn put(&mut self, x: usize, cell: &Cell) {
        if x >= self.cells.len() && cell.is_default() {
            return;
        }
        if cell.is_default() {
            self.set_default(x);
        } else {
            self.set(x, cell);
        }
    }

    /// Erases the cells of `[from, to)` and never truncates the line.
    fn erase_cells(&mut self, from: usize, to: usize, bg: Color) {
        let blank = Cell::blank(bg);
        for i in from..to {
            self.put(i, &blank);
        }
    }

    /// Erases the halves of wide characters that lost their other half.
    ///
    /// A wide character keeps its padding cells right after it. An erase or
    /// a move of cells can cut a character from its padding. The part that
    /// stays then becomes an empty cell.
    pub(crate) fn repair_wide(&mut self) {
        let len = self.cells.len();
        let mut x = 0;
        while x < len {
            if self.is_padding(x) {
                self.set_default(x);
                x += 1;
                continue;
            }
            let w = usize::from(self.width_at(x));
            if w < 2 {
                x += 1;
                continue;
            }
            let whole = (1..w).all(|k| self.is_padding(x + k));
            if whole {
                x += w;
                continue;
            }
            self.set_default(x);
            x += 1;
        }
    }

    /// Tells if every cell is empty and in the default style.
    pub(crate) fn is_blank(&self) -> bool {
        self.cells.iter().all(|&c| c == Compact::DEFAULT)
    }

    /// Prepares the line for the history: drops the trailing default
    /// cells, the unused extended cells, and the spare capacity.
    pub(crate) fn prepare_for_history(&mut self) {
        let keep = self
            .cells
            .iter()
            .rposition(|&c| c != Compact::DEFAULT)
            .map_or(0, |i| i + 1);
        self.cells.truncate(keep);
        self.compact();
        self.cells.shrink_to_fit();
        self.extended.shrink_to_fit();
        self.clusters.shrink_to_fit();
    }

    /// The bytes of the line in the cell encoding.
    pub(crate) fn encoded_bytes(&self) -> usize {
        LINE_BYTES
            + self.cells.len() * COMPACT_BYTES
            + self.extended.len() * EXTENDED_BYTES
            + self.clusters.len()
    }
}

/// The scrollback: the lines that left the top of the screen.
///
/// Two caps bound it: a line count and a byte budget. At either cap the
/// history drops its oldest ten percent, as tmux does.
pub(crate) struct History {
    lines: VecDeque<Line>,
    limit: usize,
    budget: usize,
    bytes: usize,
    /// The number of the newest lines that came from scrolling. A taller
    /// screen takes lines back from the history only up to this count.
    pub(crate) scrolled: usize,
}

impl History {
    /// A history of at most `limit` lines and `budget` bytes.
    pub(crate) fn new(limit: usize, budget: usize) -> History {
        History {
            lines: VecDeque::new(),
            limit,
            budget,
            bytes: 0,
            scrolled: 0,
        }
    }

    /// Tells if the history keeps lines. A line cap of zero turns it off.
    pub(crate) fn enabled(&self) -> bool {
        self.limit > 0
    }

    /// The number of lines.
    pub(crate) fn len(&self) -> usize {
        self.lines.len()
    }

    /// The bytes of all lines in the cell encoding.
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// The line at `index`; index 0 is the oldest line.
    pub(crate) fn get(&self, index: usize) -> Option<&Line> {
        self.lines.get(index)
    }

    /// Adds a line as the newest line.
    pub(crate) fn push(&mut self, mut line: Line) {
        if self.limit == 0 {
            return;
        }
        line.prepare_for_history();
        let bytes = line.encoded_bytes();
        if bytes > self.budget {
            return;
        }
        if self.lines.len() >= self.limit {
            self.drop_oldest((self.limit / 10).max(1));
        }
        while self.bytes + bytes > self.budget && !self.lines.is_empty() {
            self.drop_oldest((self.lines.len() / 10).max(1));
        }
        self.bytes += bytes;
        self.lines.push_back(line);
    }

    /// Adds `n` to the count of lines that came from scrolling.
    pub(crate) fn note_scrolled(&mut self, n: usize) {
        self.scrolled = (self.scrolled + n).min(self.lines.len());
    }

    /// Takes the newest line back out of the history. The caller keeps
    /// the count of scrolled lines.
    pub(crate) fn pop_newest(&mut self) -> Option<Line> {
        let line = self.lines.pop_back()?;
        self.bytes = self.bytes.saturating_sub(line.encoded_bytes());
        Some(line)
    }

    /// Drops every line.
    pub(crate) fn clear(&mut self) {
        self.lines.clear();
        self.bytes = 0;
        self.scrolled = 0;
    }

    /// Sets the byte budget and trims the history to it.
    pub(crate) fn set_budget(&mut self, budget: usize) {
        self.budget = budget;
        while self.bytes > self.budget && !self.lines.is_empty() {
            self.drop_oldest((self.lines.len() / 10).max(1));
        }
    }

    fn drop_oldest(&mut self, n: usize) {
        for _ in 0..n {
            match self.lines.pop_front() {
                Some(line) => self.bytes = self.bytes.saturating_sub(line.encoded_bytes()),
                None => break,
            }
        }
        self.scrolled = self.scrolled.min(self.lines.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cell::BOLD;

    fn cell(text: &str, width: u8, style: Style) -> Cell {
        Cell {
            glyph: Glyph::from_bytes(text.as_bytes()),
            width,
            style,
            padding: false,
        }
    }

    #[test]
    fn encoding_sizes() {
        assert_eq!(COMPACT_BYTES, 5);
        assert_eq!(std::mem::align_of::<Compact>(), 1);
        assert_eq!(EXTENDED_BYTES, 20);
        assert_eq!(std::mem::align_of::<Extended>(), 4);
    }

    #[test]
    fn plain_and_256_color_cells_stay_compact() {
        let mut line = Line::new();
        let style = Style {
            attr: BOLD,
            fg: Color::Palette(200),
            bg: Color::Bright(3),
            us: Color::Default,
        };
        line.set(0, &cell("a", 1, style));
        assert_eq!(line.extended.len(), 0);
        assert_eq!(line.get(0), cell("a", 1, style));
    }

    #[test]
    fn rgb_wide_and_cluster_cells_round_trip() {
        let mut line = Line::new();
        let rgb = Style {
            fg: Color::Rgb(1, 2, 3),
            ..Style::default()
        };
        line.set(0, &cell("x", 1, rgb));
        line.set(1, &cell("中", 2, Style::default()));
        line.set_padding(2);
        line.set(3, &cell("e\u{301}", 1, Style::default()));
        assert_eq!(line.get(0), cell("x", 1, rgb));
        assert_eq!(line.get(1), cell("中", 2, Style::default()));
        assert!(line.get(2).padding);
        assert_eq!(line.get(3), cell("e\u{301}", 1, Style::default()));
    }

    #[test]
    fn rewrites_do_not_grow_the_line_without_bound() {
        let mut line = Line::new();
        for i in 0..10_000_u32 {
            let text = format!("e{}", char::from_u32(0x300 + i % 16).unwrap_or('\u{301}'));
            line.set(
                usize::try_from(i % 4).unwrap_or(0),
                &cell(&text, 1, Style::default()),
            );
        }
        assert!(line.extended.len() <= line.len());
        assert!(line.clusters.len() <= line.len() * MAX_GLYPH + MAX_GLYPH);
    }

    #[test]
    fn history_line_cap_drops_ten_percent() {
        let mut history = History::new(100, usize::MAX);
        for _ in 0..100 {
            history.push(Line::new());
        }
        assert_eq!(history.len(), 100);
        history.push(Line::new());
        assert_eq!(history.len(), 91);
    }
}
