//! The working form of a cell: the glyph, the width, and the style.
//!
//! Every read of the grid expands a stored cell into this form. Every
//! write starts from it. The stored forms live in `grid.rs`.

use std::fmt;

/// The most bytes that one cell holds: a base character and its marks.
pub(crate) const MAX_GLYPH: usize = 32;

/// The UTF-8 text of one cell: one character, or a base with its marks.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Glyph {
    len: u8,
    bytes: [u8; MAX_GLYPH],
}

impl Glyph {
    /// The glyph of an empty cell.
    pub(crate) const SPACE: Glyph = {
        let mut bytes = [0; MAX_GLYPH];
        bytes[0] = b' ';
        Glyph { len: 1, bytes }
    };

    /// Makes a glyph of one character.
    pub(crate) fn from_char(c: char) -> Glyph {
        let mut bytes = [0; MAX_GLYPH];
        let len = c.encode_utf8(&mut bytes).len();
        Glyph {
            len: u8::try_from(len).unwrap_or(1),
            bytes,
        }
    }

    /// Makes a glyph from stored UTF-8 text.
    ///
    /// Text that is empty, too long, or not UTF-8 gives a space.
    pub(crate) fn from_bytes(text: &[u8]) -> Glyph {
        if text.is_empty() || text.len() > MAX_GLYPH || std::str::from_utf8(text).is_err() {
            return Glyph::SPACE;
        }
        let mut bytes = [0; MAX_GLYPH];
        bytes[..text.len()].copy_from_slice(text);
        Glyph {
            len: u8::try_from(text.len()).unwrap_or(1),
            bytes,
        }
    }

    /// The UTF-8 bytes of the glyph.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// The text of the glyph.
    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(self.as_bytes()).unwrap_or(" ")
    }

    /// Adds a character at the end. Returns false when no room is left.
    pub(crate) fn push(&mut self, c: char) -> bool {
        let at = usize::from(self.len);
        let n = c.len_utf8();
        if at + n > MAX_GLYPH {
            return false;
        }
        c.encode_utf8(&mut self.bytes[at..at + n]);
        self.len = u8::try_from(at + n).unwrap_or(self.len);
        true
    }

    /// The character when the glyph holds exactly one.
    pub(crate) fn single(&self) -> Option<char> {
        let mut chars = self.as_str().chars();
        match (chars.next(), chars.next()) {
            (Some(c), None) => Some(c),
            _ => None,
        }
    }

    /// The first character of the glyph.
    pub(crate) fn first(&self) -> Option<char> {
        self.as_str().chars().next()
    }

    /// The last character of the glyph.
    pub(crate) fn last(&self) -> Option<char> {
        self.as_str().chars().next_back()
    }

    /// The byte when the glyph is one ASCII character.
    pub(crate) fn ascii(&self) -> Option<u8> {
        match self.as_bytes() {
            [b] if b.is_ascii() => Some(*b),
            _ => None,
        }
    }
}

impl fmt::Debug for Glyph {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.as_str())
    }
}

/// A color of the text, of the background, or of the underline.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Color {
    /// The default color of the terminal.
    #[default]
    Default,
    /// One of the eight basic colors (SGR 30 to 37, 40 to 47).
    Basic(u8),
    /// One of the eight bright colors (SGR 90 to 97, 100 to 107).
    Bright(u8),
    /// An entry of the 256-color palette.
    Palette(u8),
    /// A direct color: red, green, blue.
    Rgb(u8, u8, u8),
}

/// SGR 1.
pub(crate) const BOLD: u16 = 0x0001;
/// SGR 2.
pub(crate) const DIM: u16 = 0x0002;
/// SGR 3.
pub(crate) const ITALIC: u16 = 0x0004;
/// SGR 4: the single underline.
pub(crate) const UNDERLINE: u16 = 0x0008;
/// SGR 5 and 6.
pub(crate) const BLINK: u16 = 0x0010;
/// SGR 7.
pub(crate) const REVERSE: u16 = 0x0020;
/// SGR 8.
pub(crate) const HIDDEN: u16 = 0x0040;
/// SGR 9.
pub(crate) const STRIKE: u16 = 0x0080;
/// SGR 21 or 4:2.
pub(crate) const UNDERLINE_DOUBLE: u16 = 0x0100;
/// SGR 4:3.
pub(crate) const UNDERLINE_CURLY: u16 = 0x0200;
/// SGR 4:4.
pub(crate) const UNDERLINE_DOTTED: u16 = 0x0400;
/// SGR 4:5.
pub(crate) const UNDERLINE_DASHED: u16 = 0x0800;
/// SGR 53.
pub(crate) const OVERLINE: u16 = 0x1000;
/// Every underline style. At most one of them is set.
pub(crate) const ALL_UNDERLINES: u16 =
    UNDERLINE | UNDERLINE_DOUBLE | UNDERLINE_CURLY | UNDERLINE_DOTTED | UNDERLINE_DASHED;

/// The attributes and the colors of a cell. The pen of the screen is a
/// style too.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct Style {
    /// The attribute bits (`BOLD` and the others).
    pub(crate) attr: u16,
    /// The text color.
    pub(crate) fg: Color,
    /// The background color.
    pub(crate) bg: Color,
    /// The underline color.
    pub(crate) us: Color,
}

impl Style {
    /// The style of an empty cell that an erase wrote with `bg`.
    pub(crate) fn blank(bg: Color) -> Style {
        Style {
            bg,
            ..Style::default()
        }
    }
}

/// One cell in its working form.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Cell {
    /// The text of the cell.
    pub(crate) glyph: Glyph,
    /// The number of columns: 1 or 2, and 0 for a padding cell.
    pub(crate) width: u8,
    /// The attributes and colors.
    pub(crate) style: Style,
    /// True for the second column of a wide character.
    pub(crate) padding: bool,
}

impl Cell {
    /// An empty cell in the default style.
    pub(crate) const DEFAULT: Cell = Cell {
        glyph: Glyph::SPACE,
        width: 1,
        style: Style {
            attr: 0,
            fg: Color::Default,
            bg: Color::Default,
            us: Color::Default,
        },
        padding: false,
    };

    /// The second column of a wide character.
    pub(crate) const PADDING: Cell = Cell {
        width: 0,
        padding: true,
        ..Cell::DEFAULT
    };

    /// An empty cell that an erase wrote with the background `bg`.
    pub(crate) fn blank(bg: Color) -> Cell {
        Cell {
            style: Style::blank(bg),
            ..Cell::DEFAULT
        }
    }

    /// Tells if the cell is empty and in the default style.
    pub(crate) fn is_default(&self) -> bool {
        *self == Cell::DEFAULT
    }
}
