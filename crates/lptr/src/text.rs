//! The visible form of a text that another Point chose.
//!
//! A command, a working directory, and a display name come from a
//! remote party. Such a text can hold a terminal escape sequence or
//! a carriage return. It can also hold a character that reorders or
//! hides the line. Every table and every field of `lptr` therefore
//! prints the visible form of such a text.
//!
//! The visible form is for reading. Every escape starts with a
//! backslash, so a backslash of the text itself takes two characters.
//! A reader therefore tells one escape from the same characters typed
//! by hand. The `--json` form of each command carries the exact text
//! of the Point.
//!
//! The module also holds the column rules of every table of `lptr`. A
//! table counts the columns of the visible form, never its characters.
//!
//! The escape rule itself lives in `lptr_trust::sanitize`. The Service
//! reads the same rule for its operator lines, so one copy serves
//! every line of the project. This module re-exports it.

pub use lptr_trust::sanitize::{visible, visible_one_line};
use unicode_width::UnicodeWidthStr;

/// The space between two columns of a table.
pub const COLUMN_GAP: usize = 2;

/// The width of one cell in terminal columns.
///
/// A character of an East Asian script takes two columns, and a
/// combining mark takes none. The columns of a table therefore line
/// up under a Chinese, a Japanese, or a Korean catalog. They also line
/// up with a name of such a script.
pub fn width_of(text: &str) -> usize {
    UnicodeWidthStr::width(text)
}

/// Pad one cell to the width of its column.
///
/// The padding counts the columns of the cell, so a wide character
/// takes the room of two spaces.
pub fn pad_to(cell: &str, column: usize) -> String {
    let mut padded = cell.to_string();
    padded.push_str(&" ".repeat(column.saturating_sub(width_of(cell))));
    padded
}

/// The last character of a text that a table cut.
pub const CUT_MARK: char = '…';

/// The width of the cut mark in columns.
pub const CUT_MARK_WIDTH: usize = 1;

/// The most characters that the cut reads after the last plain character.
///
/// The cut measures such a run again at each boundary of it. The bound
/// keeps that work small for a text of another Point. A command text of
/// a person holds a space or another plain character far sooner.
const UNSETTLED_RUN_LIMIT: usize = 512;

/// Whether a character ends every rule of width that reads past it.
///
/// The width of a text reads each character with the characters after
/// it. A printable ASCII character takes one column, whatever follows
/// it, and no rule reads past it. A digit, `#`, and `*` can start an
/// emoji sequence, so they stay out.
fn settles_the_width(c: char) -> bool {
    (c == ' ' || c.is_ascii_graphic()) && !c.is_ascii_digit() && !matches!(c, '#' | '*')
}

/// The longest start of a text inside a number of columns.
///
/// The width of a start is the width of that whole start. A mark that
/// takes no column therefore stays with the character before it. A
/// character and the sign that follows it keep one width together.
///
/// A longer start can be narrower: a joiner and the letter after it
/// can take one column less. The cut therefore reads every character
/// boundary and keeps each start that fits.
///
/// The width of a start that ends with a settling character holds for
/// every longer start. The cut adds the width of the run after that
/// character to it. It thus never measures a whole start again. No start
/// is narrower than a settled one. A settled width over the room thus
/// ends the cut. A run over [`UNSETTLED_RUN_LIMIT`] characters ends it
/// too.
///
/// The answer ends at a character boundary, so no half character
/// reaches a row.
fn longest_start(text: &str, columns: usize) -> &str {
    let mut kept = "";
    // The width of the start up to its last settling character, and the
    // index after that character.
    let mut settled = 0;
    let mut run_start = 0;
    let mut run_length = 0;
    for (index, c) in text.char_indices() {
        let end = index + c.len_utf8();
        let width = settled + width_of(&text[run_start..end]);
        if width <= columns {
            kept = &text[..end];
        }
        if settles_the_width(c) {
            if width > columns {
                break;
            }
            settled = width;
            run_start = end;
            run_length = 0;
        } else {
            run_length += 1;
            if run_length >= UNSETTLED_RUN_LIMIT {
                break;
            }
        }
    }
    kept
}

/// Cut one text to a number of terminal columns.
///
/// A text inside the room stays. A longer text ends with the cut mark,
/// so the user sees that the row holds more. The cut keeps whole
/// characters: a character that does not fit stays out.
///
/// The mark takes one column. A room that holds no character of the
/// text and the mark gives the empty text. The row then ends at the
/// state, because the mark alone says nothing about the command.
///
/// A start of marks alone takes no column. Such a start says nothing
/// about the command either, so it gives the empty text too.
pub fn cut_to(text: &str, room: usize) -> String {
    if width_of(text) <= room {
        return text.to_string();
    }
    let Some(left) = room.checked_sub(CUT_MARK_WIDTH) else {
        return String::new();
    };
    let kept = longest_start(text, left);
    if width_of(kept) == 0 {
        return String::new();
    }
    format!("{kept}{CUT_MARK}")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every control character of a text becomes its escape.
    ///
    /// The text of this case carries the escape character of a
    /// terminal. It also carries a tab, a bell, and a carriage
    /// return. A control character of the second block ends it. No
    /// byte of the answer reaches a terminal as a command.
    ///
    /// Falsification: return the text unchanged in `render`. The first
    /// assertion then goes RED.
    #[test]
    fn a_control_character_becomes_an_escape() {
        assert_eq!(visible("ls\u{1b}[31m"), "ls\\x1b[31m");
        assert_eq!(visible("a\tb"), "a\\tb");
        assert_eq!(visible("a\u{7}b"), "a\\x07b");
        assert_eq!(visible("a\rb"), "a\\rb");
        assert_eq!(visible("a\u{9b}b"), "a\\u{9b}b");
        assert_eq!(visible("a\u{7f}b"), "a\\x7fb");
        assert_eq!(visible("a\u{0}b"), "a\\x00b");
    }

    /// Every character that reorders or hides a text becomes its
    /// escape.
    ///
    /// Falsification: drop the format characters from `is_hidden`. The
    /// first assertion then goes RED.
    #[test]
    fn a_hidden_character_becomes_an_escape() {
        assert_eq!(visible("cat \u{202e}txt.exe"), "cat \\u{202e}txt.exe");
        assert_eq!(visible("a\u{202a}b"), "a\\u{202a}b");
        assert_eq!(visible("a\u{2066}b"), "a\\u{2066}b");
        assert_eq!(visible("a\u{2069}b"), "a\\u{2069}b");
        assert_eq!(visible("a\u{200b}b"), "a\\u{200b}b");
        assert_eq!(visible("a\u{200f}b"), "a\\u{200f}b");
        assert_eq!(visible("a\u{feff}b"), "a\\u{feff}b");
        assert_eq!(visible("a\u{2028}b"), "a\\u{2028}b");
        // The rule of the trust crate names more characters. The
        // soft hyphen and a character of the private area stand as an
        // escape too.
        assert_eq!(visible("a\u{ad}b"), "a\\u{ad}b");
        assert_eq!(visible("a\u{e000}b"), "a\\u{e000}b");
    }

    /// Every invisible character of a command text becomes its escape.
    ///
    /// The word joiner and the invisible operators carry no column.
    /// The language tag, the variation selector, and the combining
    /// grapheme joiner carry none either. Each one stands as its
    /// escape, so the owner reads what the process ran.
    ///
    /// An emoji with a variation selector therefore reads as the
    /// emoji and the escape of that selector.
    ///
    /// Falsification: start the range of the word joiner at U+2065 in
    /// `HIDDEN_RANGES` (`lptr-trust/src/sanitize.rs`). The first
    /// assertion then goes RED.
    #[test]
    fn an_invisible_character_becomes_an_escape() {
        assert_eq!(visible("a\u{2060}b"), "a\\u{2060}b");
        assert_eq!(visible("a\u{2064}b"), "a\\u{2064}b");
        assert_eq!(visible("a\u{e0001}b"), "a\\u{e0001}b");
        assert_eq!(visible("a\u{fe0f}b"), "a\\u{fe0f}b");
        assert_eq!(visible("a\u{34f}b"), "a\\u{34f}b");
        assert_eq!(visible_one_line("echo \u{2764}\u{fe0f}"), "echo ❤\\u{fe0f}");
    }

    /// A line break takes the form of its line.
    ///
    /// A row of a table holds one space, and a field holds the escape.
    /// Both forms keep one line.
    ///
    /// Falsification: pass `"\n"` as the line break of
    /// `visible_one_line`. The row assertion then goes RED.
    #[test]
    fn a_line_break_takes_the_form_of_its_line() {
        assert_eq!(visible_one_line("echo a\nb"), "echo a b");
        assert_eq!(visible("echo a\nb"), "echo a\\nb");
        assert_eq!(visible_one_line("echo a\r\nb"), "echo a\\r b");
        assert!(!visible_one_line("a\nb").contains('\n'));
        assert!(!visible("a\nb").contains('\n'));
    }

    /// A plain text passes through the visible form unchanged.
    ///
    /// The form keeps every letter, every quote, and every character
    /// of a script that a terminal prints.
    ///
    /// Falsification: escape every character outside ASCII in
    /// `is_hidden`. The assertion on the Chinese text then goes RED.
    #[test]
    fn a_plain_text_stays() {
        assert_eq!(visible("echo \"hi\" # end"), "echo \"hi\" # end");
        assert_eq!(visible_one_line("sleep 600"), "sleep 600");
        assert_eq!(visible("echo 中文"), "echo 中文");
        assert_eq!(visible("echo é"), "echo é");
    }

    /// The longest start that fits, read from the width of each whole
    /// start.
    fn every_start_reading(text: &str, columns: usize) -> &str {
        let mut kept = "";
        for (index, c) in text.char_indices() {
            let end = index + c.len_utf8();
            if width_of(&text[..end]) <= columns {
                kept = &text[..end];
            }
        }
        kept
    }

    /// A longer start can be narrower, and the cut keeps it.
    ///
    /// The Tifinagh joiner and the letter after it take one column
    /// less. The whole sequence of this case takes one column, and its
    /// first two characters take two. The cut keeps the whole sequence
    /// where it fits.
    ///
    /// Falsification: end the loop of `longest_start` at the first start
    /// that does not fit. The cut then keeps the first letter alone, and
    /// the second assertion on the cut goes RED.
    #[test]
    fn a_longer_start_can_be_narrower() {
        let joined = "ⵏ\u{2d7f}ⴾ";
        assert_eq!(width_of(joined), 1, "the joined sequence takes one column");
        assert_eq!(
            width_of("ⵏ\u{2d7f}"),
            2,
            "its first two characters take two"
        );
        assert_eq!(
            cut_to(joined, 1),
            joined,
            "the whole sequence fits one column"
        );
        let longer = format!("{joined}abc");
        assert_eq!(cut_to(&longer, 2), format!("{joined}…"));
        for room in 0..8 {
            assert!(
                width_of(&cut_to(&longer, room)) <= room,
                "the cut of {room} columns fits its room"
            );
        }
    }

    /// The settled width gives the same start as a reading of every
    /// whole start.
    ///
    /// The texts of this case hold each rule of width that reads past
    /// one character. These are a keycap, an emoji with a sign, and a
    /// flag. A ligature, the Tifinagh joiner, marks, and wide characters
    /// follow. Each text and each room give the same start in both
    /// readings.
    ///
    /// Falsification: let a digit settle the width in
    /// `settles_the_width`. The keycap then takes the width of its digit
    /// alone, and the assertion goes RED. Drop the settled width from the
    /// sum in `longest_start`: the assertion goes RED too.
    #[test]
    fn the_settled_width_matches_a_reading_of_every_start() {
        let texts = [
            "sleep 600 # wait",
            "echo 1\u{fe0f}\u{20e3}2\u{fe0f}\u{20e3} done",
            "x#\u{fe0f}\u{20e3}*\u{fe0f}\u{20e3}y",
            "a\u{1f44d}\u{1f3fd}b \u{1f44d}\u{1f3fd}\u{1f44d}c",
            "\u{1f1e9}\u{1f1ea}x\u{1f1eb}\u{1f1f7}\u{1f1ec} y",
            "a\u{644}\u{627} b\u{644}\u{64e}\u{627}c",
            "ⵏ\u{2d7f}ⴾ x ⵏ\u{2d7f}ⵏ\u{2d7f}ⴾ ⵏ\u{2d7f}",
            "e\u{301} x\u{301}\u{302}y \u{301}",
            "睡眠 六百秒 中文",
            "\u{2764}\u{fe0e} a \u{2764}\u{fe0f}b",
            "a\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467} b",
        ];
        for text in texts {
            for columns in 0..=24 {
                assert_eq!(
                    longest_start(text, columns),
                    every_start_reading(text, columns),
                    "the start of {text:?} in {columns} columns"
                );
            }
        }
    }

    /// A long run without a plain character ends the cut at its bound.
    ///
    /// Another Point chose this command text: one letter, eight thousand
    /// marks that take no column, and more letters. The cut reads the run
    /// up to its bound and then stops. The row fits its room.
    ///
    /// Falsification: drop the run bound in `longest_start`. The cut
    /// then keeps every mark, and the count assertion goes RED.
    #[test]
    fn a_long_unsettled_run_ends_the_cut() {
        let hostile = format!("a{}bcdefghijklmno", "\u{301}".repeat(8000));
        let cut = cut_to(&hostile, 10);
        assert!(width_of(&cut) <= 10, "the cut fits its room");
        assert!(cut.starts_with('a') && cut.ends_with(CUT_MARK), "{cut:?}");
        // The letter, the marks up to the bound, and the cut mark.
        assert_eq!(
            cut.chars().count(),
            UNSETTLED_RUN_LIMIT + 2,
            "the cut reads no more of the run than its bound"
        );
    }

    /// An escape never reads the same as the text of a command.
    ///
    /// The first command carries the escape character of a terminal.
    /// The second one carries the four characters of that escape. The
    /// two forms differ, so the owner knows which command ran.
    ///
    /// A backslash of the text stands as two backslashes. A path of
    /// the other system therefore keeps every part of its name.
    ///
    /// Falsification: drop the backslash arm of `render`. The
    /// assertion on the two forms then goes RED.
    #[test]
    fn an_escape_never_reads_as_the_text_of_a_command() {
        let control = visible("ls\u{1b}[31m");
        let typed = visible("ls\\x1b[31m");
        assert_eq!(control, "ls\\x1b[31m");
        assert_eq!(typed, "ls\\\\x1b[31m");
        assert_ne!(control, typed, "the two commands read apart");
        assert_eq!(visible("dir C:\\dir"), "dir C:\\\\dir");
        assert_eq!(visible_one_line("echo a\\b"), "echo a\\\\b");
    }
}
