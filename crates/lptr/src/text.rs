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

/// Return the visible form of a text on one line.
///
/// A line break becomes one space, so one entry keeps one row of a
/// table. Every character that no terminal must run becomes its
/// escape.
pub fn visible_one_line(text: &str) -> String {
    render(text, " ")
}

/// Return the visible form of a text.
///
/// A line break becomes the escape `\n`, so one field keeps one line.
/// Every other character that no terminal must run becomes its escape
/// as well.
pub fn visible(text: &str) -> String {
    render(text, "\\n")
}

/// Build the visible form of a text.
///
/// `line_break` is the form of the line break character. The tab, the
/// carriage return, and the line break take a named form. Every other
/// character of [`is_hidden`] takes the form of [`escape_of`].
///
/// A backslash of the text takes two backslashes. The backslash is
/// the first character of every escape. Without this form the escape
/// character and the four characters `\x1b` would read the same.
fn render(text: &str, line_break: &str) -> String {
    let mut form = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '\n' => form.push_str(line_break),
            '\t' => form.push_str("\\t"),
            '\r' => form.push_str("\\r"),
            '\\' => form.push_str("\\\\"),
            other if is_hidden(other) => form.push_str(&escape_of(other)),
            other => form.push(other),
        }
    }
    form
}

/// Whether a terminal must never receive one character.
///
/// The test is the test of the trust crate. That crate refuses such
/// a character in the display name of a peer. One rule therefore
/// names the characters that no terminal must receive. The two places
/// answer it in two ways. A name with such a character is refused. A
/// command text stands with an escape, because the owner of the
/// Target must see what the process ran.
///
/// The set holds the control characters of the two control blocks. A
/// terminal reads them as a command, and an escape sequence can paint
/// the screen or move the cursor. The set also holds the format
/// characters that reorder or hide a text. A row with one of them can
/// show a command that the process never ran.
fn is_hidden(character: char) -> bool {
    !lptr_trust::sanitize::is_printable(character)
}

/// The escape of one character that no terminal must receive.
///
/// A character of the ASCII block takes the hex form `\xNN`. Every
/// other character takes the form `\u{...}` with its code point.
fn escape_of(character: char) -> String {
    let code = u32::from(character);
    if code <= 0x7f {
        format!("\\x{code:02x}")
    } else {
        format!("\\u{{{code:x}}}")
    }
}

/// The last character of a text that a table cut.
pub const CUT_MARK: char = '…';

/// The width of the cut mark in columns.
pub const CUT_MARK_WIDTH: usize = 1;

/// The longest start of a text inside a number of columns.
///
/// The width of a start is the width of that whole start. A mark that
/// takes no column therefore stays with the character before it. A
/// character and the sign that follows it keep one width together.
///
/// The answer ends at a character boundary, so no half character
/// reaches a row.
fn longest_start(text: &str, columns: usize) -> &str {
    let mut kept = "";
    for (index, _) in text.char_indices().skip(1) {
        let start = &text[..index];
        if width_of(start) > columns {
            break;
        }
        kept = start;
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
