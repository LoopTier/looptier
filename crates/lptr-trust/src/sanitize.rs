//! Display-name sanitizer for untrusted peer names.
//!
//! A received display name is untrusted input. Before the name is displayed
//! or written to `trust.json`, this module rejects control characters and
//! terminal escape sequences (only printable Unicode passes) and caps the
//! length at 64 code points. An over-long or illegal name is truncated or
//! replaced with the short Point ID.
//!
//! The same rule serves every text that a peer chose. A command text
//! and a stream purpose stand with an escape, because the owner must
//! read what arrived. [`visible_one_line`] and [`visible`] build that
//! form, and the CLI and the Service read one copy of it.

/// Maximum display name length in Unicode code points.
pub const MAX_NAME_CODEPOINTS: usize = 64;

/// Sanitize a display name from an untrusted peer.
///
/// Returns `None` when the result is empty after sanitization, meaning the
/// caller must fall back to the short Point ID.
pub fn sanitize_display_name(raw: &str) -> Option<String> {
    let mut out = String::new();
    let mut count = 0usize;
    for ch in raw.chars() {
        if count >= MAX_NAME_CODEPOINTS {
            break;
        }
        if is_printable(ch) {
            out.push(ch);
            count += 1;
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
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
        push_form(&mut form, character, line_break);
    }
    form
}

/// Add the visible form of one character to a form.
///
/// The rule is the rule of [`render`], for one character.
fn push_form(form: &mut String, character: char, line_break: &str) {
    match character {
        '\n' => form.push_str(line_break),
        '\t' => form.push_str("\\t"),
        '\r' => form.push_str("\\r"),
        '\\' => form.push_str("\\\\"),
        other if is_hidden(other) => form.push_str(&escape_of(other)),
        other => form.push(other),
    }
}

/// Whether a terminal must never receive one character.
///
/// The test is [`is_printable`]. This crate refuses such a character
/// in the display name of a peer. One rule therefore names the
/// characters that no terminal must receive. The two places answer it
/// in two ways. A name with such a character is refused. A command
/// text stands with an escape, because the owner of the Target must
/// see what the process ran.
///
/// The set holds the control characters of the two control blocks. A
/// terminal reads them as a command, and an escape sequence can paint
/// the screen or move the cursor. The set also holds the format
/// characters that reorder or hide a text. A row with one of them can
/// show a command that the process never ran.
fn is_hidden(character: char) -> bool {
    !is_printable(character)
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

/// The mark at the end of a text that a line cut.
const LOG_CUT_MARK: char = '…';

/// Return the visible form of a text for one line of a log.
///
/// The Service writes an operator line with a text that a peer chose.
/// Such a text is the purpose of a stream or the first word of a
/// command. The form holds no character that a terminal runs, and it
/// keeps one line. It ends after `characters` characters with the cut
/// mark `…`.
///
/// The call builds the form one character of the text at a time. It
/// stops at the bound, so a long text of a peer costs no more work
/// than a short one.
///
/// The bound counts characters, not the columns of a terminal. A log
/// line needs no table, and this crate then needs no width crate.
pub fn visible_for_log(text: &str, characters: usize) -> String {
    let mut kept = String::new();
    let mut count = 0usize;
    // The form of one character of the text: at most one escape.
    let mut piece = String::new();
    for character in text.chars() {
        piece.clear();
        push_form(&mut piece, character, " ");
        for shown in piece.chars() {
            if count == characters {
                kept.push(LOG_CUT_MARK);
                return kept;
            }
            kept.push(shown);
            count += 1;
        }
    }
    kept
}

/// The characters that a terminal must never receive, as ranges.
///
/// Every range is closed at both ends. The table is sorted, and no two
/// ranges touch. The ranges come from the Unicode Character Database,
/// version 17.0.0. The `unicode-width` crate of this workspace follows
/// the same version.
///
/// The table holds six classes of characters.
/// - The control characters of the two blocks, with DEL (category Cc).
/// - Every character of the category Cf (Format).
/// - Every default-ignorable character outside that category.
/// - The line separator and the paragraph separator (Zl and Zp).
/// - The annotation anchors and the object replacement character.
/// - The private use area and the two private use planes.
///
/// The second class holds the number signs of several scripts. It also
/// holds the format controls of the Egyptian and musical blocks, and
/// the tag characters. The third class holds the combining grapheme
/// joiner, the Hangul and Khmer fillers, and the variation selectors
/// of both planes. It holds the reserved code points of those ranges
/// too.
///
/// A surrogate code point cannot stand in a Rust `char`, so the table
/// names none.
const HIDDEN_RANGES: &[(char, char)] = &[
    ('\u{0000}', '\u{001F}'),    // C0 control characters
    ('\u{007F}', '\u{009F}'),    // DEL and the C1 control characters
    ('\u{00AD}', '\u{00AD}'),    // soft hyphen
    ('\u{034F}', '\u{034F}'),    // combining grapheme joiner
    ('\u{0600}', '\u{0605}'),    // Arabic number signs
    ('\u{061C}', '\u{061C}'),    // Arabic letter mark
    ('\u{06DD}', '\u{06DD}'),    // Arabic end of ayah
    ('\u{070F}', '\u{070F}'),    // Syriac abbreviation mark
    ('\u{0890}', '\u{0891}'),    // Arabic pound and piastre marks
    ('\u{08E2}', '\u{08E2}'),    // Arabic disputed end of ayah
    ('\u{115F}', '\u{1160}'),    // Hangul choseong and jungseong fillers
    ('\u{17B4}', '\u{17B5}'),    // Khmer inherent vowels
    ('\u{180B}', '\u{180F}'),    // Mongolian selectors and vowel separator
    ('\u{200B}', '\u{200F}'),    // zero-width and directional marks
    ('\u{2028}', '\u{202E}'),    // line separators, bidirectional embedding and override
    ('\u{2060}', '\u{206F}'),    // word joiner, invisible operators, isolates
    ('\u{3164}', '\u{3164}'),    // Hangul filler
    ('\u{E000}', '\u{F8FF}'),    // private use area
    ('\u{FE00}', '\u{FE0F}'),    // variation selectors
    ('\u{FEFF}', '\u{FEFF}'),    // byte order mark
    ('\u{FFA0}', '\u{FFA0}'),    // halfwidth Hangul filler
    ('\u{FFF0}', '\u{FFFC}'),    // reserved, annotations, object replacement
    ('\u{110BD}', '\u{110BD}'),  // Kaithi number sign
    ('\u{110CD}', '\u{110CD}'),  // Kaithi number sign above
    ('\u{13430}', '\u{1343F}'),  // Egyptian hieroglyph format controls
    ('\u{1BCA0}', '\u{1BCA3}'),  // shorthand format controls
    ('\u{1D173}', '\u{1D17A}'),  // musical format controls
    ('\u{E0000}', '\u{E0FFF}'),  // tag characters and variation selectors
    ('\u{F0000}', '\u{10FFFF}'), // private use planes
];

/// Return `true` when the character is printable Unicode.
///
/// This test is the one rule of the project for a character that no
/// terminal must receive. [`HIDDEN_RANGES`] names every such
/// character. A display name of a peer keeps none of them. A command
/// line that must show the text of a peer prints an escape in place of
/// the character.
///
/// A variation selector is one of these characters. An emoji that
/// carries U+FE0F therefore reads as the emoji and `\u{fe0f}` in a
/// command text. That form is the rule of this project. The owner of a
/// Target sees the text that the process ran, character by character.
/// A display name loses the selector and keeps the emoji itself.
pub fn is_printable(ch: char) -> bool {
    // The printable ASCII characters carry no hidden form.
    if ch > '\u{001F}' && ch < '\u{007F}' {
        return true;
    }
    !HIDDEN_RANGES
        .iter()
        .any(|(first, last)| (*first..=*last).contains(&ch))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_name_passes() {
        let result = sanitize_display_name("My Device");
        assert_eq!(result.as_deref(), Some("My Device"));
    }

    #[test]
    fn control_chars_stripped() {
        let result = sanitize_display_name("hello\x1B[31mworld\x00");
        assert_eq!(result.as_deref(), Some("hello[31mworld"));
    }

    #[test]
    fn over_long_truncated() {
        let long: String = "a".repeat(100);
        let result = sanitize_display_name(&long).unwrap();
        assert_eq!(result.chars().count(), MAX_NAME_CODEPOINTS);
    }

    #[test]
    fn empty_after_strip_returns_none() {
        let result = sanitize_display_name("\x01\x02\x03");
        assert!(result.is_none());
    }

    #[test]
    fn whitespace_only_returns_none() {
        let result = sanitize_display_name("   ");
        assert!(result.is_none());
    }

    #[test]
    fn unicode_names_pass() {
        let result = sanitize_display_name("My laptop");
        assert_eq!(result.as_deref(), Some("My laptop"));
    }

    #[test]
    fn bom_stripped() {
        let input = "\u{FEFF}hello".to_string();
        let result = sanitize_display_name(&input);
        assert_eq!(result.as_deref(), Some("hello"));
    }

    #[test]
    fn line_separator_stripped() {
        let input = "hello\u{2028}world".to_string();
        let result = sanitize_display_name(&input);
        assert_eq!(result.as_deref(), Some("helloworld"));
    }

    #[test]
    fn bidi_rlo_stripped() {
        // U+202E is RIGHT-TO-LEFT OVERRIDE (Trojan-Source attack vector).
        let input = "hello\u{202E}world";
        let result = sanitize_display_name(input);
        assert_eq!(result.as_deref(), Some("helloworld"));
    }

    #[test]
    fn lrm_stripped() {
        // U+200E is LEFT-TO-RIGHT MARK.
        let input = "hello\u{200E}world";
        let result = sanitize_display_name(input);
        assert_eq!(result.as_deref(), Some("helloworld"));
    }

    #[test]
    fn private_use_stripped() {
        // U+E000 is the start of the Private Use Area.
        let input = "hello\u{E000}world";
        let result = sanitize_display_name(input);
        assert_eq!(result.as_deref(), Some("helloworld"));
    }

    #[test]
    fn combining_marks_within_cap() {
        // 64 combining marks (U+0300 COMBINING GRAVE ACCENT) after a base.
        let mut input = String::from("a");
        for _ in 0..64 {
            input.push('\u{0300}');
        }
        // The cap is 64 code points. 'a' + 63 combining marks = 64.
        // The 64th combining mark is the 65th code point and is truncated.
        let result = sanitize_display_name(&input).unwrap();
        assert_eq!(result.chars().count(), MAX_NAME_CODEPOINTS);
    }

    /// The log form is the whole visible form, cut at its bound.
    ///
    /// The texts of this case hold escapes of each kind, a line break,
    /// a backslash, and wide characters. The bound falls before, inside,
    /// and after an escape. Each bound gives the bytes of the whole form
    /// cut there. The cut mark follows only when the form goes on. A
    /// purpose of 64 KiB of control bytes from a peer gives the same
    /// short form.
    ///
    /// Falsification: let `visible_for_log` check the bound only between
    /// two characters of the text. The escape at the bound then stays
    /// whole, and the assertion goes RED.
    #[test]
    fn the_log_form_is_the_whole_form_cut_at_its_bound() {
        fn whole_form_cut(text: &str, characters: usize) -> String {
            let form = visible_one_line(text);
            let mut kept: String = form.chars().take(characters).collect();
            if form.chars().count() > characters {
                kept.push(LOG_CUT_MARK);
            }
            kept
        }
        let texts = [
            "",
            "terminal",
            "li\u{1b}[31mnk\n\u{202e}aaa",
            "a\\b\tc\rd",
            "中文\u{7}é",
            "\u{e0001}\u{10ffff}x",
        ];
        for text in texts {
            for characters in 0..40 {
                assert_eq!(
                    visible_for_log(text, characters),
                    whole_form_cut(text, characters),
                    "the form of {text:?} at {characters} characters"
                );
            }
        }
        assert_eq!(visible_for_log("ab\u{1b}c", 3), "ab\\…");
        let hostile = "\u{1b}".repeat(65_536);
        assert_eq!(visible_for_log(&hostile, 8), "\\x1b\\x1b…");
    }

    /// The table of the hidden characters stands in order.
    ///
    /// A lookup reads the table as a list of closed ranges. Each range
    /// must start after the end of the range before it. Two ranges
    /// that overlap would say one thing twice. Two ranges that touch
    /// are one range, so the table holds a gap between any two.
    ///
    /// Falsification: split the range of the line separators in
    /// `HIDDEN_RANGES` before U+202A. The two parts touch, and the gap
    /// assertion goes RED.
    #[test]
    fn the_table_of_hidden_ranges_stands_in_order() {
        for &(start, end) in HIDDEN_RANGES {
            assert!(start <= end, "the range {start:?} to {end:?} is empty");
        }
        for neighbours in HIDDEN_RANGES.windows(2) {
            let (_, last) = neighbours[0];
            let (next, _) = neighbours[1];
            assert!(last < next, "the range after {last:?} starts at {next:?}");
            assert!(
                u32::from(next) - u32::from(last) > 1,
                "the range that ends at {last:?} touches the range at {next:?}"
            );
        }
    }

    /// Every invisible character of the standard is refused.
    ///
    /// The format characters and the default-ignorable characters
    /// carry no column of their own. A name with one of them could
    /// read as another name.
    ///
    /// Falsification: start the range of the word joiner at U+2065 in
    /// `HIDDEN_RANGES`. The first assertion then goes RED.
    #[test]
    fn invisible_characters_are_refused() {
        for hidden in [
            '\u{2060}',
            '\u{2061}',
            '\u{2062}',
            '\u{2063}',
            '\u{2064}',
            '\u{034F}',
            '\u{115F}',
            '\u{17B4}',
            '\u{180E}',
            '\u{180F}',
            '\u{3164}',
            '\u{FE00}',
            '\u{FE0F}',
            '\u{FFA0}',
            '\u{0600}',
            '\u{06DD}',
            '\u{110BD}',
            '\u{13430}',
            '\u{1D173}',
            '\u{E0001}',
            '\u{E0020}',
            '\u{E0100}',
        ] {
            assert!(
                !is_printable(hidden),
                "{hidden:?} must never reach a terminal"
            );
            let name = format!("a{hidden}b");
            assert_eq!(
                sanitize_display_name(&name).as_deref(),
                Some("ab"),
                "the name must lose {hidden:?}"
            );
        }
    }

    /// A character that a terminal prints passes the rule.
    ///
    /// The rule holds the invisible characters alone. A letter, a sign
    /// of an East Asian script, and an emoji stay.
    #[test]
    fn a_printed_character_passes() {
        for shown in [
            'a',
            'Z',
            '0',
            ' ',
            '~',
            'é',
            '中',
            '\u{1F600}',
            '\u{2764}',
            '\u{0301}',
        ] {
            assert!(is_printable(shown), "{shown:?} must pass the rule");
        }
    }

    /// A name keeps its emoji without the variation selector.
    ///
    /// The selector carries no column. The name therefore loses it and
    /// keeps every other character.
    #[test]
    fn a_name_keeps_the_emoji_of_a_variation_selector() {
        let result = sanitize_display_name("desk \u{2764}\u{FE0F}");
        assert_eq!(result.as_deref(), Some("desk \u{2764}"));
    }

    #[test]
    fn multibyte_codepoints_count_correctly() {
        // 64 two-byte characters
        let long: String = "\u{00E9}".repeat(64);
        let result = sanitize_display_name(&long).unwrap();
        assert_eq!(result.chars().count(), 64);

        // 65 characters truncated to 64
        let long65: String = "\u{00E9}".repeat(65);
        let result65 = sanitize_display_name(&long65).unwrap();
        assert_eq!(result65.chars().count(), 64);
    }
}
