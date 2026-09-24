//! Cell widths: the `unicode-width` table plus a short override list.
//!
//! The holder and every client use this one function. They then agree on
//! the width of each cell.

use unicode_width::UnicodeWidthChar;

/// The zero width joiner. It glues two emoji into one sequence.
pub(crate) const ZWJ: char = '\u{200D}';

/// Variation selector 16. It asks for the emoji form of the character
/// before it.
pub(crate) const VS16: char = '\u{FE0F}';

/// Returns the number of cells that `c` takes: 0, 1, or 2.
///
/// A width of 0 means that the character joins the cell before it. A
/// control character also gives 0, but the parser never prints one.
pub(crate) fn width(c: char) -> u8 {
    if (' '..='~').contains(&c) {
        return 1;
    }
    if let Some(w) = override_width(c) {
        return w;
    }
    match c.width() {
        // A cell holds at most two columns.
        Some(w) => u8::try_from(w.min(2)).unwrap_or(2),
        None => 0,
    }
}

/// The widths that differ from `unicode-width` 0.2.2.
///
/// A unit test checks that each entry still differs from the table. A new
/// table version then shows an entry that is no longer necessary.
fn override_width(c: char) -> Option<u8> {
    match c {
        // U+00AD SOFT HYPHEN. The table gives 0, because the character is
        // default-ignorable. The C library of Linux gives 1 (glibc 2.41).
        // With 0, the grid joins the hyphen to the cell before it. The
        // remote shell then counts one column more than the grid.
        '\u{00AD}' => Some(1),
        // U+17D8 KHMER SIGN BEYYAL. The table gives 3, but a cell holds at
        // most two columns. glibc 2.41 gives 1.
        '\u{17D8}' => Some(1),
        // The emoji modifier bases with the text presentation (property
        // Emoji_Modifier_Base of the Unicode emoji data 17.0). The table
        // gives 1. A skin-tone modifier joins such a base, and the two
        // take two cells together. With two cells for the base alone, the
        // next character keeps its column when a modifier joins the base.
        // tmux also gives two cells to several of these characters.
        //
        // U+261D WHITE UP POINTING INDEX.
        // U+26F9 PERSON WITH BALL.
        // U+270C VICTORY HAND.
        // U+270D WRITING HAND.
        // U+1F3CB WEIGHT LIFTER.
        // U+1F3CC GOLFER.
        // U+1F574 MAN IN BUSINESS SUIT LEVITATING.
        // U+1F575 SLEUTH OR SPY.
        // U+1F590 RAISED HAND WITH FINGERS SPLAYED.
        '\u{261D}' | '\u{26F9}' | '\u{270C}' | '\u{270D}' | '\u{1F3CB}' | '\u{1F3CC}'
        | '\u{1F574}' | '\u{1F575}' | '\u{1F590}' => Some(2),
        _ => None,
    }
}

/// Tells if `c` is a regional indicator. Two of them make a flag.
pub(crate) fn is_regional(c: char) -> bool {
    ('\u{1F1E6}'..='\u{1F1FF}').contains(&c)
}

/// Tells if `c` is an emoji skin-tone modifier.
pub(crate) fn is_skin_tone(c: char) -> bool {
    ('\u{1F3FB}'..='\u{1F3FF}').contains(&c)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OVERRIDES: [char; 11] = [
        '\u{00AD}',
        '\u{17D8}',
        '\u{261D}',
        '\u{26F9}',
        '\u{270C}',
        '\u{270D}',
        '\u{1F3CB}',
        '\u{1F3CC}',
        '\u{1F574}',
        '\u{1F575}',
        '\u{1F590}',
    ];

    #[test]
    fn every_override_differs_from_the_table() {
        for c in OVERRIDES {
            let table = c.width().unwrap_or(0);
            let ours = usize::from(width(c));
            assert_ne!(table, ours, "U+{:04X} agrees with the table", u32::from(c));
        }
    }

    #[test]
    fn no_width_is_more_than_two() {
        for code in 0..=0x10FFFF_u32 {
            if let Some(c) = char::from_u32(code) {
                assert!(width(c) <= 2, "U+{code:04X}");
            }
        }
    }

    #[test]
    fn common_widths() {
        assert_eq!(width('a'), 1);
        assert_eq!(width('中'), 2);
        assert_eq!(width('\u{0301}'), 0);
        assert_eq!(width(ZWJ), 0);
        assert_eq!(width(VS16), 0);
        assert_eq!(width('\u{1F600}'), 2);
    }
}
