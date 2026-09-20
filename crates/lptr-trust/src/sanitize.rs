//! Display-name sanitizer for untrusted peer names.
//!
//! A received display name is untrusted input. Before the name is displayed
//! or written to `trust.json`, this module rejects control characters and
//! terminal escape sequences (only printable Unicode passes) and caps the
//! length at 64 code points. An over-long or illegal name is truncated or
//! replaced with the short Point ID.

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

/// Return `true` when the character is printable Unicode.
///
/// This test is the one rule of the project for a character that no
/// terminal must receive. A display name of a peer with such a
/// character is refused. A command line that must show the text of a
/// peer prints an escape in place of the character.
///
/// Rejects:
/// - ASCII control characters (U+0000..U+001F) and DEL (U+007F)
/// - Unicode Cc control characters (`char::is_control`)
/// - Soft hyphen (U+00AD)
/// - Arabic letter mark (U+061C)
/// - Zero-width and directional formatting (U+200B..U+200F)
/// - Bidi embedding/override/isolate controls (U+202A..U+202E, U+2066..U+206F)
/// - Line/paragraph separators (U+2028..U+2029)
/// - Interlinear annotation anchors (U+FFF9..U+FFFB)
/// - BOM (U+FEFF) and object replacement character (U+FFFC)
/// - Private Use Area (U+E000..U+F8FF, U+F0000..U+10FFFD)
pub fn is_printable(ch: char) -> bool {
    // Reject ASCII control characters and DEL.
    if ch <= '\x1F' || ch == '\x7F' {
        return false;
    }
    // Reject Unicode Cc control characters.
    if ch.is_control() {
        return false;
    }
    // Reject soft hyphen.
    if ch == '\u{00AD}' {
        return false;
    }
    // Reject Arabic letter mark.
    if ch == '\u{061C}' {
        return false;
    }
    // Reject zero-width and directional formatting characters.
    if ('\u{200B}'..='\u{200F}').contains(&ch) {
        return false;
    }
    // Reject bidi embedding, override, and pop controls.
    if ('\u{202A}'..='\u{202E}').contains(&ch) {
        return false;
    }
    // Reject line separator and paragraph separator.
    if ch == '\u{2028}' || ch == '\u{2029}' {
        return false;
    }
    // Reject bidi isolate controls and other format characters.
    if ('\u{2066}'..='\u{206F}').contains(&ch) {
        return false;
    }
    // Reject BOM, object replacement, and interlinear annotations.
    if ch == '\u{FEFF}' || ch == '\u{FFFC}' {
        return false;
    }
    if ('\u{FFF9}'..='\u{FFFB}').contains(&ch) {
        return false;
    }
    // Reject Private Use Area (BMP and supplementary planes).
    if ('\u{E000}'..='\u{F8FF}').contains(&ch) {
        return false;
    }
    if ch >= '\u{F0000}' {
        return false;
    }
    true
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
