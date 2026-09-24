//! The translation of the mouse reports of the local terminal.
//!
//! The local terminal takes the mouse modes of the pane, so it sends its
//! mouse reports in the form that the pane asked for. A report counts the
//! cells of the local terminal. When the view of the local terminal
//! starts at an offset in the pane, the translation adds that offset, as
//! tmux does. A report outside the pane goes nowhere.
//!
//! Three forms exist. The columns and the rows count from 1.
//!
//! - SGR (private mode 1006): `CSI < Pb ; Px ; Py M`, or `m` for a
//!   release. The numbers are decimal.
//! - UTF-8 (private mode 1005): `CSI M` and three characters. Each
//!   character is a number plus 32.
//! - X10, the default form: `CSI M` and three bytes. Each byte is a
//!   number plus 32, so a column or a row stops at 223.
//!
//! A read of the local terminal can cut a report. The translator holds
//! the start of a cut report until the next read. It never holds a lone
//! ESC or `ESC [`: that is also the start of the Escape key.

use lptr_grid::mode;

/// The first byte of a control sequence.
const ESC: u8 = 0x1b;

/// The value that the X10 and UTF-8 forms add to each number.
const FORM_BASE: u32 = 32;

/// The largest character of the UTF-8 form: two bytes of UTF-8.
const UTF8_MAX: u32 = 0x7ff;

/// The form of the mouse reports of the local terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MouseEncoding {
    /// The default form: three bytes.
    X10,
    /// Three UTF-8 characters (private mode 1005).
    Utf8,
    /// Decimal numbers (private mode 1006).
    Sgr,
}

impl MouseEncoding {
    /// The form that the mode bits of a pane grid ask for.
    ///
    /// The answer is nothing while no mouse tracking mode is on. The SGR
    /// form wins over the UTF-8 form, as in xterm.
    pub fn of_modes(modes: u32) -> Option<Self> {
        let tracking = mode::MOUSE_NORMAL | mode::MOUSE_BUTTON_EVENT | mode::MOUSE_ANY_EVENT;
        if modes & tracking == 0 {
            return None;
        }
        Some(if modes & mode::MOUSE_SGR != 0 {
            Self::Sgr
        } else if modes & mode::MOUSE_UTF8 != 0 {
            Self::Utf8
        } else {
            Self::X10
        })
    }
}

/// The facts of a view that a translation needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MouseView {
    /// The pane column and the pane row at the top left of the view.
    pub offset: (u16, u16),
    /// The pane size: the columns and the rows.
    pub pane: (u16, u16),
    /// The form of the reports, or nothing while mouse tracking is off.
    pub encoding: Option<MouseEncoding>,
}

/// The translator of the keys of one attach.
#[derive(Debug, Default)]
pub struct MouseTranslator {
    /// The start of a report that the last read cut.
    held: Vec<u8>,
}

/// One mouse report of the local terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Report {
    /// The button and modifier part, as the form encodes it.
    button: u32,
    /// The column, from 1.
    col: u32,
    /// The row, from 1.
    row: u32,
    /// The final byte of an SGR report: `M` or `m`.
    last: u8,
}

/// What the bytes at one place hold.
enum Parsed {
    /// A whole report of this many bytes.
    Report(Report, usize),
    /// The start of a report that the bytes cut.
    Cut,
    /// No report.
    Nothing,
}

impl MouseTranslator {
    /// Build a translator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Translate the mouse reports in the keys of one read.
    ///
    /// The other keys pass unchanged. While mouse tracking is off, every
    /// byte passes unchanged.
    pub fn feed(&mut self, view: &MouseView, keys: &[u8]) -> Vec<u8> {
        let mut input = std::mem::take(&mut self.held);
        input.extend_from_slice(keys);
        let Some(encoding) = view.encoding else {
            return input;
        };
        let mut out = Vec::with_capacity(input.len());
        let mut at = 0;
        while at < input.len() {
            match parse(&input[at..], encoding) {
                Parsed::Report(report, length) => {
                    if let Some(bytes) = translate(report, view, encoding) {
                        out.extend_from_slice(&bytes);
                    }
                    at += length;
                }
                Parsed::Cut => {
                    self.held = input[at..].to_vec();
                    break;
                }
                Parsed::Nothing => {
                    out.push(input[at]);
                    at += 1;
                }
            }
        }
        out
    }
}

/// Read one report at the start of the bytes.
fn parse(bytes: &[u8], encoding: MouseEncoding) -> Parsed {
    match encoding {
        MouseEncoding::Sgr => parse_sgr(bytes),
        MouseEncoding::X10 => parse_x10(bytes),
        MouseEncoding::Utf8 => parse_utf8(bytes),
    }
}

/// Read one SGR report: `ESC [ < Pb ; Px ; Py M` or `m`.
fn parse_sgr(bytes: &[u8]) -> Parsed {
    let Some(body) = bytes.strip_prefix(&[ESC, b'[', b'<']) else {
        return Parsed::Nothing;
    };
    let Some(end) = body
        .iter()
        .position(|byte| !matches!(byte, b'0'..=b'9' | b';'))
    else {
        return Parsed::Cut;
    };
    let last = body[end];
    if !matches!(last, b'M' | b'm') {
        return Parsed::Nothing;
    }
    let numbers: Vec<Option<u32>> = body[..end]
        .split(|byte| *byte == b';')
        .map(|part| std::str::from_utf8(part).ok()?.parse().ok())
        .collect();
    match numbers[..] {
        [Some(button), Some(col), Some(row)] => Parsed::Report(
            Report {
                button,
                col,
                row,
                last,
            },
            3 + end + 1,
        ),
        _ => Parsed::Nothing,
    }
}

/// Read one X10 report: `ESC [ M` and three bytes.
fn parse_x10(bytes: &[u8]) -> Parsed {
    let Some(body) = bytes.strip_prefix(&[ESC, b'[', b'M']) else {
        return Parsed::Nothing;
    };
    let [button, col, row, ..] = *body else {
        return Parsed::Cut;
    };
    Parsed::Report(
        Report {
            button: u32::from(button),
            col: u32::from(col).saturating_sub(FORM_BASE),
            row: u32::from(row).saturating_sub(FORM_BASE),
            last: b'M',
        },
        6,
    )
}

/// Read one UTF-8 report: `ESC [ M` and three characters.
fn parse_utf8(bytes: &[u8]) -> Parsed {
    let Some(body) = bytes.strip_prefix(&[ESC, b'[', b'M']) else {
        return Parsed::Nothing;
    };
    let mut values = [0u32; 3];
    let mut at = 0;
    for value in &mut values {
        let Some(&first) = body.get(at) else {
            return Parsed::Cut;
        };
        let length = match first {
            0x00..=0x7f => 1,
            0xc0..=0xdf => 2,
            _ => return Parsed::Nothing,
        };
        let Some(part) = body.get(at..at + length) else {
            return Parsed::Cut;
        };
        let Some(character) = std::str::from_utf8(part)
            .ok()
            .and_then(|text| text.chars().next())
        else {
            return Parsed::Nothing;
        };
        *value = u32::from(character);
        at += length;
    }
    Parsed::Report(
        Report {
            button: values[0],
            col: values[1].saturating_sub(FORM_BASE),
            row: values[2].saturating_sub(FORM_BASE),
            last: b'M',
        },
        3 + at,
    )
}

/// Move one report into the pane, and encode it again.
///
/// The answer is nothing for a report outside the pane. It is also
/// nothing when the form cannot hold the report after the move.
fn translate(report: Report, view: &MouseView, encoding: MouseEncoding) -> Option<Vec<u8>> {
    if report.col == 0 || report.row == 0 {
        return None;
    }
    let col = report.col.checked_add(u32::from(view.offset.0))?;
    let row = report.row.checked_add(u32::from(view.offset.1))?;
    if col > u32::from(view.pane.0) || row > u32::from(view.pane.1) {
        return None;
    }
    match encoding {
        MouseEncoding::Sgr => {
            let mut out = format!("\x1b[<{};{col};{row}", report.button).into_bytes();
            out.push(report.last);
            Some(out)
        }
        MouseEncoding::X10 => {
            // One byte holds a number up to 223 plus 32.
            let col = u8::try_from(col + FORM_BASE).ok()?;
            let row = u8::try_from(row + FORM_BASE).ok()?;
            let button = u8::try_from(report.button).ok()?;
            Some(vec![ESC, b'[', b'M', button, col, row])
        }
        MouseEncoding::Utf8 => {
            let mut out = vec![ESC, b'[', b'M'];
            for value in [report.button, col + FORM_BASE, row + FORM_BASE] {
                if value > UTF8_MAX {
                    return None;
                }
                let character = char::from_u32(value)?;
                let mut buffer = [0u8; 4];
                out.extend_from_slice(character.encode_utf8(&mut buffer).as_bytes());
            }
            Some(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A view of a 100 by 30 pane at an offset, in one form.
    fn view(offset: (u16, u16), encoding: MouseEncoding) -> MouseView {
        MouseView {
            offset,
            pane: (100, 30),
            encoding: Some(encoding),
        }
    }

    /// The reports of each form move by the offset of the view.
    ///
    /// The keys around a report pass unchanged. A report outside the pane
    /// goes nowhere. A report that one read cut comes whole with the next
    /// read. A lone ESC passes at once. Without mouse tracking every byte
    /// passes unchanged. The modes pick the form.
    ///
    /// Falsification: let `translate` skip the offset. The SGR click then
    /// reaches the pane at the local cell, and its assertion goes RED.
    #[test]
    fn reports_move_by_the_offset() {
        let mut keys = MouseTranslator::new();
        let sgr = view((40, 10), MouseEncoding::Sgr);
        assert_eq!(
            keys.feed(&sgr, b"a\x1b[<0;5;3Mb\x1b[<0;5;3m\x1b[<64;1;1M"),
            b"a\x1b[<0;45;13Mb\x1b[<0;45;13m\x1b[<64;41;11M".to_vec()
        );
        assert_eq!(
            keys.feed(&sgr, b"\x1b[<0;61;3M"),
            b"".to_vec(),
            "past the pane"
        );
        assert_eq!(
            keys.feed(&sgr, b"\x1b[<0;5;21M"),
            b"".to_vec(),
            "below the pane"
        );
        assert_eq!(
            keys.feed(&sgr, b"\x1b[<0;5"),
            b"".to_vec(),
            "a cut report waits"
        );
        assert_eq!(keys.feed(&sgr, b";3M"), b"\x1b[<0;45;13M".to_vec());
        assert_eq!(keys.feed(&sgr, b"\x1b"), b"\x1b".to_vec(), "the Escape key");
        assert_eq!(
            keys.feed(&sgr, b"\x1b[<a\x1b[A"),
            b"\x1b[<a\x1b[A".to_vec(),
            "no report"
        );

        let x10 = view((40, 10), MouseEncoding::X10);
        assert_eq!(
            keys.feed(&x10, &[ESC, b'[', b'M', 32, 37, 35, b'x']),
            vec![ESC, b'[', b'M', 32, 77, 45, b'x']
        );
        assert_eq!(keys.feed(&x10, &[ESC, b'[', b'M', 32]), b"".to_vec());
        assert_eq!(
            keys.feed(&x10, &[37, 35]),
            vec![ESC, b'[', b'M', 32, 77, 45]
        );
        let wide = MouseView {
            offset: (220, 0),
            pane: (300, 30),
            encoding: Some(MouseEncoding::X10),
        };
        assert_eq!(
            keys.feed(&wide, &[ESC, b'[', b'M', 32, 42, 35]),
            b"".to_vec(),
            "the X10 form stops at column 223"
        );

        let utf8 = MouseView {
            offset: (200, 0),
            pane: (300, 30),
            encoding: Some(MouseEncoding::Utf8),
        };
        let mut expected = vec![ESC, b'[', b'M', 32];
        expected.extend_from_slice("\u{ed}".as_bytes());
        expected.push(35);
        assert_eq!(keys.feed(&utf8, &[ESC, b'[', b'M', 32, 37, 35]), expected);

        let off = MouseView::default();
        assert_eq!(
            keys.feed(&off, b"\x1b[<0;5;3M"),
            b"\x1b[<0;5;3M".to_vec(),
            "no tracking, no translation"
        );

        assert_eq!(MouseEncoding::of_modes(0), None);
        assert_eq!(
            MouseEncoding::of_modes(mode::MOUSE_NORMAL),
            Some(MouseEncoding::X10)
        );
        assert_eq!(
            MouseEncoding::of_modes(mode::MOUSE_ANY_EVENT | mode::MOUSE_UTF8),
            Some(MouseEncoding::Utf8)
        );
        assert_eq!(
            MouseEncoding::of_modes(mode::MOUSE_BUTTON_EVENT | mode::MOUSE_UTF8 | mode::MOUSE_SGR),
            Some(MouseEncoding::Sgr)
        );
    }
}
