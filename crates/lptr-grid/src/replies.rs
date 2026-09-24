//! The answers to the queries of a program: DA1, DA2, DSR, CPR, DECRQM,
//! XTVERSION, and the text area size.
//!
//! The holder writes these bytes to the pseudo-terminal. No other
//! terminal answers for the pane.

use crate::screen::{
    CursorShape, MODE_APP_CURSOR, MODE_BLINKING, MODE_BLINKING_SET, MODE_CURSOR, MODE_FOCUS,
    MODE_INSERT, MODE_MOUSE_ANY, MODE_MOUSE_BUTTON, MODE_MOUSE_SGR, MODE_MOUSE_STANDARD,
    MODE_MOUSE_UTF8, MODE_NEW_LINE, MODE_ORIGIN, MODE_PASTE, MODE_SYNC, MODE_WRAP, Screen,
};

/// Writes `n` in decimal.
pub(crate) fn push_num(out: &mut Vec<u8>, n: usize) {
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    let mut n = n;
    loop {
        i -= 1;
        digits[i] = b'0' + u8::try_from(n % 10).unwrap_or(0);
        n /= 10;
        if n == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[i..]);
}

/// DA1: a VT100 with the advanced video option.
pub(crate) fn primary_attributes(out: &mut Vec<u8>) {
    out.extend_from_slice(b"\x1b[?1;2c");
}

/// DA2: the LoopTier terminal ID 76 (the letter L), version 0.
pub(crate) fn secondary_attributes(out: &mut Vec<u8>) {
    out.extend_from_slice(b"\x1b[>76;0;0c");
}

/// DSR 5: the terminal is in order.
pub(crate) fn status(out: &mut Vec<u8>) {
    out.extend_from_slice(b"\x1b[0n");
}

/// DSR 6 (CPR): the cursor row and column, counted from 1.
///
/// The column of a pending wrap is one past the last column.
pub(crate) fn cursor_position(out: &mut Vec<u8>, screen: &Screen) {
    out.extend_from_slice(b"\x1b[");
    push_num(out, screen.cy + 1);
    out.push(b';');
    push_num(out, screen.cx + 1);
    out.push(b'R');
}

/// XTVERSION: the name and the version of this crate.
pub(crate) fn version(out: &mut Vec<u8>) {
    out.extend_from_slice(b"\x1bP>|lptr-grid(");
    out.extend_from_slice(env!("CARGO_PKG_VERSION").as_bytes());
    out.extend_from_slice(b")\x1b\\");
}

/// CSI 18 t and 19 t: the size of the text area in cells.
pub(crate) fn text_area_size(out: &mut Vec<u8>, code: usize, screen: &Screen) {
    out.extend_from_slice(b"\x1b[");
    push_num(out, code);
    out.push(b';');
    push_num(out, screen.rows);
    out.push(b';');
    push_num(out, screen.cols);
    out.push(b't');
}

/// Encodes a DECRQM state: 1 set, 2 reset, 4 always reset, 0 unknown.
fn mode_report(out: &mut Vec<u8>, private: bool, mode: usize, state: usize) {
    out.extend_from_slice(if private { b"\x1b[?" } else { b"\x1b[" });
    push_num(out, mode);
    out.push(b';');
    push_num(out, state);
    out.extend_from_slice(b"$y");
}

fn flag_state(screen: &Screen, mode: u32) -> usize {
    if screen.modes & mode != 0 { 1 } else { 2 }
}

/// DECRQM for an ANSI mode.
pub(crate) fn ansi_mode(out: &mut Vec<u8>, screen: &Screen, mode: u16) {
    if mode == 0 {
        return;
    }
    let state = match mode {
        4 => flag_state(screen, MODE_INSERT),
        20 => flag_state(screen, MODE_NEW_LINE),
        _ => 0,
    };
    mode_report(out, false, usize::from(mode), state);
}

/// DECRQM for a private mode.
pub(crate) fn private_mode(out: &mut Vec<u8>, screen: &Screen, mode: u16) {
    if mode == 0 {
        return;
    }
    let state = match mode {
        1 => flag_state(screen, MODE_APP_CURSOR),
        3 => 4,
        6 => flag_state(screen, MODE_ORIGIN),
        7 => flag_state(screen, MODE_WRAP),
        12 => {
            let known =
                screen.shape != CursorShape::Default || screen.modes & MODE_BLINKING_SET != 0;
            if known {
                flag_state(screen, MODE_BLINKING)
            } else {
                2
            }
        }
        25 => flag_state(screen, MODE_CURSOR),
        47 | 1047 | 1049 => {
            if screen.alternate_on() {
                1
            } else {
                2
            }
        }
        1000 => flag_state(screen, MODE_MOUSE_STANDARD),
        1002 => flag_state(screen, MODE_MOUSE_BUTTON),
        1003 => flag_state(screen, MODE_MOUSE_ANY),
        1004 => flag_state(screen, MODE_FOCUS),
        1005 => flag_state(screen, MODE_MOUSE_UTF8),
        1006 => flag_state(screen, MODE_MOUSE_SGR),
        2004 => flag_state(screen, MODE_PASTE),
        2026 => flag_state(screen, MODE_SYNC),
        _ => 0,
    };
    mode_report(out, true, usize::from(mode), state);
}

#[cfg(test)]
mod tests {
    use super::push_num;

    #[test]
    fn numbers() {
        for n in [0, 7, 10, 65535, usize::MAX] {
            let mut out = Vec::new();
            push_num(&mut out, n);
            assert_eq!(out, n.to_string().into_bytes());
        }
    }
}
