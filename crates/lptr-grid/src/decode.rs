//! The decoder: the `vte` parser, the callbacks that call the screen, and
//! the record of an unfinished escape sequence.
//!
//! The parser hides its state. A snapshot must still leave a new grid in
//! the same parser state, because the next output can finish a sequence
//! that started before the snapshot. The decoder thus keeps the bytes of
//! the open sequence itself. It feeds the parser one byte at a time
//! inside a sequence, and one run at a time between sequences.
//!
//! Two rules differ from tmux on purpose. Any ESC ends a DCS string, as in
//! the parser and in xterm; tmux keeps an ESC that no `\` follows in the
//! string. tmux ends a string after 5 seconds, but the grid has no clock,
//! so with the tmux rule one stray DCS could hide all later output. And a
//! stray C1 byte has no effect, where tmux prints U+FFFD.

use vte::{Params, Parser, Perform};

use crate::Replies;
use crate::cell::{
    ALL_UNDERLINES, BLINK, BOLD, Color, DIM, HIDDEN, ITALIC, OVERLINE, REVERSE, STRIKE, Style,
    UNDERLINE, UNDERLINE_CURLY, UNDERLINE_DASHED, UNDERLINE_DOTTED, UNDERLINE_DOUBLE,
};
use crate::replies;
use crate::screen::{Charset, Screen};

/// The bound of the OSC string buffer of the parser, in bytes. A longer
/// OSC string keeps its first bytes; the parser drops the rest.
pub(crate) const OSC_MAX: usize = 4096;

/// The most parameters of an OSC string that the parser records: the
/// `MAX_OSC_PARAMS` of `vte` 0.15.0. A `;` past them has no effect.
pub(crate) const OSC_PARAMS: usize = 16;

/// The most header bytes of an escape sequence. A longer sequence has no
/// effect, as tmux drops a sequence with more than 63 parameter bytes.
const SEQ_MAX: usize = 64;

/// The escape byte.
const ESC: u8 = 0x1b;

/// The state of the callbacks between two parser calls.
#[derive(Default)]
struct Flags {
    /// The parser is inside the name of `ESC k`. tmux reads that name as
    /// a window name; this grid drops it.
    swallow: bool,
    /// The open sequence was too long. The decoder drops its bytes, and
    /// its dispatch has no effect.
    discard: bool,
}

/// What one byte in a sequence did.
#[derive(Clone, Copy, Default)]
struct Signals {
    /// The sequence ended and the parser is back in the ground state.
    ended: bool,
    /// The byte was a control character that the screen executed.
    executed: bool,
    /// A DCS string reached its body.
    hooked: bool,
}

/// The parser and the record of the open sequence.
pub(crate) struct Decoder {
    parser: Parser<OSC_MAX>,
    flags: Flags,
    /// The bytes of the open escape sequence, from its ESC. A new grid that
    /// reads them is in the same parser state.
    pending: Vec<u8>,
    /// The OSC body bytes in `pending` that count against `OSC_MAX`.
    osc_len: usize,
    /// The `;` bytes in `pending` that count against `OSC_PARAMS`.
    osc_params: usize,
    /// The open sequence is a DCS string in its body.
    dcs_body: bool,
    /// A copy of the bytes that the parser holds. They start a UTF-8
    /// character that the end of the input cut.
    partial: Vec<u8>,
}

impl Decoder {
    /// A decoder in the ground state.
    pub(crate) fn new() -> Decoder {
        Decoder {
            parser: Parser::<OSC_MAX>::new_with_size(),
            flags: Flags::default(),
            pending: Vec::new(),
            osc_len: 0,
            osc_params: 0,
            dcs_body: false,
            partial: Vec::new(),
        }
    }

    /// Parses `bytes` and applies them to `screen`. The answers to queries
    /// and the bells go into `replies`.
    pub(crate) fn feed(&mut self, screen: &mut Screen, bytes: &[u8], replies: &mut Replies) {
        let mut rest = bytes;
        while !rest.is_empty() {
            if self.pending.is_empty() {
                // The ground state: one run up to the next ESC.
                let at = rest.iter().position(|&b| b == ESC);
                let (run, after) = rest.split_at(at.unwrap_or(rest.len()));
                self.advance(screen, run, replies);
                self.partial = held_back(&self.partial, run);
                if at.is_none() {
                    return;
                }
                self.begin(screen, replies);
                rest = after.get(1..).unwrap_or_default();
            } else if let Some((&byte, after)) = rest.split_first() {
                rest = after;
                if byte == ESC {
                    self.begin(screen, replies);
                    continue;
                }
                if self.flags.discard {
                    self.discard(screen, byte, replies);
                    continue;
                }
                let signals = self.advance(screen, &[byte], replies);
                self.track(byte, signals);
            }
        }
    }

    /// The bytes that the buffers of the decoder hold.
    pub(crate) fn heap_bytes(&self) -> usize {
        self.pending.capacity() + self.partial.capacity()
    }

    /// The bytes that bring a new parser into the state of this one.
    pub(crate) fn tail(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.flags.swallow {
            out.extend_from_slice(b"\x1bk");
        }
        out.extend_from_slice(&self.pending);
        out.extend_from_slice(&self.partial);
        out
    }

    fn advance(&mut self, screen: &mut Screen, bytes: &[u8], replies: &mut Replies) -> Signals {
        let mut performer = Performer {
            screen,
            flags: &mut self.flags,
            replies,
            signals: Signals::default(),
        };
        self.parser.advance(&mut performer, bytes);
        performer.signals
    }

    /// Feeds an ESC byte. It starts a new sequence in every parser state.
    fn begin(&mut self, screen: &mut Screen, replies: &mut Replies) {
        self.advance(screen, &[ESC], replies);
        // The ESC also ends a cut character in the parser.
        self.partial.clear();
        self.pending.clear();
        self.pending.push(ESC);
        self.osc_len = 0;
        self.osc_params = 0;
        self.dcs_body = false;
        self.flags.swallow = false;
        self.flags.discard = false;
    }

    /// Records one byte of the open sequence.
    ///
    /// The record keeps only the bytes that change the parser state. The
    /// control characters that the screen executed stay out, because a new
    /// grid must not execute them a second time.
    fn track(&mut self, byte: u8, signals: Signals) {
        if signals.ended {
            self.pending.clear();
            return;
        }
        let kind = self.pending.get(1).copied();
        // A final byte ends every CSI sequence, also a sequence that the
        // parser ignores without a callback.
        if kind == Some(b'[') && (0x40..=0x7e).contains(&byte) && !signals.executed {
            self.pending.clear();
            return;
        }
        if signals.executed {
            return;
        }
        if signals.hooked {
            self.pending.push(byte);
            self.dcs_body = true;
            return;
        }
        match kind {
            // The byte after ESC selects the kind of the sequence. The
            // parser ignores DEL and the bytes above 0x7F here.
            None => {
                if (0x20..=0x7e).contains(&byte) {
                    self.pending.push(byte);
                }
            }
            // The record takes the bytes that the parser keeps. The body
            // bytes stop at `OSC_MAX`. The `;` bytes stop at `OSC_PARAMS`.
            // Thus the record of an open OSC string has a bound.
            Some(b']') => {
                let ignored = matches!(byte, 0x00..=0x06 | 0x08..=0x17 | 0x19 | 0x1c..=0x1f);
                if ignored || self.osc_len >= OSC_MAX {
                    return;
                }
                if byte != b';' {
                    self.pending.push(byte);
                    self.osc_len += 1;
                } else if self.osc_params < OSC_PARAMS {
                    self.pending.push(byte);
                    self.osc_params += 1;
                }
            }
            // The parser ignores the body of SOS, PM, and APC.
            Some(b'X' | b'^' | b'_') => {}
            // The screen ignores the body of a DCS string.
            Some(b'P') if self.dcs_body => {}
            Some(_) => {
                if self.pending.len() < SEQ_MAX {
                    self.pending.push(byte);
                } else {
                    self.overflow();
                }
            }
        }
    }

    /// Starts to drop a sequence that is too long.
    ///
    /// The record becomes a fixed sequence one byte longer than the limit.
    /// A new grid that reads it drops the sequence too. The parser of the
    /// new grid can be in another state of the same kind of sequence. The
    /// difference has no effect. Only control characters and the
    /// end of the sequence reach the parser from here on.
    fn overflow(&mut self) {
        self.flags.discard = true;
        let kind = self
            .pending
            .get(1)
            .copied()
            .filter(|k| matches!(k, b'[' | b'P'))
            .unwrap_or(b' ');
        let filler = if kind == b' ' { b' ' } else { b';' };
        self.pending.clear();
        self.pending.push(ESC);
        self.pending.push(kind);
        self.pending.resize(SEQ_MAX + 1, filler);
    }

    /// Handles one byte of a dropped sequence. The parser gets the control
    /// characters, which it executes or ignores as usual, and the byte that
    /// ends the sequence. The other bytes go away.
    fn discard(&mut self, screen: &mut Screen, byte: u8, replies: &mut Replies) {
        let kind = self.pending.get(1).copied();
        let ends = match byte {
            0x18 | 0x1a => true,
            0x40..=0x7e if kind == Some(b'[') => true,
            0x30..=0x7e => !matches!(kind, Some(b'[' | b'P')),
            _ => false,
        };
        let control = matches!(byte, 0x00..=0x17 | 0x19 | 0x1c..=0x1f);
        if ends || control {
            self.advance(screen, &[byte], replies);
        }
        if ends {
            self.pending.clear();
            self.flags.discard = false;
        }
    }
}

/// The bytes that the parser holds after the run `run`, when it held
/// `before` ahead of the run.
///
/// The parser keeps the start of a character that the end of its input
/// cuts. Such a start has at most three bytes. It begins with a lead byte,
/// and a lead byte always starts a new character, also after bad bytes.
/// The last three bytes of the input thus give the held bytes.
fn held_back(before: &[u8], run: &[u8]) -> Vec<u8> {
    let mut tail = before.to_vec();
    tail.extend_from_slice(&run[run.len().saturating_sub(3)..]);
    let keep = incomplete_tail(&tail);
    tail.split_off(tail.len() - keep)
}

/// The number of bytes at the end of `bytes` that start a UTF-8 character
/// without its end.
fn incomplete_tail(bytes: &[u8]) -> usize {
    let n = bytes.len();
    for k in 1..=n.min(3) {
        let lead = bytes[n - k];
        if lead & 0xc0 == 0x80 {
            continue;
        }
        return match std::str::from_utf8(&bytes[n - k..]) {
            Err(e) if e.error_len().is_none() && e.valid_up_to() == 0 => k,
            _ => 0,
        };
    }
    0
}

/// One parameter of a CSI sequence.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Arg {
    /// No value.
    Missing,
    /// A plain number. The parser reads an empty parameter as 0.
    Num(u16),
    /// A group with sub-parameters (the `:` form).
    Sub,
}

/// The parameters of a CSI sequence in groups.
struct Args<'a> {
    groups: [&'a [u16]; 32],
    len: usize,
}

impl<'a> Args<'a> {
    fn new(params: &'a Params) -> Args<'a> {
        let mut groups: [&[u16]; 32] = [&[]; 32];
        let mut len = 0;
        for group in params.iter() {
            if let Some(slot) = groups.get_mut(len) {
                *slot = group;
                len += 1;
            }
        }
        Args { groups, len }
    }

    fn get(&self, i: usize) -> Arg {
        if i >= self.len {
            return Arg::Missing;
        }
        match self.groups.get(i) {
            Some([value]) => Arg::Num(*value),
            Some([]) | None => Arg::Missing,
            Some(_) => Arg::Sub,
        }
    }

    /// A count: a missing value or 0 means 1. A group gives `None`, and
    /// the command then has no effect.
    fn count(&self, i: usize) -> Option<usize> {
        match self.get(i) {
            Arg::Missing | Arg::Num(0) => Some(1),
            Arg::Num(v) => Some(usize::from(v)),
            Arg::Sub => None,
        }
    }

    /// A number: a missing value means 0.
    fn number(&self, i: usize) -> Option<u16> {
        match self.get(i) {
            Arg::Missing => Some(0),
            Arg::Num(v) => Some(v),
            Arg::Sub => None,
        }
    }
}

/// The callbacks of the parser.
struct Performer<'a> {
    screen: &'a mut Screen,
    flags: &'a mut Flags,
    replies: &'a mut Replies,
    signals: Signals,
}

impl Perform for Performer<'_> {
    fn print(&mut self, c: char) {
        // tmux drops DEL. C1 controls come here only as a cut character.
        if self.flags.swallow || c == '\u{7f}' || ('\u{80}'..='\u{9f}').contains(&c) {
            return;
        }
        self.screen.print(c);
    }

    fn execute(&mut self, byte: u8) {
        match byte {
            0x18 | 0x1a => {
                self.signals.ended = true;
                self.flags.swallow = false;
                self.screen.clear_last();
                return;
            }
            // A stray C1 byte has no effect.
            0x80..=0xff => return,
            _ => {}
        }
        self.signals.executed = true;
        if self.flags.swallow {
            return;
        }
        self.screen.clear_last();
        let bg = self.screen.pen.style.bg;
        match byte {
            0x07 => self.replies.bells = self.replies.bells.saturating_add(1),
            0x08 => self.screen.backspace(),
            0x09 => self.screen.tab(),
            0x0a..=0x0c => self.screen.new_line(bg),
            0x0d => self.screen.carriage_return(),
            0x0e => self.screen.shift(true),
            0x0f => self.screen.shift(false),
            _ => {}
        }
    }

    fn hook(&mut self, _params: &Params, _intermediates: &[u8], _ignore: bool, _action: char) {
        self.signals.hooked = true;
        self.screen.clear_last();
    }

    fn unhook(&mut self) {
        self.signals.ended = true;
    }

    fn osc_dispatch(&mut self, params: &[&[u8]], _bell_terminated: bool) {
        self.signals.ended = true;
        self.screen.clear_last();
        if !std::mem::take(&mut self.flags.discard) {
            osc(self.screen, params);
        }
    }

    fn csi_dispatch(&mut self, params: &Params, intermediates: &[u8], ignore: bool, action: char) {
        self.signals.ended = true;
        let discard = std::mem::take(&mut self.flags.discard);
        if !(ignore || discard) {
            self.csi(&Args::new(params), intermediates, action);
        }
        self.screen.clear_last();
    }

    fn esc_dispatch(&mut self, intermediates: &[u8], ignore: bool, byte: u8) {
        self.signals.ended = true;
        let discard = std::mem::take(&mut self.flags.discard);
        if !(ignore || discard) {
            self.esc(intermediates, byte);
        }
        self.screen.clear_last();
    }
}

impl Performer<'_> {
    fn esc(&mut self, intermediates: &[u8], byte: u8) {
        let bg = self.screen.pen.style.bg;
        let screen = &mut *self.screen;
        match (intermediates, byte) {
            ([], b'7') => screen.save_cursor(),
            ([], b'8') => screen.restore_cursor(),
            ([], b'=') => screen.set_keypad(true),
            ([], b'>') => screen.set_keypad(false),
            ([], b'D') => screen.linefeed(false, bg),
            ([], b'E') => {
                screen.carriage_return();
                screen.linefeed(false, bg);
            }
            ([], b'H') => screen.set_tab_stop(),
            ([], b'M') => screen.reverse_index(bg),
            ([], b'c') => screen.reset(),
            ([], b'k') => self.flags.swallow = true,
            ([b'('], b'0') => screen.designate(false, Charset::DecSpecial),
            ([b'('], b'B') => screen.designate(false, Charset::Ascii),
            ([b')'], b'0') => screen.designate(true, Charset::DecSpecial),
            ([b')'], b'B') => screen.designate(true, Charset::Ascii),
            _ => {}
        }
    }

    fn csi(&mut self, args: &Args<'_>, intermediates: &[u8], action: char) {
        let bg = self.screen.pen.style.bg;
        let screen = &mut *self.screen;
        let out = &mut self.replies.bytes;
        match (intermediates, action) {
            ([], '@') => {
                if let Some(n) = args.count(0) {
                    screen.insert_chars(n, bg);
                }
            }
            ([], 'A') => {
                if let Some(n) = args.count(0) {
                    screen.cursor_up(n);
                }
            }
            ([], 'B') => {
                if let Some(n) = args.count(0) {
                    screen.cursor_down(n);
                }
            }
            ([], 'C') => {
                if let Some(n) = args.count(0) {
                    screen.cursor_forward(n);
                }
            }
            ([], 'D') => {
                if let Some(n) = args.count(0) {
                    screen.cursor_back(n);
                }
            }
            ([], 'E') => {
                if let Some(n) = args.count(0) {
                    screen.carriage_return();
                    screen.cursor_down(n);
                }
            }
            ([], 'F') => {
                if let Some(n) = args.count(0) {
                    screen.carriage_return();
                    screen.cursor_up(n);
                }
            }
            ([], 'G' | '`') => {
                if let Some(n) = args.count(0) {
                    screen.cursor_move(Some(n - 1), None, true);
                }
            }
            ([], 'H' | 'f') => {
                if let (Some(row), Some(col)) = (args.count(0), args.count(1)) {
                    screen.cursor_move(Some(col - 1), Some(row - 1), true);
                }
            }
            ([], 'J') => {
                if let Some(mode) = args.number(0) {
                    screen.erase_display(mode, args.number(1).unwrap_or(1), bg);
                }
            }
            ([], 'K') => {
                if let Some(m) = args.number(0) {
                    screen.erase_line(m, bg);
                }
            }
            ([], 'L') => {
                if let Some(n) = args.count(0) {
                    screen.insert_lines(n, bg);
                }
            }
            ([], 'M') => {
                if let Some(n) = args.count(0) {
                    screen.delete_lines(n, bg);
                }
            }
            ([], 'P') => {
                if let Some(n) = args.count(0) {
                    screen.delete_chars(n, bg);
                }
            }
            ([], 'S') => {
                if let Some(n) = args.count(0) {
                    screen.scroll_up(n, bg);
                }
            }
            ([], 'T') => {
                if let Some(n) = args.count(0) {
                    screen.scroll_down(n, bg);
                }
            }
            ([], 'X') => {
                if let Some(n) = args.count(0) {
                    screen.erase_chars(n, bg);
                }
            }
            ([], 'Z') => {
                if let Some(n) = args.count(0) {
                    screen.back_tab(n);
                }
            }
            ([], 'b') => {
                if let Some(n) = args.count(0) {
                    screen.repeat(n);
                }
            }
            ([], 'c') => {
                if args.number(0) == Some(0) {
                    replies::primary_attributes(out);
                }
            }
            ([], 'd') => {
                if let Some(n) = args.count(0) {
                    screen.cursor_move(None, Some(n - 1), true);
                }
            }
            ([], 'g') => match args.number(0) {
                Some(0) => screen.clear_tab_stop(),
                Some(3) => screen.clear_all_tab_stops(),
                _ => {}
            },
            ([], 'h' | 'l') => {
                for i in 0..args.len {
                    if let Arg::Num(mode) = args.get(i) {
                        screen.set_ansi_mode(mode, action == 'h');
                    }
                }
            }
            ([], 'm') => sgr(&mut screen.pen.style, args),
            ([], 'n') => match args.number(0) {
                Some(5) => replies::status(out),
                Some(6) => replies::cursor_position(out, screen),
                _ => {}
            },
            ([], 'r') => {
                let bottom = match args.get(1) {
                    Arg::Missing | Arg::Num(0) => Some(screen.rows),
                    Arg::Num(v) => Some(usize::from(v)),
                    Arg::Sub => None,
                };
                if let (Some(top), Some(bottom)) = (args.count(0), bottom) {
                    screen.set_region(top, bottom);
                }
            }
            ([], 's') => screen.save_cursor(),
            ([], 'u') => screen.restore_cursor(),
            ([], 't') => window_ops(screen, args, out),
            ([b'>'], 'c') => {
                if args.number(0) == Some(0) {
                    replies::secondary_attributes(out);
                }
            }
            ([b'>'], 'q') => {
                if args.number(0) == Some(0) {
                    replies::version(out);
                }
            }
            ([b'?'], 'h' | 'l') => {
                for i in 0..args.len {
                    if let Arg::Num(mode) = args.get(i) {
                        screen.set_private_mode(mode, action == 'h');
                    }
                }
            }
            ([b'$'], 'p') => {
                if let Some(m) = args.number(0) {
                    replies::ansi_mode(out, screen, m);
                }
            }
            ([b'?', b'$'], 'p') => {
                if let Some(m) = args.number(0) {
                    replies::private_mode(out, screen, m);
                }
            }
            // The private wrap sequence of a snapshot (see the crate doc).
            ([b'='], 'z') => {
                for i in 0..args.len {
                    if let Arg::Num(row) = args.get(i) {
                        screen.mark_wrapped(usize::from(row));
                    }
                }
            }
            ([b' '], 'q') => {
                if let Some(n) = args.number(0) {
                    screen.set_cursor_style(n);
                }
            }
            _ => {}
        }
    }
}

/// CSI t: the window operations. Only the title stack and the size
/// reports have an effect. The other operations take their parameters as
/// tmux does, so a list of several operations stays in step.
fn window_ops(screen: &mut Screen, args: &Args<'_>, out: &mut Vec<u8>) {
    let mut i = 0;
    loop {
        let Arg::Num(op) = args.get(i) else {
            return;
        };
        match op {
            3 | 4 | 8 => {
                for _ in 0..2 {
                    i += 1;
                    if !matches!(args.get(i), Arg::Num(_)) {
                        return;
                    }
                }
            }
            9 | 10 => {
                i += 1;
                if !matches!(args.get(i), Arg::Num(_)) {
                    return;
                }
            }
            18 => replies::text_area_size(out, 8, screen),
            19 => replies::text_area_size(out, 9, screen),
            22 | 23 => {
                i += 1;
                match args.get(i) {
                    Arg::Num(0 | 2) if op == 22 => screen.push_title(),
                    Arg::Num(0 | 2) => screen.pop_title(),
                    Arg::Num(_) => {}
                    _ => return,
                }
            }
            _ => {}
        }
        i += 1;
    }
}

/// OSC 0 and 2 set the title; OSC 7 sets the working directory. The
/// other OSC numbers have no effect.
fn osc(screen: &mut Screen, params: &[&[u8]]) {
    let Some(first) = params.first() else {
        return;
    };
    if first.is_empty() || !first.iter().all(u8::is_ascii_digit) {
        return;
    }
    let number = first.iter().fold(0_u32, |n, d| {
        n.saturating_mul(10).saturating_add(u32::from(d - b'0'))
    });
    let rest = params.get(1..).unwrap_or_default();
    match number {
        0 | 2 => screen.set_title(clean_text(rest)),
        7 => screen.set_path(clean_text(rest)),
        _ => {}
    }
}

/// Joins the OSC parameters with `;` and keeps the valid UTF-8 without
/// control characters.
fn clean_text(parts: &[&[u8]]) -> String {
    let mut bytes = Vec::new();
    for (k, part) in parts.iter().enumerate() {
        if k > 0 {
            bytes.push(b';');
        }
        bytes.extend_from_slice(part);
    }
    let valid = match std::str::from_utf8(&bytes) {
        Ok(text) => text,
        Err(e) => std::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or_default(),
    };
    valid.chars().filter(|c| !c.is_control()).collect()
}

/// SGR: changes the style of the pen.
///
/// The rules follow tmux, also in its odd cases. A direct color with a
/// value above 255 has no effect. Its values then count as SGR codes.
fn sgr(style: &mut Style, args: &Args<'_>) {
    let mut i = 0;
    while i < args.len {
        let group = args.groups.get(i).copied().unwrap_or_default();
        if group.len() > 1 {
            sgr_group(style, group);
            i += 1;
            continue;
        }
        let code = group.first().copied().unwrap_or(0);
        if matches!(code, 38 | 48 | 58) {
            i += 1;
            match args.get(i) {
                Arg::Num(2) => {
                    if let (Arg::Num(r), Arg::Num(g), Arg::Num(b)) =
                        (args.get(i + 1), args.get(i + 2), args.get(i + 3))
                        && let Some(color) = rgb(r, g, b)
                    {
                        set_color(style, code, color);
                        i += 3;
                    }
                }
                Arg::Num(5) => {
                    set_palette(style, code, args.get(i + 1));
                    i += 1;
                }
                _ => {}
            }
            i += 1;
            continue;
        }
        let a = &mut style.attr;
        match code {
            0 => *style = Style::default(),
            1 => *a |= BOLD,
            2 => *a |= DIM,
            3 => *a |= ITALIC,
            4 => *a = (*a & !ALL_UNDERLINES) | UNDERLINE,
            5 | 6 => *a |= BLINK,
            7 => *a |= REVERSE,
            8 => *a |= HIDDEN,
            9 => *a |= STRIKE,
            21 => *a = (*a & !ALL_UNDERLINES) | UNDERLINE_DOUBLE,
            22 => *a &= !(BOLD | DIM),
            23 => *a &= !ITALIC,
            24 => *a &= !ALL_UNDERLINES,
            25 => *a &= !BLINK,
            27 => *a &= !REVERSE,
            28 => *a &= !HIDDEN,
            29 => *a &= !STRIKE,
            30..=37 => style.fg = Color::Basic(small(code - 30)),
            39 => style.fg = Color::Default,
            40..=47 => style.bg = Color::Basic(small(code - 40)),
            49 => style.bg = Color::Default,
            53 => *a |= OVERLINE,
            55 => *a &= !OVERLINE,
            59 => style.us = Color::Default,
            90..=97 => style.fg = Color::Bright(small(code - 90)),
            100..=107 => style.bg = Color::Bright(small(code - 100)),
            _ => {}
        }
        i += 1;
    }
}

/// An SGR group in the `:` form: an underline style or a color.
fn sgr_group(style: &mut Style, p: &[u16]) {
    if p.len() >= 8 {
        return;
    }
    let n = p.len();
    let at = |i: usize| p.get(i).copied().unwrap_or(0);
    if at(0) == 4 {
        if n != 2 {
            return;
        }
        let underline = match at(1) {
            0 => 0,
            1 => UNDERLINE,
            2 => UNDERLINE_DOUBLE,
            3 => UNDERLINE_CURLY,
            4 => UNDERLINE_DOTTED,
            5 => UNDERLINE_DASHED,
            _ => return,
        };
        style.attr = (style.attr & !ALL_UNDERLINES) | underline;
        return;
    }
    let which = at(0);
    if n < 2 || !matches!(which, 38 | 48 | 58) {
        return;
    }
    match at(1) {
        2 if n >= 3 => {
            // `38:2:r:g:b`, or `38:2:space:r:g:b` with a color space.
            let first = if n == 5 { 2 } else { 3 };
            if n < first + 3 {
                return;
            }
            if let Some(color) = rgb(at(first), at(first + 1), at(first + 2)) {
                set_color(style, which, color);
            }
        }
        5 if n >= 3 => set_palette(style, which, Arg::Num(at(2))),
        _ => {}
    }
}

fn small(n: u16) -> u8 {
    u8::try_from(n).unwrap_or(0)
}

fn rgb(r: u16, g: u16, b: u16) -> Option<Color> {
    Some(Color::Rgb(
        u8::try_from(r).ok()?,
        u8::try_from(g).ok()?,
        u8::try_from(b).ok()?,
    ))
}

fn set_color(style: &mut Style, which: u16, color: Color) {
    match which {
        38 => style.fg = color,
        48 => style.bg = color,
        _ => style.us = color,
    }
}

/// Sets a palette color. A missing or wrong index gives the default color
/// of the text or the background, as in tmux.
fn set_palette(style: &mut Style, which: u16, index: Arg) {
    match index {
        Arg::Num(n) if n <= 255 => set_color(style, which, Color::Palette(small(n))),
        _ if which != 58 => set_color(style, which, Color::Default),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::{held_back, incomplete_tail};

    #[test]
    fn held_bytes_follow_the_parser() {
        assert_eq!(held_back(b"", b"\xf1\xd1"), b"\xd1");
        assert_eq!(held_back(b"\xe4", b"\xb8"), b"\xe4\xb8");
        assert_eq!(held_back(b"\xe4\xb8", b"\xad"), b"");
        assert_eq!(held_back(b"\xf0\x9f\x98", b"A"), b"");
        assert_eq!(held_back(b"\xe4", b"abc\xe4"), b"\xe4");
        assert_eq!(held_back(b"", b""), b"");
    }

    #[test]
    fn cut_characters() {
        assert_eq!(incomplete_tail(b"abc"), 0);
        assert_eq!(incomplete_tail(b"a\xe4"), 1);
        assert_eq!(incomplete_tail(b"a\xe4\xb8"), 2);
        assert_eq!(incomplete_tail("a中".as_bytes()), 0);
        assert_eq!(incomplete_tail(b"a\xf0\x9f\x98"), 3);
        assert_eq!(incomplete_tail(b"a\xff"), 0);
        assert_eq!(incomplete_tail(b"a\x82"), 0);
        assert_eq!(incomplete_tail(b""), 0);
    }
}
