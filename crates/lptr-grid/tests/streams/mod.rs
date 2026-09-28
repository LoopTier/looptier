//! Synthetic output streams, written by hand for these tests.
//!
//! The corpus holds small streams with a hand-written expected result.
//! The stress streams of this module go past it. Each one acts like one
//! kind of program: a full-screen curses program, a shell prompt, a pager
//! with a scroll region, a mix of rare states, and a stream of erase and
//! scroll commands. They have no expected result; the split and snapshot
//! checks use them.

/// The corpus: streams with a hand-written expected result.
#[allow(dead_code)]
#[path = "../corpus/cases.rs"]
pub mod corpus;

/// One stream and the pane size that it expects.
pub struct Stream {
    /// A short name for the failure messages.
    pub name: &'static str,
    /// The width of the pane.
    pub cols: u16,
    /// The height of the pane.
    pub rows: u16,
    /// The bytes.
    pub bytes: Vec<u8>,
}

/// Every stream: the corpus, then the stress streams.
pub fn every() -> Vec<Stream> {
    let corpus = corpus::all().into_iter().map(|case| Stream {
        name: case.name,
        cols: case.cols,
        rows: case.rows,
        bytes: case.bytes,
    });
    corpus.chain(all()).collect()
}

/// The stress streams.
pub fn all() -> Vec<Stream> {
    vec![
        curses_frame(),
        shell_prompt(),
        pager(),
        rare_states(),
        erase_and_scroll(),
        joins_and_cuts(),
    ]
}

/// A full-screen program: the alternate screen, a box of line-drawing
/// characters, colors, a status row, and a scroll region.
fn curses_frame() -> Stream {
    let (cols, rows) = (40_usize, 12_usize);
    let mut s = String::new();
    s.push_str("\x1b[?1049h\x1b[22;0t\x1b]2;editor\x1b\\");
    s.push_str("\x1b[?1h\x1b=\x1b[?25l\x1b[?1000h\x1b[?1006h\x1b[?2004h");
    s.push_str("\x1b[H\x1b[2J");
    s.push_str("\x1b(0\x1b[1;1Hl");
    s.push_str(&"q".repeat(cols - 2));
    s.push_str("k\x1b(B");
    for row in 2..rows - 1 {
        s.push_str(&format!("\x1b[{row};1H\x1b(0x\x1b(B"));
        s.push_str(&format!("\x1b[{row};{cols}H\x1b(0x\x1b(B"));
    }
    s.push_str(&format!("\x1b[{};1H\x1b(0m", rows - 1));
    s.push_str(&"q".repeat(cols - 2));
    s.push_str("j\x1b(B");
    s.push_str("\x1b[2;3H\x1b[1;33;44m title \x1b[0m");
    s.push_str("\x1b[3;3H\x1b[38;5;208mitem\x1b[0m \x1b[38;2;10;20;30;48:2::200:100:50mrgb\x1b[0m");
    s.push_str("\x1b[4;3H\x1b[4:3;58;5;196mcurly\x1b[0m \x1b[9;53mstrike\x1b[m");
    s.push_str("\x1b[5;10r\x1b[10;3H");
    for i in 0..4 {
        s.push_str(&format!("scrolled {i}\r\n"));
    }
    s.push_str("\x1b[r");
    s.push_str(&format!("\x1b[{rows};1H\x1b[7m status \x1b[27m"));
    s.push_str("\x1b[?12h\x1b[5 q\x1b[6;6H");
    Stream {
        name: "curses frame",
        cols: 40,
        rows: 12,
        bytes: s.into_bytes(),
    }
}

/// A shell session. It has a title, a prompt with wide and combining
/// characters, and a command that wraps. Colored output, tabs, and emoji
/// sequences follow.
fn shell_prompt() -> Stream {
    let mut s = String::new();
    s.push_str("\x1b]0;user@host: ~\x07");
    s.push_str("\x1b[1;32muser@host\x1b[0m:\x1b[34m~\x1b[0m 中文 $ ");
    s.push_str("e\u{301}cho a long command line that wraps past the right margin\r\n");
    s.push_str("\x1b[32mok\x1b[0m\ttab\tstop\r\n");
    s.push_str("flag \u{1F1FA}\u{1F1F8} hand \u{1F44D}\u{1F3FD} family ");
    s.push_str("\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467} heart \u{2764}\u{FE0F}\r\n");
    s.push_str("victory \u{270C} soft\u{00AD}hyphen\r\n");
    s.push_str("\x1b[?2004h$ ");
    s.push_str(&"x".repeat(27));
    s.push_str("\x1b[5b");
    s.push_str("\r\n\x1b[?2004l$ exactly forty columns of text right here!");
    Stream {
        name: "shell prompt",
        cols: 40,
        rows: 8,
        bytes: s.into_bytes(),
    }
}

/// A pager. It uses the alternate screen, a status row, and a scroll
/// region. It scrolls both ways, marks a search hit, and returns to the
/// shell.
fn pager() -> Stream {
    let rows = 10_usize;
    let mut s = String::new();
    s.push_str("before the pager\r\n");
    s.push_str("\x1b[?1049h\x1b[?1h\x1b=\x1b[H\x1b[2J");
    for row in 1..rows {
        s.push_str(&format!("\x1b[{row};1Hline {row} of the file"));
    }
    s.push_str(&format!("\x1b[{rows};1H\x1b[7m:\x1b[27m"));
    s.push_str(&format!(
        "\x1b[1;{}r\x1b[{};1H\nline {rows} of the file",
        rows - 1,
        rows - 1
    ));
    s.push_str("\x1b[r\x1b[1;1H\x1bMline 0 of the file");
    s.push_str(&format!("\x1b[{rows};1H\x1b[K\x1b[7m(END)\x1b[27m"));
    s.push_str("\x1b[4;6H\x1b[7mfound\x1b[27m");
    s.push_str("\x1b[2S\x1b[1T");
    s.push_str("\x1b[?1049l\x1b[?1l\x1b>");
    s.push_str("after the pager\r\n");
    Stream {
        name: "pager",
        cols: 30,
        rows: 10,
        bytes: s.into_bytes(),
    }
}

/// Rare states. DECSC saves the origin mode and the charsets. The stream
/// sets its own tab stops and a title stack. A bottom row gets a wrap
/// flag. Dropped strings and bad bytes follow; insert mode ends it.
fn rare_states() -> Stream {
    let mut b: Vec<u8> = Vec::new();
    let mut push = |bytes: &[u8]| b.extend_from_slice(bytes);
    push(b"\x1b]2;first\x1b\\\x1b[22;0t\x1b]2;second\x07\x1b[22;2t\x1b]2;third\x07");
    push(b"\x1b]7;file://host/tmp\x1b\\");
    push(b"\x1b[3g\x1b[1;5H\x1bH\x1b[1;13H\x1bH\x1b[1;1H");
    push(b"a\tb\tc\x1b[Zd");
    push(b"\x1b[3;6r\x1b[?6h\x1b[2;4H\x1b[1;35m\x1b(0\x0e\x1b7");
    push(b"\x0f\x1b(B\x1b[m\x1b[?6l\x1b[r");
    push(b"\x1b[?1049h\x1b[31malt\x1b[?1049l\x1b[?47h\x1b[?47l");
    push(b"\x1bkwindow name\x1b\\visible\x7f text");
    push(b"\x1b]52;c;aGVsbG8=\x07\x1bPtmux;\x1b\x1b[31m\x1b\\\x1b_Gf=1;AAAA\x1b\\\x1bXsos\x1b\\");
    push(b"\x80\x9b\xff\xc3(\xe2\x82 ok");
    push(b"\x1b[1;7r\x1b[8;1H");
    push(b"0123456789012345678901234567890");
    push(b"\x1b[r\x1b[5;1H\x1b[?7l");
    push("wide 中 at the margin 中 again x中y中".as_bytes());
    push(b"\x1b[?7h\x1b[1 q\x1b[?12l\x1b[4h");
    push(b"\x1b[6;3Hab");
    Stream {
        name: "rare states",
        cols: 30,
        rows: 8,
        bytes: b,
    }
}

/// Erase, insert, delete, and scroll commands with colored backgrounds,
/// a cancelled sequence, a too long sequence, and a reset.
fn erase_and_scroll() -> Stream {
    let mut s = String::new();
    for i in 0..9 {
        s.push_str(&format!("row {i} \x1b[48;2;{i};0;0mcolored\x1b[0m end\r\n"));
    }
    s.push_str("\x1b[2;3H\x1b[44m\x1b[2@\x1b[3P\x1b[4X\x1b[K\x1b[1K");
    s.push_str("\x1b[3;1H\x1b[2L\x1b[1M\x1b[0m");
    s.push_str("\x1b[2;5r\x1b[3;1H\x1b[3L\x1b[9M\x1b[r");
    s.push_str("\x1b[45m\x1b[2S\x1b[1T\x1b[0m\x1b[4;4H\x1b[1J\x1b[5;5H\x1b[0J");
    s.push_str("\x1b[12\x18cancelled\r\n");
    s.push_str("\x1b[");
    s.push_str(&"1;".repeat(40));
    s.push_str("31mnot red\r\n");
    s.push_str("\x1b[3;3H中文\x1b[3;4Hx\x1b[3;2H\x1b[2P");
    s.push_str("\x1b[2J\x1b[3J\x1b[H\x1b[1;4;7mafter clear\x1b[0m\r\n");
    s.push_str("\x1bc\x1b[2;2Hreset done");
    Stream {
        name: "erase and scroll",
        cols: 20,
        rows: 6,
        bytes: s.into_bytes(),
    }
}

/// Joins and cuts that once broke a snapshot. Two regional indicators and
/// a cell after a zero width joiner are written apart. A mark joins an old
/// cell under another pen. Widening joins meet the margin. A cut character
/// follows a bad lead byte. Long sequences are dropped. DECRC restores a
/// row below the region in origin mode. An OSC string holds many `;`
/// bytes, new-line mode moves the cursor, and the wrap sequence marks rows.
fn joins_and_cuts() -> Stream {
    let mut b: Vec<u8> = Vec::new();
    let mut push = |bytes: &[u8]| b.extend_from_slice(bytes);
    push(b"\xf1\xd1j");
    push("\x1b[2;5H\u{1F1FA}\x1b[2;4H\u{1F1FA}".as_bytes());
    push("\x1b[3;1Ha\u{200D}\x1b[3;2H\u{1F600}".as_bytes());
    push("\x1b[4;12H\u{2764}\u{FE0F}".as_bytes());
    push("\x1b[5;12H\u{1F1FA}\u{1F1F8}".as_bytes());
    push("\x1b[6;1He\x1b[1m\x1b(0\x1b[6;2H\u{301}\x1b(B\x1b[m".as_bytes());
    push(b"\x1b[?7l\x1b[1;11H9\xef\xb8\x8f\x1b[?7h");
    push(b"\x1bP1;1;1;?");
    push(&[b'1'; 70]);
    push(b"XS\x9chidden\x1b\\\x1b");
    push(&[b' '; 70]);
    push(b"0ok");
    push(b"\x1b[?6h\x1b[r\x1b[5;1H\x1b7\x1b[1;3r\x1b8x\x1b[?6l\x1b[r");
    push("\x1b[6;6H\u{1F44D}\u{1F3FD}\x1b[6;9H\u{1F3FD}".as_bytes());
    push(b"\x1b]2;a;b;c;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;;end\x07\x07");
    push(b"\x1b[20h\x1b[3;1Hnew\nline\x0bmode\x1b[20l\x1b[=2;5z");
    Stream {
        name: "joins and cuts",
        cols: 12,
        rows: 6,
        bytes: b,
    }
}
