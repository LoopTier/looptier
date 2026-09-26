//! The scrollback: the line cap with the ten percent trim, the byte budget,
//! and the fetch of colored lines.

use lptr_grid::testing::strip_escapes;
use lptr_grid::{DEFAULT_SCROLLBACK_LINES, MAX_SCROLLBACK_LINES, MEMORY_BUDGET_BYTES, PaneGrid};

/// The length of a history with the line cap `cap` after `pushed` lines.
/// At the cap, the oldest tenth goes before the next line comes in.
fn expected_len(pushed: usize, cap: usize) -> usize {
    let mut len = 0;
    for _ in 0..pushed {
        if len >= cap {
            len -= (cap / 10).max(1);
        }
        len += 1;
    }
    len
}

/// Prints `count` numbered lines into a pane of 24 rows. Line `n` has the
/// basic text color `n % 8`.
fn numbered(cap: usize, count: usize) -> PaneGrid {
    let mut grid = PaneGrid::new(80, 24, cap);
    for n in 0..count {
        grid.feed(format!("\x1b[3{}mline {n}\x1b[m\r\n", n % 8).as_bytes());
    }
    grid
}

/// The colored text of numbered line `n`, as a fetch returns it.
fn colored(n: usize) -> Vec<u8> {
    format!("\x1b[0;3{}mline {n}\x1b[0m", n % 8).into_bytes()
}

fn texts(lines: &[Vec<u8>]) -> Vec<String> {
    lines.iter().map(|l| strip_escapes(l)).collect()
}

/// The line cap keeps 90 to 100 percent of its lines: at the cap the
/// oldest tenth goes. A fetch gives colored lines in order and cuts a
/// range past the end. The cap follows the setting from 0 to 10 000.
///
/// Falsification: let `History::push` drop a fifth at the cap. One line
/// past the cap then leaves 4001 lines, and that assertion goes RED.
#[test]
fn cap_and_trim() {
    let grid = numbered(DEFAULT_SCROLLBACK_LINES, 12_000);
    // The screen keeps the newest 23 lines and the empty cursor row.
    let pushed = 12_000 - 23;
    let len = grid.history_len();
    assert_eq!(len, expected_len(pushed, 5000));
    assert_eq!(len, 4977, "the history holds 90 to 100 percent of the cap");
    let oldest = pushed - len;
    assert_eq!(oldest, 7000);
    assert_eq!(grid.scrollback(0, 1), [colored(oldest)]);
    assert_eq!(grid.scrollback(len - 1, 1), [colored(11_976)]);
    assert_eq!(grid.state().text(0), "line 11977");

    // One line past the cap drops the oldest tenth: 500 lines. This count
    // tells the ten percent trim from other trims.
    let short = numbered(DEFAULT_SCROLLBACK_LINES, 5000 + 24);
    assert_eq!(short.history_len(), 4501);
    assert_eq!(short.scrollback(0, 1), [colored(500)]);

    // A fetch returns colored lines in order, oldest first.
    let first: Vec<Vec<u8>> = (oldest..oldest + 100).map(colored).collect();
    assert_eq!(grid.scrollback(0, 100), first);
    // A range past the history is cut to it.
    assert_eq!(grid.scrollback(len - 10, 100).len(), 10);
    assert!(grid.scrollback(len + 5, 10).is_empty());
    assert_eq!(grid.scrollback(0, usize::MAX).len(), len);

    // The cap follows the setting: 0 keeps no lines, and the maximum is
    // 10 000 lines. A larger value counts as the maximum.
    assert_eq!(numbered(0, 200).history_len(), 0);
    let grid = numbered(MAX_SCROLLBACK_LINES, 12_000);
    assert_eq!(grid.history_len(), expected_len(pushed, 10_000));
    assert_eq!(grid.history_len(), 9977);
    assert_eq!(numbered(20_000, 12_000).history_len(), 9977);
}

#[test]
fn fetched_lines_keep_their_colors() {
    let mut grid = PaneGrid::new(20, 2, 100);
    grid.feed(b"\x1b[31mred\x1b[0m plain\r\n\x1b[1;38;5;208mbold\r\n\r\n");
    let lines = grid.scrollback(0, 2);
    assert_eq!(lines[0], b"\x1b[0;31mred\x1b[0m plain");
    assert_eq!(lines[1], b"\x1b[0;1;38;5;208mbold\x1b[0m");
}

#[test]
fn a_wide_character_appears_once_in_a_fetched_line() {
    let mut grid = PaneGrid::new(20, 2, 100);
    grid.feed("中文 e\u{301}\r\n\r\n".as_bytes());
    assert_eq!(texts(&grid.scrollback(0, 1)), ["中文 e\u{301}"]);
}

/// The byte budget bounds the scrollback of a 200-column pane of RGB text,
/// and the visible rows do not count against it.
///
/// Falsification: let `History::push` keep 300 000 bytes of the budget
/// free, as if a visible screen counted. The first trim then comes before
/// the scrollback reaches the budget, and that assertion goes RED.
#[test]
fn byte_budget() {
    // A 200-column pane full of RGB text: every cell is an extended cell.
    let mut grid = PaneGrid::new(200, 50, MAX_SCROLLBACK_LINES);
    let text: String = (0..200)
        .map(|i| char::from(b'a' + (i % 26) as u8))
        .collect();
    let (mut last_len, mut trimmed, mut before) = (0, false, (0, 1));
    for n in 0..12_000_u32 {
        let (r, g, b) = (n % 256, n / 256 % 256, 7);
        grid.feed(format!("\x1b[38;2;{r};{g};{b};48;2;{b};{g};{r}m{text}\r\n").as_bytes());
        let len = grid.history_len();
        if !trimmed {
            trimmed = len < last_len;
            if !trimmed {
                before = (grid.history_bytes(), len);
            }
        }
        last_len = len;
    }
    // The first trim comes when the scrollback alone reaches the budget:
    // one more line of the same size passes it. The visible rows thus do
    // not count.
    assert!(trimmed, "the budget trims the scrollback");
    let (bytes, lines) = before;
    let line = bytes / lines;
    assert!(
        bytes + line > MEMORY_BUDGET_BYTES,
        "the first trim came at {bytes} bytes, with lines of {line} bytes"
    );
    // The budget bounds the scrollback.
    let history = grid.history_bytes();
    assert!(
        history < MEMORY_BUDGET_BYTES,
        "the scrollback takes {history} bytes"
    );
    let len = grid.history_len();
    assert!(len < 5000, "the budget binds first: {len} lines");
    assert!(len > 2000, "the budget keeps most of the lines: {len}");
    assert_eq!(
        texts(&grid.scrollback(len - 1, 1)),
        std::slice::from_ref(&text)
    );

    // The report holds the real allocation: the scrollback, the visible
    // rows, and the buffers of the decoder.
    let before = grid.memory_bytes();
    assert!(before > history);
    grid.feed(b"\x1b]2;");
    grid.feed(&[b'x'; 4000]);
    assert!(
        grid.memory_bytes() >= before + 4000,
        "an open string near its limit shows in the report"
    );

    // Plain text of the same pane stays at the line cap.
    let mut grid = PaneGrid::new(200, 50, DEFAULT_SCROLLBACK_LINES);
    for _ in 0..6_000 {
        grid.feed(format!("{text}\r\n").as_bytes());
    }
    assert!(grid.history_len() > 4500);
    assert!(grid.history_bytes() < MEMORY_BUDGET_BYTES);
}
