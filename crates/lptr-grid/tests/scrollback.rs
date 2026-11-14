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

/// The byte budget bounds the scrollback of a 200-column pane of RGB text.
/// The visible rows do not count against it.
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

/// Fills a pane of 80 by 24 until its scrollback holds `count` lines.
///
/// The lines hold wide characters, combining marks, SGR colors, direct
/// colors, an erase with a background, and lines that wrap. One line
/// holds two regional indicators in two cells. A cursor move came
/// between their prints, so they do not make a flag.
fn mixed(count: usize) -> PaneGrid {
    let mut grid = PaneGrid::new(80, 24, DEFAULT_SCROLLBACK_LINES);
    let mut n = 0_usize;
    while grid.history_len() + 2 < count {
        let (r, g) = (n % 256, n / 256 % 256);
        let record = match n % 4 {
            0 => format!(
                "\x1b[3{}m中文 {n}\x1b[0m e\u{301}x\u{308} \x1b[1;38;2;{r};{g};7mrgb\x1b[m\r\n",
                n % 8
            ),
            1 => format!("\x1b[4{}m{}\x1b[m\r\n", n % 8, "w".repeat(110)),
            2 => format!("flag \u{1F1FA}\x1b[C\x1b[D\u{1F1F8} end {n}\r\n"),
            _ => format!("bg \x1b[44m\x1b[5X\x1b[m tail {n}\r\n"),
        };
        grid.feed(record.as_bytes());
        n += 1;
    }
    while grid.history_len() < count {
        grid.feed(format!("short {n}\r\n").as_bytes());
        n += 1;
    }
    grid
}

/// Makes a new grid of the same size from the snapshot and the history
/// export of `grid`.
fn restored(grid: &PaneGrid, scrollback_lines: usize) -> PaneGrid {
    let mut copy = lptr_grid::testing::replay(grid, scrollback_lines);
    copy.load_history(&grid.history(), grid.history_scrolled());
    copy
}

/// The export and the load of the scrollback give the same lines. The
/// colored text is equal byte for byte, and so are the wrap flags and
/// the cells. After a taller size, the visible rows of both grids are equal.
///
/// Falsification: let `PaneGrid::history` export every line with the
/// wrap flag off. The export then holds no wrapped line, and the count
/// assertion goes RED. A load that drops the flags fails the comparison
/// of the two exports.
#[test]
fn history_round_trips_with_wrap_flags() {
    let mut grid = mixed(DEFAULT_SCROLLBACK_LINES);
    assert_eq!(grid.history_len(), 5000);
    let mut copy = restored(&grid, DEFAULT_SCROLLBACK_LINES);
    assert_eq!(copy.size(), (80, 24));
    assert_eq!(copy.history_len(), 5000);

    // The colored text is equal byte for byte. The NUL of the export
    // never reaches a scrollback answer.
    assert_eq!(copy.scrollback(0, 5000), grid.scrollback(0, 5000));
    assert!(
        grid.scrollback(0, 5000)
            .iter()
            .chain(&copy.scrollback(0, 5000))
            .all(|line| !line.contains(&0)),
        "a scrollback answer holds no NUL"
    );
    let debug = format!("{:?}", grid.history().first());
    assert!(
        debug.contains("text_bytes") && !debug.contains("中"),
        "{debug}"
    );

    // The wrap flag of each line is equal, and the exports are equal. Some
    // lines wrapped, and a NUL kept the two regional indicators apart.
    let (source, loaded) = (grid.history(), copy.history());
    assert_eq!(source.len(), 5000);
    let flags = |lines: &[lptr_grid::HistoryLine]| -> Vec<bool> {
        lines.iter().map(|l| l.wrapped).collect()
    };
    assert_eq!(flags(&loaded), flags(&source));
    let wrapped = source.iter().filter(|l| l.wrapped).count();
    assert!(wrapped > 500, "{wrapped} lines wrapped");
    assert!(source.iter().any(|l| l.text.contains(&0)));
    assert_eq!(loaded, source);
    assert_eq!(copy.history_scrolled(), grid.history_scrolled());

    // The visible state is equal, also after a taller size.
    assert_eq!(copy.state().difference(&grid.state()), None);
    grid.resize(80, 40);
    copy.resize(80, 40);
    assert_eq!(copy.state().difference(&grid.state()), None);
    assert_eq!(copy.history_len(), grid.history_len());
    assert_eq!(copy.scrollback(0, 5000), grid.scrollback(0, 5000));
}

/// A taller pane takes back the same lines from a loaded scrollback. An
/// erase of the screen moved older lines into the scrollback, so only the
/// newest lines count as scrolled.
///
/// Falsification: let `PaneGrid::load_history` ignore `scrolled` and
/// count every line. The loaded grid then takes 16 lines back, not 7, and
/// the visible rows differ.
#[test]
fn a_taller_pane_takes_the_same_lines_back() {
    let mut grid = mixed(300);
    grid.feed(b"\x1b[H\x1b[2J");
    for n in 0..30 {
        grid.feed(format!("\x1b[32mnew {n}\x1b[m\r\n").as_bytes());
    }
    assert_eq!(grid.history_scrolled(), 7);
    let mut copy = restored(&grid, DEFAULT_SCROLLBACK_LINES);
    assert_eq!(copy.history_scrolled(), 7);
    assert_eq!(copy.history_len(), grid.history_len());

    grid.resize(80, 40);
    copy.resize(80, 40);
    assert_eq!(copy.state().difference(&grid.state()), None);
    assert_eq!(copy.state().text(0), "new 0");
    assert_eq!(copy.history_scrolled(), 0);
    assert_eq!(copy.history_len(), grid.history_len());
    assert_eq!(
        copy.scrollback(0, usize::MAX),
        grid.scrollback(0, usize::MAX)
    );

    // A count above the number of lines counts as that number.
    let mut small = PaneGrid::new(80, 24, 100);
    small.load_history(&grid.history()[..3], 50);
    assert_eq!(small.history_scrolled(), 3);
}
