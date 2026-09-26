//! The corpus: synthetic streams, each with an expected result that we
//! wrote by hand.
//!
//! Each expected result gives the visible rows, the colors and attributes,
//! the cursor, the modes, and the wrap flags. Some also give the scroll
//! region, the tab stops, the primary rows, the scrollback, and the cell
//! widths. The comment of each expected result names the tmux functions
//! whose behavior the result follows. The tmux source is a reading
//! reference only: no test runs tmux, and no tmux code is here.
//!
//! The streams of `tests/streams/` go past the corpus. They mix rare
//! states for the split and snapshot checks, and they have no expected
//! result.

use lptr_grid::PaneGrid;
use lptr_grid::testing::{Color, State, StyleView, strip_escapes};

/// The scrollback cap of the grid of a check.
pub const SCROLLBACK_LINES: usize = 100;

/// One stream of the corpus and its expected result.
pub struct Case {
    /// A short name for the failure messages.
    pub name: &'static str,
    /// The width of the pane.
    pub cols: u16,
    /// The height of the pane.
    pub rows: u16,
    /// The bytes.
    pub bytes: Vec<u8>,
    /// The state after the bytes.
    pub expected: Expected,
}

/// The expected state of a grid after the bytes of a case.
#[derive(Default)]
pub struct Expected {
    /// The text of each visible row, without the trailing spaces.
    pub rows: &'static [&'static str],
    /// The visible rows with a wrap flag, counted from 0 at the top.
    pub wrapped: &'static [usize],
    /// The cursor: the column, then the row.
    pub cursor: (usize, usize),
    /// The names of the modes that are on, as the test view names them.
    pub modes: &'static [&'static str],
    /// The cells whose style is not the default. Every other cell has the
    /// default style.
    pub styles: Vec<Span>,
    /// The cells that hold a character two columns wide. The cell right of
    /// each one is its padding cell. Every other cell takes one column.
    pub wide: &'static [(usize, usize)],
    /// Cells of note: the column, the row, and the text of the cell.
    pub texts: &'static [(usize, usize, &'static str)],
    /// The scroll region (top, bottom); none means the whole screen.
    pub region: Option<(usize, usize)>,
    /// The tab stops; none means a stop at every eighth column.
    pub tabs: Option<&'static [usize]>,
    /// The primary rows while the alternate screen is on.
    pub primary: Option<&'static [&'static str]>,
    /// The text of the scrollback lines, oldest first.
    pub history: &'static [&'static str],
}

/// Cells of one row in one style: the columns `from` up to `to`.
pub struct Span {
    /// The row.
    pub row: usize,
    /// The first column.
    pub from: usize,
    /// The column after the last one.
    pub to: usize,
    /// The style of the cells.
    pub style: StyleView,
}

/// A style with the text color `fg`.
fn fg(color: Color) -> StyleView {
    StyleView {
        fg: color,
        ..StyleView::default()
    }
}

/// A style with the background `bg`.
fn bg(color: Color) -> StyleView {
    StyleView {
        bg: color,
        ..StyleView::default()
    }
}

/// A span of one cell.
fn cell(row: usize, col: usize, style: StyleView) -> Span {
    Span {
        row,
        from: col,
        to: col + 1,
        style,
    }
}

/// The default modes: a visible cursor and automatic wrap.
const DEFAULT_MODES: &[&str] = &["cursor", "wrap"];

/// Every case of the corpus.
pub fn all() -> Vec<Case> {
    vec![
        plain_text(),
        colors_and_attributes(),
        cursor_moves_and_erase(),
        scroll_region(),
        insert_and_delete(),
        alternate_screen_on(),
        alternate_screen_off(),
        tab_stops(),
        wide_characters(),
        origin_mode_and_autowrap_off(),
    ]
}

/// Plain text, a line that wraps, a line that fills the width, and a
/// scroll of the whole screen.
///
/// tmux: `screen_write_collect_add` wraps when the cursor stands past the
/// last column: `screen_write_linefeed` with `wrapped` set marks the row.
/// A row that the text fills exactly keeps the cursor on the pending-wrap
/// column. The CR and LF after it thus set no flag. At the bottom,
/// `screen_write_linefeed` calls `grid_view_scroll_region_up`, and
/// `grid_scroll_history` moves the top row into the scrollback. The wrap
/// flag moves with its row.
fn plain_text() -> Case {
    Case {
        name: "plain text",
        cols: 10,
        rows: 4,
        bytes: b"hello\r\n0123456789abc\r\nABCDEFGHIJ\r\nend".to_vec(),
        expected: Expected {
            rows: &["0123456789", "abc", "ABCDEFGHIJ", "end"],
            wrapped: &[0],
            cursor: (3, 3),
            modes: DEFAULT_MODES,
            history: &["hello"],
            ..Expected::default()
        },
    }
}

/// The 16, 256, and direct colors, the colon forms, and the attributes.
///
/// tmux: `input_csi_dispatch_sgr` sets the attributes and the basic colors
/// 30 to 37 and 40 to 47. It also sets the bright colors 90 to 97 and 100
/// to 107.
/// 22 clears bold and faint, and 23 to 29 clear one attribute each. 39,
/// 49, and 59 reset a color. `input_csi_dispatch_sgr_256_do` and
/// `input_csi_dispatch_sgr_rgb_do` set the palette and direct colors.
/// `input_csi_dispatch_sgr_colon` reads `48:2::r:g:b` and `4:3`; 4:3 is
/// the curly underline and replaces the single underline.
fn colors_and_attributes() -> Case {
    let mut s = String::new();
    s.push_str("\x1b[31mR\x1b[92mG\x1b[44mB\x1b[0m");
    s.push_str("\x1b[38;5;208mP\x1b[48;5;21mQ\x1b[m");
    s.push_str("\x1b[38;2;10;20;30mT\x1b[48:2::1:2:3mU\x1b[0m\r\n");
    s.push_str("\x1b[1mb\x1b[2md\x1b[22mn\x1b[3mi\x1b[4mu\x1b[4:3mc");
    s.push_str("\x1b[23;24;5mk\x1b[25;7mr\x1b[27;8mh\x1b[28;9ms\x1b[29;53mo\x1b[0mz\r\n");
    s.push_str("\x1b[4;58;5;196mx\x1b[59my\x1b[24;1;31;39mw\x1b[0;90mg\x1b[100mh\x1b[m");
    let rgb = Color::Rgb(10, 20, 30);
    let styles = vec![
        cell(0, 0, fg(Color::Basic(1))),
        cell(0, 1, fg(Color::Bright(2))),
        cell(
            0,
            2,
            StyleView {
                fg: Color::Bright(2),
                bg: Color::Basic(4),
                ..StyleView::default()
            },
        ),
        cell(0, 3, fg(Color::Palette(208))),
        cell(
            0,
            4,
            StyleView {
                fg: Color::Palette(208),
                bg: Color::Palette(21),
                ..StyleView::default()
            },
        ),
        cell(0, 5, fg(rgb)),
        cell(
            0,
            6,
            StyleView {
                fg: rgb,
                bg: Color::Rgb(1, 2, 3),
                ..StyleView::default()
            },
        ),
        cell(
            1,
            0,
            StyleView {
                bold: true,
                ..StyleView::default()
            },
        ),
        cell(
            1,
            1,
            StyleView {
                bold: true,
                dim: true,
                ..StyleView::default()
            },
        ),
        cell(
            1,
            3,
            StyleView {
                italic: true,
                ..StyleView::default()
            },
        ),
        cell(
            1,
            4,
            StyleView {
                italic: true,
                underline: 1,
                ..StyleView::default()
            },
        ),
        cell(
            1,
            5,
            StyleView {
                italic: true,
                underline: 3,
                ..StyleView::default()
            },
        ),
        cell(
            1,
            6,
            StyleView {
                blink: true,
                ..StyleView::default()
            },
        ),
        cell(
            1,
            7,
            StyleView {
                reverse: true,
                ..StyleView::default()
            },
        ),
        cell(
            1,
            8,
            StyleView {
                hidden: true,
                ..StyleView::default()
            },
        ),
        cell(
            1,
            9,
            StyleView {
                strikethrough: true,
                ..StyleView::default()
            },
        ),
        cell(
            1,
            10,
            StyleView {
                overline: true,
                ..StyleView::default()
            },
        ),
        cell(
            2,
            0,
            StyleView {
                underline: 1,
                underline_color: Color::Palette(196),
                ..StyleView::default()
            },
        ),
        cell(
            2,
            1,
            StyleView {
                underline: 1,
                ..StyleView::default()
            },
        ),
        cell(
            2,
            2,
            StyleView {
                bold: true,
                ..StyleView::default()
            },
        ),
        cell(2, 3, fg(Color::Bright(0))),
        cell(
            2,
            4,
            StyleView {
                fg: Color::Bright(0),
                bg: Color::Bright(0),
                ..StyleView::default()
            },
        ),
    ];
    Case {
        name: "colors and attributes",
        cols: 20,
        rows: 3,
        bytes: s.into_bytes(),
        expected: Expected {
            rows: &["RGBPQTU", "bdniuckrhsoz", "xywgh"],
            cursor: (5, 2),
            modes: DEFAULT_MODES,
            styles,
            ..Expected::default()
        },
    }
}

/// Cursor moves, EL 0, 1, and 2, ED 0 and 1, and an erase with a colored
/// background.
///
/// tmux: `screen_write_cursormove` (CUP, HVP, CHA, VPA) clamps to the
/// screen and keeps a coordinate of -1. VPA thus keeps the pending-wrap
/// column. `screen_write_cursorup`, `_cursordown`, `_cursorright`, and
/// `_cursorleft` clamp the count. `screen_write_clearendofline`,
/// `_clearstartofline` (the cursor cell too), `_clearline`,
/// `_clearendofscreen`, and `_clearstartofscreen` erase with the
/// background of the pen through `grid_view_clear`.
fn cursor_moves_and_erase() -> Case {
    let mut s = String::new();
    for (row, letter) in ["a", "b", "c", "d", "e"].iter().enumerate() {
        s.push_str(&format!("\x1b[{};1H{}", row + 1, letter.repeat(10)));
    }
    s.push_str("\x1b[2;4H\x1b[K\x1b[3;4H\x1b[1K\x1b[4;5H\x1b[2K");
    s.push_str("\x1b[1;6H\x1b[1J\x1b[5;3H\x1b[J");
    s.push_str("\x1b[3;8H\x1b[2A\x1b[3D\x1b[B\x1b[20CX");
    s.push_str("\x1b[4d\x1b[3GY");
    s.push_str("\x1b[44m\x1b[5;4H\x1b[K\x1b[0m\x1b[2;5f");
    Case {
        name: "cursor moves and erase",
        cols: 10,
        rows: 5,
        bytes: s.into_bytes(),
        expected: Expected {
            rows: &["      aaaa", "bbb      X", "    cccccc", "  Y", "ee"],
            cursor: (4, 1),
            modes: DEFAULT_MODES,
            styles: vec![Span {
                row: 4,
                from: 3,
                to: 10,
                style: bg(Color::Basic(4)),
            }],
            ..Expected::default()
        },
    }
}

/// A scroll region under a fixed status row: line feeds, RI, SU, and SD.
///
/// tmux: `screen_write_scrollregion` sets the region and moves the cursor
/// home. At the region bottom, `screen_write_linefeed` calls
/// `grid_view_scroll_region_up`. With the history on,
/// `grid_scroll_history_region` moves the top row of the region into the
/// scrollback. This also holds for a region smaller than the screen.
/// `screen_write_scrollup` (SU) does the same. `screen_write_reverseindex`
/// at the region top and `screen_write_scrolldown` (SD) call
/// `grid_view_scroll_region_down`, which never touches the scrollback.
fn scroll_region() -> Case {
    let mut s = String::new();
    s.push_str("\x1b[1;1Htop\x1b[2;1Hr2\x1b[3;1Hr3\x1b[4;1Hr4\x1b[5;1Hr5\x1b[6;1Hstatus");
    s.push_str("\x1b[2;5r\x1b[5;1H\nA\nB");
    s.push_str("\x1b[2;1H\x1bMR\x1b[S\x1b[2T");
    s.push_str("\x1b[r\x1b[6;1H\nend");
    Case {
        name: "scroll region",
        cols: 10,
        rows: 6,
        bytes: s.into_bytes(),
        expected: Expected {
            rows: &["", "", "r4", "r5", "status", "end"],
            cursor: (3, 5),
            modes: DEFAULT_MODES,
            history: &["r2", "r3", "R", "top"],
            ..Expected::default()
        },
    }
}

/// ICH, DCH, ECH, IL, DL, and insert mode.
///
/// tmux: `screen_write_insertcharacter` and `grid_view_insert_cells` move
/// the cells right and lose the cells past the margin.
/// `screen_write_deletecharacter` and `grid_view_delete_cells` move them
/// left and clear the end. `screen_write_clearcharacter` erases in place.
/// `screen_write_insertline` and `screen_write_deleteline` call
/// `grid_view_insert_lines_region` and `grid_view_delete_lines_region`
/// for the whole screen. In insert mode, `screen_write_cell` calls
/// `grid_view_insert_cells` before each character.
fn insert_and_delete() -> Case {
    let mut s = String::new();
    s.push_str("\x1b[1;1H0123456789\x1b[2;1Habcdefghij");
    s.push_str("\x1b[3;1Hline3\x1b[4;1Hline4\x1b[5;1Hline5");
    s.push_str("\x1b[1;3H\x1b[2@\x1b[2;2H\x1b[3P\x1b[2;3H\x1b[2X");
    s.push_str("\x1b[3;1H\x1b[L\x1b[4;1H\x1b[M");
    s.push_str("\x1b[1;1H\x1b[4hXY\x1b[4l");
    Case {
        name: "insert and delete",
        cols: 10,
        rows: 5,
        bytes: s.into_bytes(),
        expected: Expected {
            rows: &["XY01  2345", "ae  hij", "", "line4", ""],
            cursor: (2, 0),
            modes: DEFAULT_MODES,
            ..Expected::default()
        },
    }
}

/// The bytes of a program that enters the alternate screen and draws.
fn alternate_bytes() -> String {
    "$ vi\r\n\x1b[31m\x1b[?1049h\x1b[H\x1b[0mALT1\r\nALT2\x1b[4;1H\nALT4".to_string()
}

/// A program on the alternate screen.
///
/// tmux: `screen_alternate_on` copies the visible rows aside. For mode
/// 1049 it saves the cursor and the pen. It then clears the screen and
/// turns the history off. A line feed at the bottom then goes through
/// `grid_view_scroll_region_up` without the history. The top row goes
/// away, and the scrollback gets nothing.
fn alternate_screen_on() -> Case {
    Case {
        name: "alternate screen on",
        cols: 10,
        rows: 4,
        bytes: alternate_bytes().into_bytes(),
        expected: Expected {
            rows: &["ALT2", "", "", "ALT4"],
            cursor: (4, 3),
            modes: DEFAULT_MODES,
            primary: Some(&["$ vi", "", "", ""]),
            ..Expected::default()
        },
    }
}

/// The return from the alternate screen.
///
/// tmux: `screen_alternate_off` for mode 1049 restores the cursor and the
/// pen that `screen_alternate_on` saved, then the primary rows. The text
/// after the return has the saved red pen.
fn alternate_screen_off() -> Case {
    let mut s = alternate_bytes();
    s.push_str("\x1b[?1049lok");
    Case {
        name: "alternate screen off",
        cols: 10,
        rows: 4,
        bytes: s.into_bytes(),
        expected: Expected {
            rows: &["$ vi", "ok", "", ""],
            cursor: (2, 1),
            modes: DEFAULT_MODES,
            styles: vec![Span {
                row: 1,
                from: 0,
                to: 2,
                style: fg(Color::Basic(1)),
            }],
            ..Expected::default()
        },
    }
}

/// The default tab stops, TBC, HTS, CBT, and a tab with no stop left.
///
/// tmux: `screen_reset_tabs` sets a stop at every eighth column. The HT
/// case of `input_c0_dispatch` moves to the next stop, or to the last
/// column when no stop is left. Over an empty span, tmux also stores a
/// tab cell there (`grid_set_tab`). The grid keeps empty cells, and the
/// visible row is the same. The HTS case of `input_esc_dispatch` sets a
/// stop. The TBC case of `input_csi_dispatch` clears the stop at the
/// cursor (0) or every stop (3). The CBT case moves back one stop for
/// each count, to column 0 at most.
fn tab_stops() -> Case {
    let mut s = String::new();
    s.push_str("a\tb\tc\td\r\n");
    s.push_str("\x1b[3g\x1b[5G\x1bH\x1b[12G\x1bH\rx\ty\tz");
    s.push_str("\x1b[Z\x1b[ZY\x1b[12G\x1b[g\r\t\te\r\n\t!");
    Case {
        name: "tab stops",
        cols: 20,
        rows: 3,
        bytes: s.into_bytes(),
        expected: Expected {
            rows: &["a       b       c  d", "x   Y      z       e", "    !"],
            cursor: (5, 2),
            modes: DEFAULT_MODES,
            tabs: Some(&[4]),
            ..Expected::default()
        },
    }
}

/// Wide CJK characters, a combining mark, and an emoji of the override
/// list. Then writes over half of a wide character, and a wide character
/// at the right margin.
///
/// tmux: `utf8_width` gives two columns to CJK characters, and its list
/// `utf8_default_width_cache` gives two to U+270C VICTORY HAND.
/// `screen_write_cell` writes a padding cell after a wide character. A
/// wide character that does not fit wraps, and the last column stays
/// empty. `screen_write_combine` joins a zero-width mark to the cell
/// before the cursor. `screen_write_collect_end` clears both columns of a
/// wide character when a write covers one of them. A write at a padding
/// cell clears the character. A write at the first column clears the
/// padding cell.
fn wide_characters() -> Case {
    let mut s = String::new();
    s.push_str("中文e\u{301}\u{270C}x\r\n");
    s.push_str("中文字\x1b[2;2Hy\x1b[2;4Hz\x1b[2;5Hw\r\n");
    s.push_str("abcdefghi中");
    Case {
        name: "wide characters",
        cols: 10,
        rows: 4,
        bytes: s.into_bytes(),
        expected: Expected {
            rows: &["中文e\u{301}\u{270C}x", " y zw", "abcdefghi", "中"],
            wrapped: &[2],
            cursor: (2, 3),
            modes: DEFAULT_MODES,
            wide: &[(0, 0), (2, 0), (5, 0), (0, 3)],
            texts: &[
                (4, 0, "e\u{301}"),
                (7, 0, "x"),
                (0, 1, " "),
                (1, 1, "y"),
                (2, 1, " "),
                (3, 1, "z"),
                (4, 1, "w"),
                (5, 1, " "),
                (9, 2, " "),
            ],
            ..Expected::default()
        },
    }
}

/// Origin mode in a scroll region, and text with automatic wrap off.
///
/// tmux: the DECOM cases of `input_csi_dispatch_sm_private` and
/// `input_csi_dispatch_rm_private` set or clear the mode. They then move
/// the cursor home through `screen_write_cursormove` with `origin` set. In
/// origin mode, `screen_write_cursormove` counts rows from the region top
/// and stops at the region bottom. With wrap off, `screen_write_cell`
/// keeps the cursor on the last column, so each new character replaces
/// the last one. A wide character that does not fit is dropped.
fn origin_mode_and_autowrap_off() -> Case {
    let mut s = String::new();
    s.push_str("\x1b[2;5r\x1b[?6h\x1b[1;1HA\x1b[9;3HB\x1b[2;2HC");
    s.push_str("\x1b[?6l\x1b[1;1HO");
    s.push_str("\x1b[6;1H\x1b[?7l0123456789XYZ中");
    s.push_str("\x1b[?6h\x1b[3;4H");
    Case {
        name: "origin mode and autowrap off",
        cols: 10,
        rows: 6,
        bytes: s.into_bytes(),
        expected: Expected {
            rows: &["O", "A", " C", "", "  B", "012345678Z"],
            cursor: (3, 3),
            modes: &["cursor", "origin"],
            region: Some((1, 4)),
            ..Expected::default()
        },
    }
}

/// Feeds the bytes of `case` into a new grid of its size.
pub fn replay(case: &Case) -> PaneGrid {
    let mut grid = PaneGrid::new(case.cols, case.rows, SCROLLBACK_LINES);
    grid.feed(&case.bytes);
    grid
}

/// Compares a grid with the expected result of `case`. Returns one line
/// for each difference.
pub fn check(case: &Case, grid: &PaneGrid) -> Vec<String> {
    let expected = &case.expected;
    let state = grid.state();
    let mut out = Vec::new();
    let rows: Vec<String> = (0..state.rows).map(|y| state.text(y)).collect();
    if rows != expected.rows {
        out.push(format!("rows {rows:?}, expected {:?}", expected.rows));
    }
    let wrapped: Vec<usize> = (0..state.rows)
        .filter(|&y| state.screen[y].wrapped)
        .collect();
    if wrapped != expected.wrapped {
        out.push(format!(
            "wrapped rows {wrapped:?}, expected {:?}",
            expected.wrapped
        ));
    }
    if state.cursor != expected.cursor {
        out.push(format!(
            "cursor {:?}, expected {:?}",
            state.cursor, expected.cursor
        ));
    }
    let mut modes = state.modes.clone();
    let mut wanted = expected.modes.to_vec();
    modes.sort_unstable();
    wanted.sort_unstable();
    if modes != wanted {
        out.push(format!("modes {modes:?}, expected {wanted:?}"));
    }
    out.extend(check_cells(expected, &state));
    let region = expected.region.unwrap_or((0, state.rows - 1));
    if state.region != region {
        out.push(format!("region {:?}, expected {region:?}", state.region));
    }
    let tabs: Vec<usize> = expected
        .tabs
        .map_or_else(|| (8..state.cols).step_by(8).collect(), <[usize]>::to_vec);
    if state.tabs != tabs {
        out.push(format!("tab stops {:?}, expected {tabs:?}", state.tabs));
    }
    let primary = state
        .primary
        .as_ref()
        .map(|rows| rows.iter().map(|row| row.text()).collect::<Vec<_>>());
    let wanted = expected
        .primary
        .map(|rows| rows.iter().map(|row| (*row).to_string()).collect());
    if primary != wanted {
        out.push(format!("primary rows {primary:?}, expected {wanted:?}"));
    }
    let history: Vec<String> = grid
        .scrollback(0, usize::MAX)
        .iter()
        .map(|line| strip_escapes(line))
        .collect();
    if history != expected.history {
        out.push(format!(
            "scrollback {history:?}, expected {:?}",
            expected.history
        ));
    }
    out
}

/// Compares the style, the width, and the text of every visible cell.
fn check_cells(expected: &Expected, state: &State) -> Vec<String> {
    let mut out = Vec::new();
    for (y, row) in state.screen.iter().enumerate() {
        for (x, cell) in row.cells.iter().enumerate() {
            let wide = expected.wide.contains(&(x, y));
            let padding = x > 0 && expected.wide.contains(&(x - 1, y));
            if cell.padding != padding {
                out.push(format!("cell {x},{y}: padding {}", cell.padding));
                continue;
            }
            if padding {
                continue;
            }
            let width = if wide { 2 } else { 1 };
            if cell.width != width {
                out.push(format!(
                    "cell {x},{y}: width {}, expected {width}",
                    cell.width
                ));
            }
            let style = expected
                .styles
                .iter()
                .find(|span| span.row == y && (span.from..span.to).contains(&x))
                .map_or_else(StyleView::default, |span| span.style);
            if cell.style != style {
                out.push(format!(
                    "cell {x},{y} {:?}: style {:?}, expected {style:?}",
                    cell.text, cell.style
                ));
            }
        }
    }
    for &(x, y, text) in expected.texts {
        let found = state.cell(x, y).map(|cell| cell.text.as_str());
        if found != Some(text) {
            out.push(format!("cell {x},{y}: text {found:?}, expected {text:?}"));
        }
    }
    out
}
