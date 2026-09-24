//! Cursor moves: CUP, CHA, HPA, VPA, CUU, CUD, CUF, CUB, CNL, CPL, BS,
//! CR, LF, IND, NEL, RI, DECSC, DECRC, and the origin mode.

use lptr_grid::PaneGrid;
use lptr_grid::testing::Color;

fn cursor(grid: &PaneGrid) -> (usize, usize) {
    grid.state().cursor
}

#[test]
fn absolute_moves_clamp_to_the_screen() {
    let mut grid = PaneGrid::new(10, 5, 100);
    grid.feed(b"\x1b[3;4H");
    assert_eq!(cursor(&grid), (3, 2));
    grid.feed(b"\x1b[99;99H");
    assert_eq!(cursor(&grid), (9, 4));
    grid.feed(b"\x1b[H");
    assert_eq!(cursor(&grid), (0, 0));
    grid.feed(b"\x1b[2;2f\x1b[0;0f");
    assert_eq!(cursor(&grid), (0, 0), "0 counts as 1");
    grid.feed(b"\x1b[5G");
    assert_eq!(cursor(&grid), (4, 0), "CHA");
    grid.feed(b"\x1b[3d");
    assert_eq!(cursor(&grid), (4, 2), "VPA");
    grid.feed(b"\x1b[7`");
    assert_eq!(cursor(&grid), (6, 2), "HPA");
}

#[test]
fn relative_moves_stop_at_the_edges() {
    let mut grid = PaneGrid::new(10, 5, 100);
    grid.feed(b"\x1b[3;3H\x1b[A");
    assert_eq!(cursor(&grid), (2, 1));
    grid.feed(b"\x1b[5A");
    assert_eq!(cursor(&grid), (2, 0));
    grid.feed(b"\x1b[0B");
    assert_eq!(cursor(&grid), (2, 1), "0 counts as 1");
    grid.feed(b"\x1b[9B");
    assert_eq!(cursor(&grid), (2, 4));
    grid.feed(b"\x1b[3C");
    assert_eq!(cursor(&grid), (5, 4));
    grid.feed(b"\x1b[20C");
    assert_eq!(cursor(&grid), (9, 4));
    grid.feed(b"\x1b[4D");
    assert_eq!(cursor(&grid), (5, 4));
    grid.feed(b"\x1b[20D");
    assert_eq!(cursor(&grid), (0, 4));
    grid.feed(b"\x1b[3;5H\x1b[2E");
    assert_eq!(cursor(&grid), (0, 4), "CNL");
    grid.feed(b"\x1b[3;5H\x1b[F");
    assert_eq!(cursor(&grid), (0, 1), "CPL");
}

#[test]
fn vertical_moves_stop_at_the_scroll_region() {
    let mut grid = PaneGrid::new(10, 8, 100);
    grid.feed(b"\x1b[3;6r");
    assert_eq!(cursor(&grid), (0, 0), "DECSTBM puts the cursor home");
    grid.feed(b"\x1b[4;1H\x1b[9A");
    assert_eq!(cursor(&grid), (0, 2));
    grid.feed(b"\x1b[9B");
    assert_eq!(cursor(&grid), (0, 5));
    grid.feed(b"\x1b[8;1H\x1b[9A");
    assert_eq!(cursor(&grid), (0, 2), "from below the region");
    grid.feed(b"\x1b[1;1H\x1b[9B");
    assert_eq!(cursor(&grid), (0, 5), "from above the region");
}

#[test]
fn the_cursor_waits_at_the_margin_for_the_next_character() {
    let mut grid = PaneGrid::new(10, 3, 100);
    grid.feed(b"0123456789");
    let state = grid.state();
    assert_eq!(state.cursor, (10, 0), "the pending wrap");
    assert!(!state.screen[0].wrapped);
    grid.feed(b"a");
    let state = grid.state();
    assert_eq!(state.cursor, (1, 1));
    assert!(state.screen[0].wrapped);
    assert_eq!(state.text(1), "a");
    grid.feed(b"\x1b[3;1H0123456789\x1b[D");
    assert_eq!(cursor(&grid), (9, 2), "CUB from the pending wrap");
}

#[test]
fn backspace_goes_back_over_a_wrap() {
    let mut grid = PaneGrid::new(5, 3, 100);
    grid.feed(b"abcdefg");
    assert_eq!(cursor(&grid), (2, 1));
    grid.feed(b"\x08\x08\x08");
    assert_eq!(cursor(&grid), (4, 0));
    grid.feed(b"\x08");
    assert_eq!(cursor(&grid), (3, 0));
    grid.feed(b"\x1b[3;1H\x08");
    assert_eq!(cursor(&grid), (0, 2), "the row above did not wrap");
}

#[test]
fn line_feed_index_next_line_and_reverse_index() {
    let mut grid = PaneGrid::new(10, 3, 100);
    grid.feed(b"ab\r\ncd\x1bDef\x1bEgh");
    let state = grid.state();
    assert_eq!(state.text(0), "cd");
    assert_eq!(state.text(1), "  ef");
    assert_eq!(state.text(2), "gh");
    assert_eq!(grid.history_len(), 1);
    grid.feed(b"\x1b[H\x1bMtop");
    let state = grid.state();
    assert_eq!(state.text(0), "top");
    assert_eq!(state.text(1), "cd");
    assert_eq!(state.text(2), "  ef");
}

#[test]
fn decsc_and_decrc_keep_the_cursor_the_pen_and_the_charsets() {
    let mut grid = PaneGrid::new(20, 5, 100);
    grid.feed(b"\x1b[2;5H\x1b[1;31m\x1b(0\x1b7");
    grid.feed(b"\x1b[m\x1b(B\x1b[5;1Hx");
    grid.feed(b"\x1b8q");
    let state = grid.state();
    assert_eq!(state.cursor, (5, 1));
    let cell = state
        .cell(4, 1)
        .cloned()
        .unwrap_or_else(|| panic!("no cell"));
    assert_eq!(cell.text, "\u{2500}", "the line-drawing set came back");
    assert!(cell.style.bold);
    assert_eq!(cell.style.fg, Color::Basic(1));
    grid.feed(b"\x1b[3;3H\x1b[s\x1b[H\x1b[u");
    assert_eq!(cursor(&grid), (2, 2), "SCP and RCP");
}

#[test]
fn decrc_brings_the_origin_mode_back() {
    let mut grid = PaneGrid::new(10, 6, 100);
    grid.feed(b"\x1b[2;4r\x1b[?6h\x1b7\x1b[?6l\x1b[r\x1b8");
    let state = grid.state();
    assert!(state.modes.contains(&"origin"));
    assert_eq!(state.cursor, (0, 1));
}

#[test]
fn origin_mode_counts_rows_from_the_region_top() {
    let mut grid = PaneGrid::new(10, 8, 100);
    grid.feed(b"\x1b[3;6r\x1b[?6h");
    assert_eq!(cursor(&grid), (0, 2));
    grid.feed(b"\x1b[2;3H");
    assert_eq!(cursor(&grid), (2, 3));
    grid.feed(b"\x1b[9;1H");
    assert_eq!(
        cursor(&grid),
        (0, 5),
        "a row past the region goes to its bottom"
    );
    grid.feed(b"\x1b[?6l");
    assert_eq!(cursor(&grid), (0, 0));
}
