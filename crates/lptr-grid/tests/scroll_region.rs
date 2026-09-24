//! The scroll region: DECSTBM, a line feed at the region bottom, RI at
//! the region top, SU, and SD.

use lptr_grid::PaneGrid;
use lptr_grid::testing::strip_escapes;

fn rows(grid: &PaneGrid) -> Vec<String> {
    let state = grid.state();
    (0..state.rows).map(|y| state.text(y)).collect()
}

fn numbered(count: u16, scrollback: usize) -> PaneGrid {
    let mut grid = PaneGrid::new(6, count, scrollback);
    for row in 0..count {
        grid.feed(format!("\x1b[{};1Hr{row}", row + 1).as_bytes());
    }
    grid
}

#[test]
fn a_line_feed_at_the_region_bottom_scrolls_only_the_region() {
    let mut grid = numbered(6, 100);
    grid.feed(b"\x1b[2;4r\x1b[4;1H\n");
    assert_eq!(rows(&grid), ["r0", "r2", "r3", "", "r4", "r5"]);
    assert_eq!(grid.state().cursor, (0, 3));
    // As in tmux, the top row of the region goes into the scrollback.
    assert_eq!(grid.history_len(), 1);
    let line = grid.scrollback(0, 1);
    assert_eq!(
        line.iter().map(|l| strip_escapes(l)).collect::<Vec<_>>(),
        ["r1"]
    );
}

#[test]
fn the_rows_do_not_depend_on_the_scrollback_cap() {
    let mut with = numbered(6, 100);
    let mut without = numbered(6, 0);
    for grid in [&mut with, &mut without] {
        grid.feed(b"\x1b[2;4r\x1b[4;1H\n\n\x1b[2;1H\x1bM\x1b[3S\x1b[T");
    }
    assert_eq!(with.state(), without.state());
    assert_eq!(without.history_len(), 0);
}

/// In a pane of one row, the region is that row. A line feed moves the
/// row into the scrollback. RI and SD make the row empty.
#[test]
fn a_pane_of_one_row_scrolls_its_row() {
    let mut grid = PaneGrid::new(6, 1, 100);
    grid.feed(b"abc\n");
    assert_eq!(rows(&grid), [""], "LF at the bottom");
    assert_eq!(grid.history_len(), 1);
    let line = grid.scrollback(0, 1);
    assert_eq!(
        line.iter().map(|l| strip_escapes(l)).collect::<Vec<_>>(),
        ["abc"]
    );
    grid.feed(b"\rrow\x1bM");
    assert_eq!(rows(&grid), [""], "RI at the top");
    grid.feed(b"\rrow\x1b[T");
    assert_eq!(rows(&grid), [""], "SD");
    assert_eq!(grid.history_len(), 1, "RI and SD keep the scrollback");
    assert_eq!(grid.state().cursor, (3, 0));
}

#[test]
fn reverse_index_at_the_region_top_scrolls_down() {
    let mut grid = numbered(6, 100);
    grid.feed(b"\x1b[2;4r\x1b[2;1H\x1bM");
    assert_eq!(rows(&grid), ["r0", "", "r1", "r2", "r4", "r5"]);
    grid.feed(b"\x1b[1;1H\x1bM");
    assert_eq!(
        rows(&grid),
        ["r0", "", "r1", "r2", "r4", "r5"],
        "RI above the region"
    );
    assert_eq!(grid.state().cursor, (0, 0));
}

#[test]
fn scroll_up_and_scroll_down_stay_in_the_region() {
    let mut grid = numbered(6, 100);
    grid.feed(b"\x1b[2;5r\x1b[S");
    assert_eq!(rows(&grid), ["r0", "r2", "r3", "r4", "", "r5"]);
    grid.feed(b"\x1b[2T");
    assert_eq!(rows(&grid), ["r0", "", "", "r2", "r3", "r5"]);
    grid.feed(b"\x1b[9S");
    assert_eq!(
        rows(&grid),
        ["r0", "", "", "", "", "r5"],
        "the count stops at the region height"
    );
}

#[test]
fn a_region_of_one_row_is_refused() {
    let mut grid = numbered(6, 100);
    grid.feed(b"\x1b[2;3H\x1b[3;3r");
    let state = grid.state();
    assert_eq!(state.region, (0, 5));
    assert_eq!(
        state.cursor,
        (2, 1),
        "the refused region does not move the cursor"
    );
    grid.feed(b"\x1b[2;4r\x1b[r");
    assert_eq!(
        grid.state().region,
        (0, 5),
        "CSI r restores the whole screen"
    );
}

#[test]
fn a_pager_keeps_its_status_row() {
    let mut grid = PaneGrid::new(12, 5, 100);
    grid.feed(b"\x1b[5;1H\x1b[7m:status\x1b[m\x1b[1;4r\x1b[4;1H");
    for n in 0..6 {
        grid.feed(format!("\r\nline {n}").as_bytes());
    }
    assert_eq!(
        rows(&grid),
        ["line 2", "line 3", "line 4", "line 5", ":status"]
    );
    assert!(grid.state().cell(0, 4).is_some_and(|c| c.style.reverse));
}
