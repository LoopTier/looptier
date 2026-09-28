//! A change of the size: the height moves rows into and out of the
//! scrollback; the width keeps the cells and cuts them on read; no reflow.

use lptr_grid::PaneGrid;

fn rows(grid: &PaneGrid) -> Vec<String> {
    let state = grid.state();
    (0..state.rows).map(|y| state.text(y)).collect()
}

fn filled(cols: u16, count: u16) -> PaneGrid {
    let mut grid = PaneGrid::new(cols, count, 100);
    for n in 0..count {
        grid.feed(format!("\x1b[{};1Hrow {n}", n + 1).as_bytes());
    }
    grid
}

#[test]
fn height_and_width_rules() {
    // A lower screen moves its top rows into the scrollback. A taller
    // screen takes them back.
    let mut grid = filled(20, 10);
    assert_eq!(grid.state().cursor, (5, 9));
    grid.resize(20, 6);
    assert_eq!(
        rows(&grid),
        ["row 4", "row 5", "row 6", "row 7", "row 8", "row 9"]
    );
    assert_eq!(grid.state().cursor, (5, 5));
    assert_eq!((grid.history_len(), grid.history_scrolled()), (4, 4));
    grid.resize(20, 10);
    assert_eq!(rows(&grid)[0], "row 0");
    assert_eq!(rows(&grid)[9], "row 9");
    assert_eq!(grid.state().cursor, (5, 9));
    assert_eq!(grid.history_len(), 0);

    // The rows below the cursor go first.
    let mut grid = filled(20, 10);
    grid.feed(b"\x1b[3;1H\x1b[2;4r\x1b[3;1H");
    grid.resize(20, 6);
    assert_eq!(
        rows(&grid),
        ["row 0", "row 1", "row 2", "row 3", "row 4", "row 5"]
    );
    assert_eq!(grid.state().cursor, (0, 2));
    assert_eq!(grid.history_len(), 0);
    assert_eq!(
        grid.state().region,
        (0, 5),
        "a height change resets the region"
    );
    // No scrolled rows to take back: the new rows are empty.
    grid.resize(20, 8);
    assert_eq!(rows(&grid)[6..], ["", ""]);

    // A narrower screen keeps the cells and cuts them on read.
    let mut grid = PaneGrid::new(10, 3, 100);
    grid.feed(b"abcdefghij");
    grid.resize(5, 3);
    assert_eq!(rows(&grid)[0], "abcde");
    assert_eq!(grid.state().cursor, (4, 0));
    grid.resize(10, 3);
    assert_eq!(rows(&grid)[0], "abcdefghij");

    // Wrap flags stay; nothing reflows.
    let mut grid = PaneGrid::new(5, 3, 100);
    grid.feed(b"abcdefg");
    assert!(grid.state().screen[0].wrapped);
    grid.resize(8, 3);
    let state = grid.state();
    assert!(state.screen[0].wrapped);
    assert_eq!(rows(&grid)[..2], ["abcde", "fg"]);
    grid.resize(3, 3);
    assert!(grid.state().screen[0].wrapped);
    assert_eq!(rows(&grid)[..2], ["abc", "fg"]);

    // A wide character that the margin cuts reads as empty and comes back.
    let mut grid = PaneGrid::new(5, 2, 100);
    grid.feed("abc中".as_bytes());
    grid.resize(4, 2);
    let state = grid.state();
    assert_eq!(state.text(0), "abc");
    assert!(
        state
            .cell(3, 0)
            .is_some_and(|c| !c.padding && c.text == " ")
    );
    grid.resize(5, 2);
    assert_eq!(grid.state().text(0), "abc中");
}

#[test]
fn a_resize_keeps_the_scrollback() {
    let mut grid = PaneGrid::new(80, 24, 10_000);
    for n in 0..3_000 {
        grid.feed(format!("\x1b[38;2;1;2;3mline {n}\r\n").as_bytes());
    }
    let before = grid.history_len();
    assert_eq!(before, 3_000 - 23);
    // The budget bounds the scrollback alone, so a large pane keeps it.
    // The taller screen takes back 176 rows.
    grid.resize(500, 200);
    assert_eq!(grid.history_len(), before - 176);
    assert!(grid.history_bytes() < lptr_grid::MEMORY_BUDGET_BYTES);
}

#[test]
fn a_write_at_a_narrow_margin_leaves_no_loose_padding() {
    // A wide character sits on the last visible column of a narrower pane.
    // A write there must also clear its hidden second column.
    let mut grid = PaneGrid::new(7, 2, 100);
    grid.feed("abcd中".as_bytes());
    grid.resize(5, 2);
    grid.feed(b"\x1b[1;5HX");
    grid.resize(7, 2);
    let state = grid.state();
    assert_eq!(state.text(0), "abcdX");
    assert!(state.cell(5, 0).is_some_and(|c| !c.padding));
}
