//! Insert and delete: ICH, DCH, IL, DL, and the insert mode (IRM).

use lptr_grid::PaneGrid;

fn rows(grid: &PaneGrid) -> Vec<String> {
    let state = grid.state();
    (0..state.rows).map(|y| state.text(y)).collect()
}

fn numbered(cols: u16, count: u16) -> PaneGrid {
    let mut grid = PaneGrid::new(cols, count, 100);
    for row in 0..count {
        grid.feed(format!("\x1b[{};1Hr{row}", row + 1).as_bytes());
    }
    grid
}

#[test]
fn insert_and_delete_characters() {
    let mut grid = PaneGrid::new(8, 1, 100);
    grid.feed(b"abcdefgh\x1b[1;3H\x1b[2@");
    assert_eq!(rows(&grid), ["ab  cdef"]);
    grid.feed(b"\x1b[3P");
    assert_eq!(rows(&grid), ["abdef"]);
    assert_eq!(grid.state().cursor, (2, 0));
}

#[test]
fn a_large_insert_count_clears_the_rest_of_the_row() {
    let mut grid = PaneGrid::new(10, 1, 100);
    grid.feed(b"0123456789\x1b[1;3H\x1b[7@");
    assert_eq!(rows(&grid), ["01       2"]);
}

#[test]
fn a_moved_wide_character_that_the_margin_cuts_goes_away() {
    let mut grid = PaneGrid::new(8, 1, 100);
    grid.feed("abcdef中".as_bytes());
    grid.feed(b"\x1b[1;1H\x1b[@");
    assert_eq!(rows(&grid), [" abcdef"]);
}

#[test]
fn insert_and_delete_lines_outside_a_region() {
    let mut grid = numbered(4, 5);
    grid.feed(b"\x1b[2;1H\x1b[2L");
    assert_eq!(rows(&grid), ["r0", "", "", "r1", "r2"]);
    grid.feed(b"\x1b[1M");
    assert_eq!(rows(&grid), ["r0", "", "r1", "r2", ""]);
    grid.feed(b"\x1b[2;1H\x1b[9L");
    assert_eq!(
        rows(&grid),
        ["r0", "", "", "", ""],
        "a large count clears the rest"
    );
}

#[test]
fn insert_and_delete_lines_inside_a_region() {
    let mut grid = numbered(4, 6);
    grid.feed(b"\x1b[2;4r\x1b[3;1H\x1b[5L");
    assert_eq!(rows(&grid), ["r0", "r1", "", "", "r4", "r5"]);
    let mut grid = numbered(4, 6);
    grid.feed(b"\x1b[2;4r\x1b[2;1H\x1b[M");
    assert_eq!(rows(&grid), ["r0", "r2", "r3", "", "r4", "r5"]);
}

#[test]
fn insert_mode_moves_the_rest_of_the_row() {
    let mut grid = PaneGrid::new(8, 1, 100);
    grid.feed(b"abcdef\x1b[1;3H\x1b[4hXY\x1b[4lZ");
    assert_eq!(rows(&grid), ["abXYZdef"]);
}
