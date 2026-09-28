//! Tab stops: HT, HTS, TBC, CBT, and the reset on a width change.

use lptr_grid::PaneGrid;

fn column(grid: &PaneGrid) -> usize {
    grid.state().cursor.0
}

#[test]
fn default_stops_every_eight_columns() {
    let mut grid = PaneGrid::new(30, 2, 0);
    let mut stops = Vec::new();
    for _ in 0..5 {
        grid.feed(b"\t");
        stops.push(column(&grid));
    }
    assert_eq!(stops, [8, 16, 24, 29, 29], "the last column stops the tab");
    assert_eq!(grid.state().tabs, [8, 16, 24]);
}

#[test]
fn set_and_clear_stops() {
    let mut grid = PaneGrid::new(30, 2, 0);
    grid.feed(b"\x1b[3g\t");
    assert_eq!(column(&grid), 29, "no stops");
    grid.feed(b"\x1b[1;5H\x1bH\x1b[1;12H\x1bH\x1b[1;1H\t");
    assert_eq!(column(&grid), 4);
    grid.feed(b"\t");
    assert_eq!(column(&grid), 11);
    grid.feed(b"\x1b[g\x1b[1;1H\t\t");
    assert_eq!(column(&grid), 29, "TBC 0 cleared the stop at column 11");
    assert_eq!(grid.state().tabs, [4]);
}

#[test]
fn back_tab() {
    let mut grid = PaneGrid::new(30, 2, 0);
    grid.feed(b"\x1b[1;21H\x1b[Z");
    assert_eq!(column(&grid), 16);
    grid.feed(b"\x1b[2Z");
    assert_eq!(column(&grid), 0);
}

#[test]
fn a_width_change_resets_the_stops() {
    let mut grid = PaneGrid::new(30, 2, 0);
    grid.feed(b"\x1b[3g\x1b[1;3H\x1bH");
    assert_eq!(grid.state().tabs, [2]);
    grid.resize(20, 2);
    assert_eq!(grid.state().tabs, [8, 16]);
    grid.feed(b"\x1b[1;3H\x1bH");
    grid.resize(20, 4);
    assert_eq!(
        grid.state().tabs,
        [2, 8, 16],
        "a height change keeps the stops"
    );
}
