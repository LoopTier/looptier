//! The alternate screen: private modes 47, 1047, and 1049.

use lptr_grid::PaneGrid;
use lptr_grid::testing::Color;

fn rows(grid: &PaneGrid) -> Vec<String> {
    let state = grid.state();
    (0..state.rows).map(|y| state.text(y)).collect()
}

#[test]
fn mode_1049_saves_the_cursor_and_brings_back_the_screen() {
    let mut grid = PaneGrid::new(10, 3, 100);
    grid.feed(b"shell$\x1b[2;3H\x1b[31m\x1b[?1049h");
    let state = grid.state();
    assert!(state.primary.is_some());
    assert_eq!(
        rows(&grid),
        ["", "", ""],
        "the alternate screen starts empty"
    );
    assert_eq!(state.cursor, (2, 1));
    assert_eq!(state.alternate_cursor, Some((2, 1)));
    assert_eq!(state.alternate_style.fg, Color::Basic(1));
    assert_eq!(
        state.primary.as_ref().map(|rows| rows[0].text()),
        Some("shell$".to_owned())
    );

    grid.feed(b"\x1b[Hvim\x1b[0m\x1b[3;9H\x1b[?1049l");
    let state = grid.state();
    assert!(state.primary.is_none());
    assert_eq!(rows(&grid), ["shell$", "", ""]);
    assert_eq!(state.cursor, (2, 1), "the saved cursor");
    assert_eq!(state.pen.style.fg, Color::Basic(1), "the saved pen");
}

#[test]
fn mode_47_keeps_the_cursor() {
    let mut grid = PaneGrid::new(10, 3, 100);
    grid.feed(b"shell$\x1b[?47h\x1b[3;3Hx\x1b[?47l");
    assert_eq!(rows(&grid), ["shell$", "", ""]);
    assert_eq!(grid.state().cursor, (3, 2));
    grid.feed(b"\x1b[?1047h\x1b[1;1Hy\x1b[?1047l");
    assert_eq!(rows(&grid), ["shell$", "", ""]);
}

#[test]
fn the_alternate_screen_adds_nothing_to_the_scrollback() {
    let mut grid = PaneGrid::new(10, 3, 100);
    grid.feed(b"\x1b[?1049h");
    for n in 0..20 {
        grid.feed(format!("line {n}\r\n").as_bytes());
    }
    assert_eq!(grid.history_len(), 0);
    grid.feed(b"\x1b[?1049l");
    assert_eq!(grid.history_len(), 0);
}

#[test]
fn a_second_switch_on_changes_nothing() {
    let mut grid = PaneGrid::new(10, 3, 100);
    grid.feed(b"\x1b[?1049hx\x1b[3;3H\x1b[?1049h");
    let state = grid.state();
    assert_eq!(state.text(0), "x");
    assert_eq!(state.alternate_cursor, Some((0, 0)));
}

#[test]
fn a_resize_changes_both_screens() {
    let mut grid = PaneGrid::new(10, 5, 100);
    for row in 0..5 {
        grid.feed(format!("\x1b[{};1Hp{row}", row + 1).as_bytes());
    }
    grid.feed(b"\x1b[5;1H\x1b[?1049halt");
    grid.resize(10, 3);
    let state = grid.state();
    assert_eq!(state.rows, 3);
    assert_eq!(
        state.text(0),
        "",
        "the alternate rows above the cursor go away"
    );
    assert_eq!(state.alternate_cursor, Some((0, 2)));
    assert_eq!(
        grid.history_len(),
        2,
        "two primary rows went into the scrollback"
    );
    grid.feed(b"\x1b[?1049l");
    assert_eq!(rows(&grid), ["p2", "p3", "p4"]);
    assert_eq!(grid.state().cursor, (0, 2));
}
