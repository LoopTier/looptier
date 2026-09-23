//! Erase commands: EL, ED, and ECH, with the background color of the pen.

use lptr_grid::PaneGrid;
use lptr_grid::testing::Color;

fn filled(cols: u16, rows: u16) -> PaneGrid {
    let mut grid = PaneGrid::new(cols, rows, 100);
    for row in 0..rows {
        let letter = char::from(b'a' + u8::try_from(row).unwrap_or(0));
        let line: String = std::iter::repeat_n(letter, usize::from(cols)).collect();
        grid.feed(format!("\x1b[{};1H{line}", row + 1).as_bytes());
    }
    grid
}

#[test]
fn erase_in_line() {
    let mut grid = PaneGrid::new(10, 3, 100);
    grid.feed(b"0123456789\x1b[1;5H\x1b[K");
    grid.feed(b"\x1b[2;1H0123456789\x1b[2;5H\x1b[1K");
    grid.feed(b"\x1b[3;1H0123456789\x1b[3;5H\x1b[2K");
    let state = grid.state();
    assert_eq!(state.text(0), "0123");
    assert_eq!(state.text(1), "     56789");
    assert_eq!(state.text(2), "");
    assert_eq!(state.cursor, (4, 2), "an erase does not move the cursor");
}

#[test]
fn erase_in_display() {
    let mut grid = filled(5, 4);
    grid.feed(b"\x1b[2;3H\x1b[J");
    let state = grid.state();
    assert_eq!(
        [state.text(0), state.text(1), state.text(2), state.text(3)],
        ["aaaaa", "bb", "", ""]
    );

    let mut grid = filled(5, 4);
    grid.feed(b"\x1b[3;3H\x1b[1J");
    let state = grid.state();
    assert_eq!(
        [state.text(0), state.text(1), state.text(2), state.text(3)],
        ["", "", "   cc", "ddddd"]
    );
}

#[test]
fn erase_of_the_whole_screen_keeps_the_rows_in_the_scrollback() {
    let mut grid = filled(5, 4);
    grid.feed(b"\x1b[2;2H\x1b[2J");
    let state = grid.state();
    assert!((0..4).all(|y| state.text(y).is_empty()));
    assert_eq!(state.cursor, (1, 1));
    assert_eq!(grid.history_len(), 4);
    grid.feed(b"\x1b[3J");
    assert_eq!(grid.history_len(), 0, "ED 3 clears the scrollback");

    let mut grid = filled(5, 4);
    grid.feed(b"\x1b[H\x1b[J");
    assert_eq!(grid.history_len(), 4, "ED 0 at home does the same");

    let mut grid = filled(5, 4);
    grid.feed(b"\x1b[?1049h\x1b[2J\x1b[?1049l");
    assert_eq!(grid.history_len(), 0, "the alternate screen keeps no rows");
}

#[test]
fn an_erase_uses_the_background_of_the_pen() {
    let mut grid = PaneGrid::new(6, 2, 100);
    grid.feed(b"abcdef\x1b[1;3H\x1b[42m\x1b[K");
    grid.feed(b"\x1b[2;1H\x1b[0mxyzuvw\x1b[2;2H\x1b[48;2;1;2;3m\x1b[2X");
    let state = grid.state();
    let bg = |x: usize, y: usize| state.cell(x, y).map(|c| c.style.bg);
    assert_eq!(state.text(0), "ab");
    assert_eq!(bg(1, 0), Some(Color::Default));
    assert_eq!(bg(2, 0), Some(Color::Basic(2)));
    assert_eq!(bg(5, 0), Some(Color::Basic(2)));
    assert_eq!(state.text(1), "x  uvw");
    assert_eq!(bg(1, 1), Some(Color::Rgb(1, 2, 3)));
    assert_eq!(bg(2, 1), Some(Color::Rgb(1, 2, 3)));
    assert_eq!(bg(3, 1), Some(Color::Default));
}

#[test]
fn erasing_half_of_a_wide_character_clears_both_halves() {
    let mut grid = PaneGrid::new(6, 1, 100);
    grid.feed("a中b".as_bytes());
    grid.feed(b"\x1b[1;3H\x1b[X");
    let state = grid.state();
    assert_eq!(state.text(0), "a  b");
    let cell = state
        .cell(1, 0)
        .cloned()
        .unwrap_or_else(|| panic!("no cell"));
    assert_eq!(
        (cell.text.as_str(), cell.width, cell.padding),
        (" ", 1, false)
    );
}
