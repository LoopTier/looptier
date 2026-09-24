//! The read view for a client that draws the pane: the size, the cursor,
//! the modes, and the cells of a row.

use lptr_grid::{Color, PaneGrid, attr, mode};

#[test]
fn size_cursor_and_modes() {
    let mut grid = PaneGrid::new(12, 4, 0);
    grid.feed(b"\x1b[3;5H\x1b[?25l\x1b[?1049h");
    assert_eq!(grid.size(), (12, 4));
    let cursor = grid.cursor();
    assert_eq!((cursor.col, cursor.row), (4, 2));
    assert_eq!(grid.modes() & mode::CURSOR_VISIBLE, 0);
    assert_ne!(grid.modes() & mode::ALTERNATE_SCREEN, 0);
    assert_eq!(grid.modes(), grid.snapshot().modes);
}

#[test]
fn cells_of_a_row() {
    let mut grid = PaneGrid::new(12, 3, 0);
    grid.feed("\x1b[1;31;48;5;17mab\x1b[0m中\x1b[4:3;58;2;1;2;3me\u{301}".as_bytes());
    let cells = grid.cells(0, 0, 12);
    assert_eq!(cells.len(), 12);

    let a = cells[0];
    assert_eq!((a.text(), a.width(), a.is_padding()), ("a", 1, false));
    assert_eq!(a.attrs(), attr::BOLD);
    assert_eq!((a.fg(), a.bg()), (Color::Basic(1), Color::Palette(17)));

    let wide = cells[2];
    assert_eq!((wide.text(), wide.width()), ("中", 2));
    assert_eq!(wide.attrs(), 0);
    let padding = cells[3];
    assert_eq!((padding.width(), padding.is_padding()), (0, true));

    let mark = cells[4];
    assert_eq!((mark.text(), mark.width()), ("e\u{301}", 1));
    assert_eq!(mark.attrs(), attr::UNDERLINE_CURLY);
    assert_eq!(mark.underline_color(), Color::Rgb(1, 2, 3));

    let empty = cells[5];
    assert_eq!((empty.text(), empty.width()), (" ", 1));
    assert_eq!((empty.fg(), empty.bg()), (Color::Default, Color::Default));
}

#[test]
fn a_part_of_a_row() {
    let mut grid = PaneGrid::new(12, 3, 0);
    grid.feed("a中b".as_bytes());
    // A part that starts on the second column of a wide character starts
    // with its padding cell.
    let part = grid.cells(0, 2, 2);
    assert_eq!(part.len(), 2);
    assert!(part[0].is_padding());
    assert_eq!(part[1].text(), "b");
    // A part past the right margin is cut to it.
    assert_eq!(grid.cells(0, 10, 5).len(), 2);
    // A row or a column past the screen gives no cells.
    assert!(grid.cells(3, 0, 5).is_empty());
    assert!(grid.cells(0, 12, 5).is_empty());
    // A wide character that a narrower screen cuts reads as an empty cell.
    grid.resize(2, 3);
    let cut = grid.cells(0, 0, 2);
    assert_eq!(cut[1].text(), " ");
    assert!(!cut[1].is_padding());
}
