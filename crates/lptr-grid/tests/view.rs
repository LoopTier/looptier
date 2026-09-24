//! The read view for a client that draws the pane: the size, the cursor,
//! the modes, and the cells of a row.

use lptr_grid::testing::replay;
use lptr_grid::{Color, CursorStyle, PaneGrid, attr, mode};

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

/// The styles in the order of their DECSCUSR value.
const STYLES: [CursorStyle; 7] = [
    CursorStyle::Default,
    CursorStyle::BlinkingBlock,
    CursorStyle::SteadyBlock,
    CursorStyle::BlinkingUnderline,
    CursorStyle::SteadyUnderline,
    CursorStyle::BlinkingBar,
    CursorStyle::SteadyBar,
];

/// Checks the style and the blink bit of `grid` and of a client grid that
/// a snapshot of `grid` rebuilds.
fn check_style(grid: &PaneGrid, style: CursorStyle, blinking: bool, case: &str) {
    assert_eq!(grid.cursor_style(), style, "{case}");
    let blink = grid.modes() & mode::CURSOR_BLINKING != 0;
    assert_eq!(blink, blinking, "{case}: the blink bit");
    let client = replay(grid, 0);
    assert_eq!(client.cursor_style(), style, "{case}: after the snapshot");
    if let Some(difference) = grid.state().difference(&client.state()) {
        panic!("{case}: the snapshot differs: {difference}");
    }
}

/// DECSCUSR 0 to 6 give the seven styles, from each of the seven styles.
#[test]
fn cursor_styles_follow_decscusr() {
    for (value, style) in STYLES.iter().enumerate() {
        assert_eq!(usize::from(style.decscusr()), value);
    }
    for from in 0..STYLES.len() {
        for (to, &style) in STYLES.iter().enumerate() {
            let mut grid = PaneGrid::new(10, 3, 0);
            grid.feed(format!("\x1b[{from} q\x1b[{to} q").as_bytes());
            // DECSCUSR 0 keeps the blink state of the style before it.
            let blinking = if to == 0 { from % 2 == 1 } else { to % 2 == 1 };
            check_style(&grid, style, blinking, &format!("{from} then {to}"));
        }
    }
}

/// Private mode 12 changes the blink of a set shape. An unknown value of
/// Ps has no effect, and RIS keeps the shape but ends the blink.
#[test]
fn the_blink_mode_and_the_cursor_style() {
    let cases: [(&[u8], CursorStyle, bool); 7] = [
        (b"", CursorStyle::Default, false),
        (b"\x1b[2 q\x1b[?12h", CursorStyle::BlinkingBlock, true),
        (b"\x1b[5 q\x1b[?12l", CursorStyle::SteadyBar, false),
        (b"\x1b[?12h", CursorStyle::Default, true),
        (b"\x1b[?12h\x1b[0 q", CursorStyle::Default, true),
        (b"\x1b[4 q\x1b[7 q", CursorStyle::SteadyUnderline, false),
        (b"\x1b[1 q\x1bc", CursorStyle::SteadyBlock, false),
    ];
    for (bytes, style, blinking) in cases {
        let mut grid = PaneGrid::new(10, 3, 0);
        grid.feed(bytes);
        check_style(&grid, style, blinking, &format!("{bytes:?}"));
    }
}
