//! Modes: DECSET and DECRST, SM and RM, DECKPAM and DECKPNM, DECSCUSR,
//! and the reset.

use lptr_grid::{PaneGrid, mode};

fn modes(grid: &PaneGrid) -> u32 {
    grid.snapshot().modes
}

#[test]
fn a_new_grid_shows_the_cursor_and_wraps() {
    let grid = PaneGrid::new(10, 3, 0);
    assert_eq!(modes(&grid), mode::CURSOR_VISIBLE | mode::AUTOWRAP);
}

#[test]
fn input_modes() {
    let mut grid = PaneGrid::new(10, 3, 0);
    let base = mode::CURSOR_VISIBLE | mode::AUTOWRAP;
    let cases: [(&[u8], u32); 13] = [
        (b"\x1b[?1h", mode::APPLICATION_CURSOR_KEYS),
        (b"\x1b=", mode::APPLICATION_KEYPAD),
        (b"\x1b[?1000h", mode::MOUSE_NORMAL),
        (b"\x1b[?1002h", mode::MOUSE_BUTTON_EVENT),
        (b"\x1b[?1003h", mode::MOUSE_ANY_EVENT),
        (b"\x1b[?1004h", mode::FOCUS_EVENTS),
        (b"\x1b[?1005h", mode::MOUSE_UTF8),
        (b"\x1b[?1006h", mode::MOUSE_SGR),
        (b"\x1b[?2004h", mode::BRACKETED_PASTE),
        (b"\x1b[?2026h", mode::SYNCHRONIZED_OUTPUT),
        (b"\x1b[4h", mode::INSERT),
        (b"\x1b[20h", mode::NEW_LINE),
        (b"\x1b[?1049h", mode::ALTERNATE_SCREEN),
    ];
    for (sequence, bit) in cases {
        let mut grid_one = PaneGrid::new(10, 3, 0);
        grid_one.feed(sequence);
        assert_eq!(modes(&grid_one), base | bit, "{sequence:?}");
    }
    grid.feed(b"\x1b[?1000h\x1b[?1002h");
    assert_eq!(
        modes(&grid) & mode::MOUSE_NORMAL,
        0,
        "one mouse level at a time"
    );
    grid.feed(b"\x1b[?1003l");
    assert_eq!(modes(&grid), base, "any mouse reset clears every level");
    grid.feed(b"\x1b=\x1b>\x1b[?25l");
    assert_eq!(modes(&grid), mode::AUTOWRAP);
}

#[test]
fn several_modes_in_one_sequence() {
    let mut grid = PaneGrid::new(10, 3, 0);
    grid.feed(b"\x1b[?1;2004;1006h");
    let expected = mode::APPLICATION_CURSOR_KEYS | mode::BRACKETED_PASTE | mode::MOUSE_SGR;
    assert_eq!(modes(&grid) & expected, expected);
    grid.feed(b"\x1b[?1;2004;1006l");
    assert_eq!(modes(&grid) & expected, 0);
}

#[test]
fn without_autowrap_the_cursor_stays_on_the_last_column() {
    let mut grid = PaneGrid::new(10, 3, 0);
    grid.feed(b"\x1b[?7l0123456789ab");
    let state = grid.state();
    assert_eq!(state.text(0), "012345678b");
    assert_eq!(state.cursor, (9, 0));
    assert!(!state.screen[0].wrapped);
    assert_eq!(state.text(1), "");
    grid.feed("\x1b[1;9H中".as_bytes());
    assert_eq!(
        grid.state().text(0),
        "01234567中",
        "a wide character that fits"
    );
    grid.feed("\x1b[1;10H中".as_bytes());
    assert_eq!(
        grid.state().text(0),
        "01234567中",
        "one that does not fit is dropped"
    );
}

#[test]
fn cursor_shape_and_blink() {
    let mut grid = PaneGrid::new(10, 3, 0);
    grid.feed(b"\x1b[5 q");
    assert_eq!(grid.state().cursor_shape, "Bar");
    assert_ne!(modes(&grid) & mode::CURSOR_BLINKING, 0);
    grid.feed(b"\x1b[2 q");
    assert_eq!(grid.state().cursor_shape, "Block");
    assert_eq!(modes(&grid) & mode::CURSOR_BLINKING, 0);
    grid.feed(b"\x1b[?12h\x1b[0 q");
    assert_eq!(grid.state().cursor_shape, "Default");
    assert_ne!(
        modes(&grid) & mode::CURSOR_BLINKING,
        0,
        "DECSCUSR 0 keeps the blink"
    );
}

#[test]
fn a_reset_restores_the_initial_state() {
    let mut grid = PaneGrid::new(10, 3, 100);
    grid.feed(b"text\x1b[?1h\x1b[?1000h\x1b[4h\x1b[?7l\x1b[2;3r\x1b[1;31m\x1b(0\x1b[3g");
    grid.feed(b"\x1bc");
    let state = grid.state();
    assert_eq!(modes(&grid), mode::CURSOR_VISIBLE | mode::AUTOWRAP);
    assert_eq!(state.region, (0, 2));
    assert_eq!(state.tabs, [8]);
    assert_eq!(state.pen, Default::default());
    assert_eq!(state.cursor, (0, 0));
    assert_eq!(state.text(0), "");
    assert_eq!(
        grid.history_len(),
        1,
        "the reset keeps the old rows in the scrollback"
    );
}

#[test]
fn new_line_mode_returns_to_column_zero() {
    let mut grid = PaneGrid::new(10, 5, 0);
    grid.feed(b"\x1b[20hab\ncd\x0bef\x0cgh");
    let state = grid.state();
    assert_eq!(state.text(1), "cd", "LF returns to column 0");
    assert_eq!(state.text(2), "ef", "VT returns to column 0");
    assert_eq!(state.text(3), "gh", "FF returns to column 0");
    assert_eq!(state.cursor, (2, 3));
    grid.feed(b"\x1bDi");
    assert_eq!(
        grid.state().text(4),
        "  i",
        "IND is not a line feed of the mode"
    );
    grid.feed(b"\x1b[20l\x1b[1;1Hx\ny");
    assert_eq!(
        grid.state().text(1),
        "cy",
        "without the mode, LF keeps the column"
    );
    assert_eq!(modes(&grid) & mode::NEW_LINE, 0);
}

#[test]
fn a_snapshot_keeps_the_new_line_mode() {
    let mut grid = PaneGrid::new(10, 3, 0);
    grid.feed(b"\x1b[20hab");
    let mut client = lptr_grid::testing::replay(&grid, 0);
    assert_eq!(client.state(), grid.state());
    client.feed(b"\ncd");
    grid.feed(b"\ncd");
    assert_eq!(client.state().text(1), "cd");
    assert_eq!(client.state(), grid.state());
}
