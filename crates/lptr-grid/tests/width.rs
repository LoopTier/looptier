//! Cell widths: wide characters, combining marks, the override list, and
//! a write over half of a wide character.

#[allow(dead_code)]
#[path = "corpus/cases.rs"]
mod cases;

use lptr_grid::PaneGrid;
use lptr_grid::testing::{CellView, State};

fn cell(state: &State, x: usize, y: usize) -> CellView {
    state
        .cell(x, y)
        .cloned()
        .unwrap_or_else(|| panic!("no cell at {x}, {y}"))
}

/// The text and width of a cell, or `None` for a padding cell.
fn shape(state: &State, x: usize, y: usize) -> Option<(String, u8)> {
    let cell = cell(state, x, y);
    (!cell.padding).then_some((cell.text, cell.width))
}

fn after(bytes: &[u8]) -> State {
    let mut grid = PaneGrid::new(10, 2, 0);
    grid.feed(bytes);
    grid.state()
}

/// Wide characters take two cells, and a combining mark joins the cell
/// before it. A write over half of a wide character clears both cells.
/// The corpus stream of wide characters gives its hand-written result.
///
/// Falsification: let `Screen::overwrite` keep the character of a padding
/// cell. The write at the second column then leaves the first column, and
/// the half-overwrite assertions go RED.
#[test]
fn wide_and_combining() {
    // CJK characters take two cells: the character and a padding cell.
    let state = after("中文".as_bytes());
    assert_eq!(shape(&state, 0, 0), Some(("中".to_owned(), 2)));
    assert_eq!(shape(&state, 1, 0), None);
    assert_eq!(shape(&state, 2, 0), Some(("文".to_owned(), 2)));
    assert_eq!(shape(&state, 3, 0), None);
    assert_eq!(state.cursor, (4, 0));

    // A combining mark joins the cell before it.
    let state = after("e\u{301}x".as_bytes());
    assert_eq!(shape(&state, 0, 0), Some(("e\u{301}".to_owned(), 1)));
    assert_eq!(shape(&state, 1, 0), Some(("x".to_owned(), 1)));
    assert_eq!(state.cursor, (2, 0));

    // U+270C VICTORY HAND is on the override list: two cells, where the
    // unicode-width table gives one. U+2764 is not on the list.
    let state = after("\u{270C}\u{2764}".as_bytes());
    assert_eq!(shape(&state, 0, 0), Some(("\u{270C}".to_owned(), 2)));
    assert_eq!(shape(&state, 1, 0), None);
    assert_eq!(shape(&state, 2, 0), Some(("\u{2764}".to_owned(), 1)));
    assert_eq!(state.cursor, (3, 0));

    // A write over half of a wide character clears both cells.
    let state = after("中\x1b[1;2Hx".as_bytes());
    assert_eq!(shape(&state, 0, 0), Some((" ".to_owned(), 1)));
    assert_eq!(shape(&state, 1, 0), Some(("x".to_owned(), 1)));
    let state = after("中\x1b[1;1Hy".as_bytes());
    assert_eq!(shape(&state, 0, 0), Some(("y".to_owned(), 1)));
    assert_eq!(shape(&state, 1, 0), Some((" ".to_owned(), 1)));
    let state = after("中文\x1b[1;2H字".as_bytes());
    assert_eq!(state.text(0), " 字");
    assert_eq!(shape(&state, 3, 0), Some((" ".to_owned(), 1)));

    // The grid equals the expected result of the corpus stream.
    let case = cases::all()
        .into_iter()
        .find(|case| case.name == "wide characters")
        .expect("the corpus holds the stream of wide characters");
    let differences = cases::check(&case, &cases::replay(&case));
    assert!(differences.is_empty(), "{}", differences.join("\n"));
}

#[test]
fn a_wide_character_never_splits_at_the_margin() {
    let mut grid = PaneGrid::new(5, 2, 0);
    grid.feed("abcd中".as_bytes());
    let state = grid.state();
    assert_eq!(state.text(0), "abcd");
    assert!(state.screen[0].wrapped);
    assert_eq!(state.text(1), "中");
    assert_eq!(state.cursor, (2, 1));
}

#[test]
fn emoji_sequences_take_one_cell() {
    let state = after("\u{1F44D}\u{1F3FD}|".as_bytes());
    assert_eq!(
        shape(&state, 0, 0),
        Some(("\u{1F44D}\u{1F3FD}".to_owned(), 2))
    );
    assert_eq!(shape(&state, 2, 0), Some(("|".to_owned(), 1)));

    let family = "\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}";
    let state = after(format!("{family}|").as_bytes());
    assert_eq!(shape(&state, 0, 0), Some((family.to_owned(), 2)));
    assert_eq!(shape(&state, 2, 0), Some(("|".to_owned(), 1)));

    let state = after("\u{1F1FA}\u{1F1F8}\u{1F1EC}|".as_bytes());
    assert_eq!(
        shape(&state, 0, 0),
        Some(("\u{1F1FA}\u{1F1F8}".to_owned(), 2))
    );
    assert_eq!(
        shape(&state, 2, 0),
        Some(("\u{1F1EC}".to_owned(), 1)),
        "a third indicator stays apart"
    );

    // VS16 asks for the emoji form: the cell becomes two columns wide.
    let state = after("\u{2764}\u{FE0F}|".as_bytes());
    assert_eq!(
        shape(&state, 0, 0),
        Some(("\u{2764}\u{FE0F}".to_owned(), 2))
    );
    assert_eq!(state.cursor, (3, 0));
}

#[test]
fn a_mark_with_no_cell_before_it_is_dropped() {
    let state = after("\u{301}a".as_bytes());
    assert_eq!(state.text(0), "a");
    assert_eq!(state.cursor, (1, 0));
    let state = after("a\r\u{301}".as_bytes());
    assert_eq!(shape(&state, 0, 0), Some(("a".to_owned(), 1)));
}

#[test]
fn line_drawing_characters() {
    let state = after(b"\x1b(0lqk\x1b(Bq\x0e\x0fx\x1b)0\x0ex");
    assert_eq!(state.text(0), "\u{250C}\u{2500}\u{2510}qx\u{2502}");
}
