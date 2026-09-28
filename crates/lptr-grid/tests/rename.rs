//! The name of `ESC k` and DEL never reach the screen, as in tmux.

use lptr_grid::PaneGrid;
use lptr_grid::testing::Color;

fn first_row(bytes: &[&[u8]]) -> String {
    let mut grid = PaneGrid::new(20, 2, 0);
    for part in bytes {
        grid.feed(part);
    }
    grid.state().text(0)
}

#[test]
fn the_name_of_esc_k_is_dropped() {
    assert_eq!(first_row(&[b"\x1bkwindow\x1b\\after"]), "after");
}

#[test]
fn the_name_can_come_in_parts() {
    assert_eq!(first_row(&[b"\x1bkwin", b"dow\x1b", b"\\after"]), "after");
    assert_eq!(
        first_row(&[b"\x1b", b"k", b"na\xe4", b"\xb8\xad\x1b\\ok"]),
        "ok"
    );
}

#[test]
fn a_cancel_or_another_sequence_ends_the_name() {
    assert_eq!(first_row(&[b"\x1bkname\x18after"]), "after");
    assert_eq!(
        first_row(&[b"\x1bkname\nstill\x1b\\x"]),
        "x",
        "a control character is part of the name"
    );
    let mut grid = PaneGrid::new(20, 2, 0);
    grid.feed(b"\x1bkname\x1b[31mred");
    let state = grid.state();
    assert_eq!(state.text(0), "red");
    assert_eq!(state.cell(0, 0).map(|c| c.style.fg), Some(Color::Basic(1)));
}

#[test]
fn delete_is_dropped() {
    assert_eq!(first_row(&[b"a\x7fb"]), "ab");
    assert_eq!(first_row(&[b"\x1b[1;31\x7fm\x7fx"]), "x");
}
