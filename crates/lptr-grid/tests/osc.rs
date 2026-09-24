//! OSC strings: the title (OSC 0 and 2), the title stack (CSI 22 t and
//! 23 t), the working directory (OSC 7), and the strings without effect.

use lptr_grid::PaneGrid;

#[test]
fn osc_0_and_2_set_the_title() {
    let mut grid = PaneGrid::new(10, 3, 0);
    grid.feed(b"\x1b]0;first\x07");
    assert_eq!(grid.state().title, "first");
    grid.feed(b"\x1b]2;second\x1b\\");
    assert_eq!(grid.state().title, "second");
    grid.feed(b"\x1b]2;a;b\x07");
    assert_eq!(grid.state().title, "a;b", "a title can hold a semicolon");
    grid.feed(b"\x1b]2;tab\there\x07");
    assert_eq!(grid.state().title, "tabhere", "control characters go away");
    grid.feed(b"\x1b]1;icon\x07");
    assert_eq!(grid.state().title, "tabhere", "OSC 1 names the icon only");
    assert_eq!(grid.state().text(0), "", "a title never reaches the screen");
}

#[test]
fn the_title_stack() {
    let mut grid = PaneGrid::new(10, 3, 0);
    grid.feed(b"\x1b]2;one\x07\x1b[22;0t\x1b]2;two\x07\x1b[22;2t\x1b]2;three\x07");
    assert_eq!(grid.state().titles, ["one", "two"]);
    grid.feed(b"\x1b[23;0t");
    assert_eq!(grid.state().title, "two");
    grid.feed(b"\x1b[23;2t");
    assert_eq!(grid.state().title, "one");
    grid.feed(b"\x1b[23;0t");
    assert_eq!(grid.state().title, "one", "an empty stack changes nothing");
    grid.feed(b"\x1b[22t");
    assert!(
        grid.state().titles.is_empty(),
        "the push needs its second value"
    );
    for n in 0..12 {
        grid.feed(format!("\x1b]2;t{n}\x07\x1b[22;0t").as_bytes());
    }
    let titles = grid.state().titles;
    assert_eq!(titles.len(), 10, "the stack keeps ten titles");
    assert_eq!(titles.first().map(String::as_str), Some("t2"));
}

#[test]
fn osc_7_sets_the_working_directory() {
    let mut grid = PaneGrid::new(10, 3, 0);
    grid.feed(b"\x1b]7;file://host/home/user\x07");
    assert_eq!(grid.state().path, "file://host/home/user");
}

#[test]
fn other_strings_have_no_effect() {
    let mut grid = PaneGrid::new(10, 3, 0);
    let before = grid.state();
    let replies = grid.feed(b"\x1b]52;c;aGVsbG8=\x07\x1b]52;c;?\x07\x1b]4;1;?\x07\x1b]11;?\x07");
    assert!(replies.is_empty(), "no clipboard and no color answers");
    let replies =
        grid.feed(b"\x1bPtmux;hello\x1b\\\x1b_Gf=1;AAAA\x1b\\\x1bXsos\x1b\\\x1b^pm\x1b\\");
    assert!(replies.is_empty(), "no passthrough");
    assert_eq!(grid.state(), before);
}

#[test]
fn an_escape_ends_a_dcs_string() {
    // The grid follows the vte parser here, not tmux: any ESC ends a DCS
    // string. The next sequence then has its normal effect. With the tmux
    // rule and no timer, one stray DCS would hide all later output.
    let mut grid = PaneGrid::new(10, 3, 0);
    grid.feed(b"\x1bPtmux;\x1b\x1b]2;inner\x07\x1b\\after");
    let state = grid.state();
    assert_eq!(state.title, "inner");
    assert_eq!(state.text(0), "after");
}

/// The most bytes of the record of an open OSC string: ESC, `]`, 4096
/// body bytes, and 16 `;` bytes.
const OPEN_OSC_MAX: usize = 2 + 4096 + 16;

#[test]
fn a_string_without_an_end_stays_bounded() {
    let mut grid = PaneGrid::new(10, 3, 0);
    let before = grid.memory_bytes();
    grid.feed(b"\x1b]2;");
    for _ in 0..1024 {
        grid.feed(&[b';'; 1024]);
    }
    grid.feed(&vec![b'a'; 1 << 20]);
    let tail = grid.state().parser_tail;
    assert!(
        tail.len() <= OPEN_OSC_MAX,
        "the open string keeps {} bytes",
        tail.len()
    );
    assert!(
        grid.memory_bytes() < before + 3 * OPEN_OSC_MAX,
        "the open string holds {} bytes",
        grid.memory_bytes() - before
    );
    grid.feed(b"\x07after");
    assert_eq!(grid.state().text(0), "after");

    let mut grid = PaneGrid::new(10, 3, 0);
    grid.feed(b"\x1b]2;");
    grid.feed(&vec![b'a'; 1 << 20]);
    grid.feed(b"\x07after");
    let state = grid.state();
    assert!(state.title.len() <= 4096);
    assert!(state.title.starts_with("aaaa"));
    assert_eq!(state.text(0), "after");
}

#[test]
fn semicolons_in_an_open_string_stay_bounded() {
    let mut grid = PaneGrid::new(10, 3, 0);
    grid.feed(b"\x1b]");
    for _ in 0..100_000 {
        grid.feed(b";;;;;;;;;;");
    }
    let tail = grid.state().parser_tail;
    assert_eq!(tail.len(), 2 + 16, "the record keeps 16 semicolons");
    grid.feed(b"\x07ok");
    assert_eq!(grid.state().text(0), "ok");
}
