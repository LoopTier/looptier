//! SGR: the attributes, 16 colors, 256 colors, direct colors, underline
//! styles, and underline colors.

use lptr_grid::PaneGrid;
use lptr_grid::testing::{Color, StyleView};

/// The style of a character that follows `sequence`.
fn style_after(sequence: &str) -> StyleView {
    let mut grid = PaneGrid::new(10, 1, 0);
    grid.feed(format!("{sequence}x").as_bytes());
    grid.state()
        .cell(0, 0)
        .map(|c| c.style)
        .unwrap_or_else(|| panic!("no cell"))
}

#[test]
fn attributes_turn_on_and_off() {
    let on = style_after("\x1b[1;2;3;4;5;7;8;9;53m");
    assert!(on.bold && on.dim && on.italic && on.blink && on.reverse);
    assert!(on.hidden && on.strikethrough && on.overline);
    assert_eq!(on.underline, 1);
    let off = style_after("\x1b[1;2;3;4;5;7;8;9;53m\x1b[22;23;24;25;27;28;29;55m");
    assert_eq!(off, StyleView::default());
}

#[test]
fn underline_styles() {
    assert_eq!(style_after("\x1b[21m").underline, 2);
    assert_eq!(style_after("\x1b[4:3m").underline, 3);
    assert_eq!(style_after("\x1b[4:4m").underline, 4);
    assert_eq!(style_after("\x1b[4m\x1b[4:5m").underline, 5);
    assert_eq!(style_after("\x1b[4:3m\x1b[4:0m").underline, 0);
}

#[test]
fn basic_and_bright_colors() {
    let style = style_after("\x1b[31;42m");
    assert_eq!((style.fg, style.bg), (Color::Basic(1), Color::Basic(2)));
    let style = style_after("\x1b[91;102m");
    assert_eq!((style.fg, style.bg), (Color::Bright(1), Color::Bright(2)));
    let style = style_after("\x1b[31;42m\x1b[39;49m");
    assert_eq!((style.fg, style.bg), (Color::Default, Color::Default));
}

#[test]
fn palette_colors() {
    let style = style_after("\x1b[38;5;208;48;5;17m");
    assert_eq!(
        (style.fg, style.bg),
        (Color::Palette(208), Color::Palette(17))
    );
    assert_eq!(style_after("\x1b[38:5:99m").fg, Color::Palette(99));
    assert_eq!(style_after("\x1b[31m\x1b[38;5;300m").fg, Color::Default);
    let style = style_after("\x1b[58;5;196m");
    assert_eq!(style.underline_color, Color::Palette(196));
    assert_eq!(
        style_after("\x1b[58;5;196;59m").underline_color,
        Color::Default
    );
}

#[test]
fn direct_colors() {
    assert_eq!(style_after("\x1b[38;2;1;2;3m").fg, Color::Rgb(1, 2, 3));
    assert_eq!(style_after("\x1b[48:2::4:5:6m").bg, Color::Rgb(4, 5, 6));
    assert_eq!(style_after("\x1b[48:2:7:8:9m").bg, Color::Rgb(7, 8, 9));
    let style = style_after("\x1b[58;2;10;20;30m");
    assert_eq!(style.underline_color, Color::Rgb(10, 20, 30));
}

#[test]
fn a_direct_color_above_255_turns_into_codes() {
    // As in tmux: the color has no effect, and 1 and 3 then set bold and
    // italic.
    let style = style_after("\x1b[38;2;300;1;3m");
    assert_eq!(style.fg, Color::Default);
    assert!(style.bold && style.italic);
}

#[test]
fn every_reset_form() {
    for reset in ["\x1b[m", "\x1b[0m", "\x1b[;m"] {
        let style = style_after(&format!("\x1b[1;31;44m{reset}"));
        assert_eq!(style, StyleView::default(), "{reset:?}");
    }
}

#[test]
fn each_cell_keeps_the_pen_of_its_print() {
    let mut grid = PaneGrid::new(10, 1, 0);
    grid.feed(b"\x1b[33mab\x1b[0mc");
    let state = grid.state();
    let fg = |x: usize| state.cell(x, 0).map(|c| c.style.fg);
    assert_eq!(fg(0), Some(Color::Basic(3)));
    assert_eq!(fg(1), Some(Color::Basic(3)));
    assert_eq!(fg(2), Some(Color::Default));
}
