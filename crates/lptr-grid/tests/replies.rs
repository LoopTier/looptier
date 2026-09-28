//! The answers to queries: DA1, DA2, DSR, CPR, DECRQM, XTVERSION, and the
//! size report.

use lptr_grid::PaneGrid;
use lptr_grid::testing::replay;

fn reply(grid: &mut PaneGrid, query: &[u8]) -> Vec<u8> {
    grid.feed(query).into_bytes()
}

#[test]
fn device_attributes() {
    let mut grid = PaneGrid::new(10, 3, 0);
    assert_eq!(reply(&mut grid, b"\x1b[c"), b"\x1b[?1;2c");
    assert_eq!(reply(&mut grid, b"\x1b[0c"), b"\x1b[?1;2c");
    assert_eq!(reply(&mut grid, b"\x1b[1c"), b"");
    assert_eq!(reply(&mut grid, b"\x1b[>c"), b"\x1b[>76;0;0c");
    assert_eq!(reply(&mut grid, b"\x1b[>0c"), b"\x1b[>76;0;0c");
}

#[test]
fn status_and_cursor_position() {
    let mut grid = PaneGrid::new(10, 3, 0);
    assert_eq!(reply(&mut grid, b"\x1b[5n"), b"\x1b[0n");
    assert_eq!(reply(&mut grid, b"\x1b[3;7H\x1b[6n"), b"\x1b[3;7R");
    // As in tmux, the pending wrap shows as one column past the last.
    assert_eq!(
        reply(&mut grid, b"\x1b[2;1H0123456789\x1b[6n"),
        b"\x1b[2;11R"
    );
}

#[test]
fn mode_reports() {
    let mut grid = PaneGrid::new(10, 3, 0);
    assert_eq!(reply(&mut grid, b"\x1b[?2026$p"), b"\x1b[?2026;2$y");
    assert_eq!(
        reply(&mut grid, b"\x1b[?2026h\x1b[?2026$p"),
        b"\x1b[?2026;1$y"
    );
    assert_eq!(
        reply(&mut grid, b"\x1b[?1049h\x1b[?1049$p"),
        b"\x1b[?1049;1$y"
    );
    assert_eq!(reply(&mut grid, b"\x1b[?9999$p"), b"\x1b[?9999;0$y");
    assert_eq!(reply(&mut grid, b"\x1b[?3$p"), b"\x1b[?3;4$y");
    assert_eq!(reply(&mut grid, b"\x1b[4$p"), b"\x1b[4;2$y");
    assert_eq!(reply(&mut grid, b"\x1b[4h\x1b[4$p"), b"\x1b[4;1$y");
    assert_eq!(reply(&mut grid, b"\x1b[?2004$p"), b"\x1b[?2004;2$y");
    assert_eq!(reply(&mut grid, b"\x1b[20$p"), b"\x1b[20;2$y");
    assert_eq!(reply(&mut grid, b"\x1b[20h\x1b[20$p"), b"\x1b[20;1$y");
}

/// DECRQM 12 reports the blink of a set style. With no style and no
/// mode 12 from a program, it reports the steady default.
#[test]
fn the_blink_report_follows_the_cursor_style() {
    let cases: [(&[u8], &[u8]); 6] = [
        (b"", b"\x1b[?12;2$y"),
        (b"\x1b[1 q", b"\x1b[?12;1$y"),
        (b"\x1b[6 q", b"\x1b[?12;2$y"),
        (b"\x1b[?12h", b"\x1b[?12;1$y"),
        (b"\x1b[3 q\x1b[?12l", b"\x1b[?12;2$y"),
        (b"\x1b[3 q\x1b[0 q", b"\x1b[?12;2$y"),
    ];
    for (bytes, report) in cases {
        let mut grid = PaneGrid::new(10, 3, 0);
        grid.feed(bytes);
        assert_eq!(reply(&mut grid, b"\x1b[?12$p"), report, "{bytes:?}");
    }
}

#[test]
fn version_and_size() {
    let mut grid = PaneGrid::new(30, 7, 0);
    let version = reply(&mut grid, b"\x1b[>q");
    assert!(version.starts_with(b"\x1bP>|lptr-grid("), "{version:?}");
    assert!(version.ends_with(b")\x1b\\"), "{version:?}");
    assert_eq!(reply(&mut grid, b"\x1b[18t"), b"\x1b[8;7;30t");
    assert_eq!(reply(&mut grid, b"\x1b[19t"), b"\x1b[9;7;30t");
    assert_eq!(
        reply(&mut grid, b"\x1b[14t"),
        b"",
        "pixel sizes are not known"
    );
}

#[test]
fn replies_keep_the_order_of_the_queries() {
    let mut grid = PaneGrid::new(10, 3, 0);
    assert_eq!(reply(&mut grid, b"\x1b[c\x1b[5n"), b"\x1b[?1;2c\x1b[0n");
}

#[test]
fn a_query_cut_between_two_reads_gets_one_reply() {
    let mut grid = PaneGrid::new(10, 3, 0);
    assert_eq!(reply(&mut grid, b"\x1b["), b"");
    assert_eq!(reply(&mut grid, b"6"), b"");
    assert_eq!(reply(&mut grid, b"n"), b"\x1b[1;1R");
}

#[test]
fn a_snapshot_asks_nothing() {
    let mut grid = PaneGrid::new(10, 3, 0);
    grid.feed(b"\x1b]2;title\x07\x1b[?1049h\x1b[31mtext\x1b[?1h\x1b[2;3r");
    let data = grid.snapshot().data;
    let mut client = PaneGrid::new(10, 3, 0);
    assert!(client.feed(&data).is_empty());
    assert_eq!(replay(&grid, 0).state(), grid.state());
}

#[test]
fn bells_are_counted() {
    let mut grid = PaneGrid::new(10, 3, 0);
    let one = grid.feed(b"\x07");
    assert_eq!(one.bells(), 1);
    assert!(one.is_empty(), "a bell is not a reply byte");
    assert_eq!(grid.feed(b"a\x07\x07b\x07").bells(), 3);
    assert_eq!(grid.feed(b"no bell").bells(), 0);
    assert_eq!(
        grid.feed(b"\x1b[1\x07m").bells(),
        1,
        "a bell inside a CSI sequence rings"
    );

    // A BEL that ends an OSC string is not a bell.
    let replies = grid.feed(b"\x1b]2;title\x07");
    assert_eq!(replies.bells(), 0);
    assert_eq!(grid.state().title, "title");
    assert_eq!(grid.feed(b"\x1b]2;cut").bells(), 0);
    assert_eq!(
        grid.feed(b" off\x07\x07").bells(),
        1,
        "the first BEL ends the string"
    );
    assert_eq!(grid.state().title, "cut off");

    // The name of ESC k takes control characters as its own.
    assert_eq!(grid.feed(b"\x1bkname\x07\x1b\\").bells(), 0);
}
