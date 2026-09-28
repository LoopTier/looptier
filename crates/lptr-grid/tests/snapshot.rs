//! The snapshot rebuilds the state of a grid in a new grid of the same size.

mod streams;

use lptr_grid::PaneGrid;
use lptr_grid::mode;
use lptr_grid::testing::{State, replay};

/// The largest body of one frame of the session protocol.
const FRAME_BODY: usize = 65_530;

fn assert_same(left: &State, right: &State, context: &str) {
    if let Some(difference) = left.difference(right) {
        panic!("{context}: the states differ\n{difference}");
    }
}

/// Feeds `rest` to both grids and compares them after each step.
fn continue_both(holder: &mut PaneGrid, client: &mut PaneGrid, rest: &[u8], context: &str) {
    holder.feed(rest);
    client.feed(rest);
    assert_same(&holder.state(), &client.state(), context);
}

/// A snapshot larger than one frame body: a 200 by 50 pane of direct
/// colors. The parts of its data, fed one by one, rebuild the grid, and
/// joined they give the same bytes.
fn split_snapshot_rebuilds_the_grid() {
    let (cols, rows) = (200_u16, 50_u16);
    let mut holder = PaneGrid::new(cols, rows, 100);
    let mut out = Vec::new();
    for y in 0..rows {
        for x in 0..cols {
            let (r, g, b) = (x % 256, y * 5 % 256, (x + y) % 256);
            let letter = char::from(b'a' + u8::try_from(x % 26).unwrap_or(0));
            out.extend_from_slice(format!("\x1b[38;2;{r};{g};{b}m{letter}").as_bytes());
        }
    }
    holder.feed(&out);
    let snapshot = holder.snapshot();
    assert!(
        snapshot.data.len() > FRAME_BODY,
        "the snapshot has only {} bytes",
        snapshot.data.len()
    );
    let parts: Vec<&[u8]> = snapshot.data.chunks(FRAME_BODY).collect();
    assert!(parts.len() > 1);
    let mut client = PaneGrid::new(snapshot.cols, snapshot.rows, 0);
    for part in &parts {
        client.feed(part);
    }
    assert_eq!(
        parts.concat(),
        snapshot.data,
        "the parts restore the same bytes"
    );
    assert_same(&holder.state(), &client.state(), "split snapshot");
}

/// Panes of one and two rows whose last row wrapped. Each case gives the
/// size, the bytes, and a height for a resize after the bytes.
fn small_panes_rebuild_the_last_wrap_flag() {
    let cases: [(u16, &[u8], Option<u16>); 4] = [
        // IL at the top moves the wrapped row down to the last row.
        (2, b"0123456789ab\x1b[1;1H\x1b[L", None),
        // A lower pane drops the row below the cursor and keeps the
        // wrapped row.
        (2, b"0123456789ab\x1b[1;1H", Some(1)),
        // The private wrap sequence marks the row itself.
        (1, b"x\x1b[=1z", None),
        // A wrap in a pane of one row scrolls the wrapped row away.
        (1, b"0123456789ab", None),
    ];
    for (n, (rows, bytes, height)) in cases.into_iter().enumerate() {
        let mut holder = PaneGrid::new(10, rows, 100);
        holder.feed(bytes);
        if let Some(height) = height {
            holder.resize(10, height);
        }
        let state = holder.state();
        let last = state.screen.last().map(|row| row.wrapped);
        assert_eq!(last, Some(n < 3), "case {n}: the wrap flag of the last row");
        let mut client = replay(&holder, 0);
        let context = format!("small pane case {n}");
        assert_same(&holder.state(), &client.state(), &context);
        continue_both(&mut holder, &mut client, b"\r\nmore text here", &context);
    }
}

/// The snapshot of each stream rebuilds the same state in a new grid. The
/// streams are the corpus and the stress streams. This holds at the end,
/// at every cut, and in panes of one and two rows. Small panes with a wrapped last
/// row and a snapshot larger than one frame body follow.
///
/// Falsification: let the snapshot encoder skip the tab stops. The corpus
/// stream of tab stops then rebuilds the default stops, and the test goes
/// RED.
#[test]
fn round_trip() {
    for stream in streams::every() {
        // The snapshot at the end of the stream.
        let mut holder = PaneGrid::new(stream.cols, stream.rows, 1000);
        holder.feed(&stream.bytes);
        let client = replay(&holder, 1000);
        assert_same(&holder.state(), &client.state(), stream.name);

        // The snapshot at every cut, then the rest of the stream on both
        // sides. The client grid has no scrollback, as a client may. The
        // stream also runs in panes of one and two rows.
        for rows in [stream.rows, 1, 2] {
            for cut in 0..=stream.bytes.len() {
                let (head, rest) = stream.bytes.split_at(cut);
                let mut holder = PaneGrid::new(stream.cols, rows, 1000);
                holder.feed(head);
                let mut client = replay(&holder, 0);
                let context = format!("{} with {rows} rows, cut at {cut}", stream.name);
                assert_same(&holder.state(), &client.state(), &context);
                continue_both(&mut holder, &mut client, rest, &context);
            }
        }
    }
    small_panes_rebuild_the_last_wrap_flag();
    split_snapshot_rebuilds_the_grid();
}

#[test]
fn the_wrap_sequence_marks_rows() {
    let mut grid = PaneGrid::new(10, 4, 0);
    let replies = grid.feed(b"\x1b[=1;3;9;0z");
    assert!(replies.is_empty());
    let wrapped: Vec<bool> = grid.state().screen.iter().map(|row| row.wrapped).collect();
    assert_eq!(wrapped, [true, false, true, false]);
    assert_eq!(grid.state().text(0), "", "the sequence prints nothing");
}

#[test]
fn snapshot_fields_follow_the_state() {
    let mut grid = PaneGrid::new(20, 5, 100);
    grid.feed(b"\x1b[?1049h\x1b[?1h\x1b[?1002h\x1b[?1006h\x1b[?2004h\x1b[?25l\x1b[3;7H");
    let snapshot = grid.snapshot();
    assert_eq!((snapshot.cols, snapshot.rows), (20, 5));
    assert_eq!((snapshot.cursor.col, snapshot.cursor.row), (6, 2));
    let expected = mode::ALTERNATE_SCREEN
        | mode::APPLICATION_CURSOR_KEYS
        | mode::MOUSE_BUTTON_EVENT
        | mode::MOUSE_SGR
        | mode::BRACKETED_PASTE
        | mode::AUTOWRAP;
    assert_eq!(snapshot.modes, expected);
}

#[test]
fn a_pending_wrap_shows_one_past_the_last_column() {
    let mut grid = PaneGrid::new(10, 3, 0);
    grid.feed(b"0123456789");
    assert_eq!(grid.snapshot().cursor.col, 10);
    let client = replay(&grid, 0);
    assert_same(&grid.state(), &client.state(), "pending wrap");
}

#[test]
fn a_resize_then_a_snapshot_keeps_both_screens() {
    for stream in streams::every() {
        let mut holder = PaneGrid::new(stream.cols, stream.rows, 1000);
        let half = stream.bytes.len() / 2;
        holder.feed(&stream.bytes[..half]);
        holder.resize(stream.cols - 3, stream.rows - 2);
        holder.feed(&stream.bytes[half..]);
        holder.resize(stream.cols + 4, stream.rows + 3);
        let client = replay(&holder, 0);
        assert_same(&holder.state(), &client.state(), stream.name);
    }
}

/// Feeds a full screen of the heaviest cells.
///
/// Each cell has every attribute and three direct colors. The colors
/// change at each cell, and each glyph takes 31 bytes. The rows wrap into
/// each other.
fn fill_heavy(grid: &mut PaneGrid, cols: u16, rows: u16, salt: u16) {
    let mut out = Vec::new();
    for y in 0..rows {
        for x in 0..cols {
            let n = 100 + (x + y * cols + salt) % 150;
            out.extend_from_slice(
                format!(
                    "\x1b[0;1;2;3;4:5;5;7;8;9;53;38;2;{n};{n};{n};48;2;{n};{n};{n};58;2;{n};{n};{n}me"
                )
                .as_bytes(),
            );
            out.extend_from_slice("\u{301}".repeat(15).as_bytes());
        }
    }
    grid.feed(&out);
}

/// The heaviest snapshot of a pane stays inside the bound of its size.
///
/// A pane of 12 by 4 holds a full title stack, a title, and a working
/// directory. Each string is longer than the OSC bound. Every column is a custom
/// tab stop. Both screens hold the heaviest cells, and every row wraps.
/// An OSC string of more than the bound stays open at the end. The
/// snapshot then holds each part of the bound, and its size stays inside
/// `max_snapshot_bytes`.
///
/// Falsification: let `max_bytes` count no string of the title stack.
/// The snapshot then passes the bound, and the assertion goes RED.
#[test]
fn the_heaviest_snapshot_stays_inside_its_bound() {
    let (cols, rows) = (12_u16, 4_u16);
    let mut grid = PaneGrid::new(cols, rows, 0);
    let long = "x".repeat(5000);
    for _ in 0..11 {
        grid.feed(format!("\x1b]2;{long}\x07\x1b[22;0t").as_bytes());
    }
    grid.feed(format!("\x1b]2;{long}\x07\x1b]7;{long}\x07").as_bytes());
    grid.feed(b"\x1b[3g");
    for x in 1..=cols {
        grid.feed(format!("\x1b[1;{x}H\x1bH").as_bytes());
    }
    grid.feed(b"\x1b[H");
    fill_heavy(&mut grid, cols, rows, 0);
    grid.feed(b"\x1b[?1049h\x1b[H");
    fill_heavy(&mut grid, cols, rows, 7);
    grid.feed(format!("\x1b]2;{long}").as_bytes());

    let snapshot = grid.snapshot();
    let bound = lptr_grid::max_snapshot_bytes(cols, rows);
    let cells = usize::from(cols) * usize::from(rows) * 2;
    assert!(
        snapshot.data.len() > cells * 90 + 11 * 4000,
        "the case must load every part of the bound: {} bytes",
        snapshot.data.len()
    );
    assert!(
        snapshot.data.len() <= bound,
        "the snapshot holds {} bytes, the bound is {bound}",
        snapshot.data.len()
    );
}
