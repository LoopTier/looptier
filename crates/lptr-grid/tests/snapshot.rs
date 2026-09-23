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

#[test]
fn round_trip() {
    for stream in streams::all() {
        // The snapshot at the end of the stream.
        let mut holder = PaneGrid::new(stream.cols, stream.rows, 1000);
        holder.feed(&stream.bytes);
        let client = replay(&holder, 1000);
        assert_same(&holder.state(), &client.state(), stream.name);

        // The snapshot at every cut, then the rest of the stream on both
        // sides. The client grid has no scrollback, as a client may.
        for cut in 0..=stream.bytes.len() {
            let (head, rest) = stream.bytes.split_at(cut);
            let mut holder = PaneGrid::new(stream.cols, stream.rows, 1000);
            holder.feed(head);
            let mut client = replay(&holder, 0);
            let context = format!("{} cut at {cut}", stream.name);
            assert_same(&holder.state(), &client.state(), &context);
            continue_both(&mut holder, &mut client, rest, &context);
        }
    }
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
fn a_snapshot_larger_than_one_frame_rebuilds_the_grid_from_its_parts() {
    let (cols, rows) = (200_u16, 50_u16);
    let mut holder = PaneGrid::new(cols, rows, 100);
    let mut out = Vec::new();
    for y in 0..rows {
        for x in 0..cols {
            let (r, g, b) = (x % 256, y * 5 % 256, (x + y) % 256);
            out.extend_from_slice(
                format!(
                    "\x1b[38;2;{r};{g};{b}m{}",
                    char::from(b'a' + (x % 26) as u8)
                )
                .as_bytes(),
            );
        }
    }
    holder.feed(&out);
    let snapshot = holder.snapshot();
    assert!(
        snapshot.data.len() > FRAME_BODY,
        "the snapshot has only {} bytes",
        snapshot.data.len()
    );
    let mut client = PaneGrid::new(snapshot.cols, snapshot.rows, 0);
    let mut parts = 0;
    for part in snapshot.data.chunks(FRAME_BODY) {
        client.feed(part);
        parts += 1;
    }
    assert!(parts > 1);
    let mut joined = Vec::new();
    for part in snapshot.data.chunks(FRAME_BODY) {
        joined.extend_from_slice(part);
    }
    assert_eq!(joined, snapshot.data, "the parts restore the same bytes");
    assert_same(&holder.state(), &client.state(), "split snapshot");
}

#[test]
fn a_resize_then_a_snapshot_keeps_both_screens() {
    for stream in streams::all() {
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
