//! The grid follows tmux: each stream of the corpus gives the state that
//! its hand-written expected result names.

mod cases;

/// Each stream of the corpus gives its expected result. The result gives
/// the rows, the colors and attributes, the cursor, and the modes. It also
/// gives the wrap flags and the other parts that a case names.
///
/// Falsification: each item is one mutation of the grid.
///
/// - `Screen::linefeed` sets no wrap flag. The plain text and the wide
///   characters go RED.
/// - SGR 22 clears bold only: the colors and attributes go RED.
/// - A region scroll moves no row into the scrollback: the scroll region
///   goes RED.
/// - HTS sets no stop: the tab stops go RED.
/// - Origin rows stop at the screen bottom: the origin case goes RED.
/// - The return from mode 1049 keeps the pen: the alternate screen off
///   goes RED.
/// - EL 1 leaves the cursor cell: the cursor and erase case goes RED.
/// - ICH inserts one cell less: the insert and delete case goes RED.
/// - A write at a padding cell keeps the wide character: the wide
///   characters go RED.
#[test]
fn matches_expected_results() {
    let mut failures = Vec::new();
    for case in cases::all() {
        let grid = cases::replay(&case);
        for difference in cases::check(&case, &grid) {
            failures.push(format!("{}: {difference}", case.name));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
