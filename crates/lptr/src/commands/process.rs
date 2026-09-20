//! Handlers for the `lptr process` commands.
//!
//! `process list` prints one row per process that the Service runs for
//! a Controller. `process show` prints one process in full, and
//! `process stop` ends one of them. Each one reads the local Service
//! over the IPC socket. Every label comes from the message catalog,
//! and the command text of the process never does.
//!
//! The command text, the working directory, and the name of the
//! Controller come from a remote party. Every human line therefore
//! holds the visible form of such a text. The `--json` form carries
//! the exact text.

use crate::commands::terminal::UNKNOWN_SIGNAL;
use crate::commands::text::{visible, visible_one_line};
use lptr::i18n::Catalog;
use lptr_ipc::{ProcessInfo, ProcessListResult, ProcessStopResult};
use std::io::IsTerminal;
use unicode_width::UnicodeWidthStr;

/// The width of the output when no source names one.
const DEFAULT_WIDTH: usize = 80;

/// The space between two columns of the table.
const COLUMN_GAP: usize = 2;

/// The last character of a command text that the table cut.
const CUT_MARK: char = '…';

/// The width of the cut mark in columns.
const CUT_MARK_WIDTH: usize = 1;

/// The number of columns before the COMMAND column.
const FIXED_COLUMNS: usize = 5;

/// The value of a field that the entry does not hold.
const UNKNOWN_VALUE: &str = "-";

/// The cells of one row before the COMMAND column.
type FixedCells = [String; FIXED_COLUMNS];

/// Print the processes of the Service as a table.
///
/// The width of the output decides the cut of the command text. The
/// table itself comes from [`process_table`].
pub fn print_process_list(cat: &Catalog, result: &ProcessListResult) {
    print!("{}", process_table(cat, result, output_width()));
}

/// Build the table of the processes of the Service.
///
/// The columns are ID, TYPE, CONTROLLER, STARTED, STATE, and COMMAND.
/// The rows come in start order. Without a row the table holds the
/// catalog message alone.
///
/// The COMMAND column holds one line: a line break of the text becomes
/// a space. `width` is the width of the output in columns. The column
/// then ends at the room that the other columns leave, and the cut
/// mark is the last character. A `width` of `None` stands for an
/// output that is no terminal. The full one-line text then stands in
/// the row.
fn process_table(cat: &Catalog, result: &ProcessListResult, width: Option<usize>) -> String {
    if result.processes.is_empty() {
        return format!("{}\n", cat.msg_no_processes());
    }

    let header: FixedCells = [
        cat.header_id(),
        cat.get("header-type"),
        cat.header_controller(),
        cat.header_started(),
        cat.get("header-state"),
    ];
    let rows: Vec<(FixedCells, String)> = result
        .processes
        .iter()
        .map(|process| {
            (
                [
                    process.id.clone(),
                    cat.process_kind_word(&process.kind),
                    process.controller_short_id.clone(),
                    process.started.clone(),
                    cat.process_state_word(&process.state),
                ],
                visible_one_line(&process.command),
            )
        })
        .collect();

    let mut widths: [usize; FIXED_COLUMNS] = header.each_ref().map(|cell| width_of(cell));
    for (cells, _) in &rows {
        for (column, cell) in widths.iter_mut().zip(cells) {
            *column = (*column).max(width_of(cell));
        }
    }

    // The width of every column before the command, with the space
    // between the columns.
    let before_command: usize = widths.iter().sum::<usize>() + FIXED_COLUMNS * COLUMN_GAP;
    let room = width.map(|width| width.saturating_sub(before_command));

    let mut table = row_line(&header, &widths, &cat.header_command());
    for (cells, command) in &rows {
        let command = match room {
            Some(room) => cut_to(command, room),
            None => command.clone(),
        };
        table.push_str(&row_line(cells, &widths, &command));
    }
    table
}

/// Build one line of the table.
///
/// Each cell before the command keeps the width of its column. A line
/// without command text ends at the state, so the gap of that column
/// never stands at the end.
fn row_line(cells: &FixedCells, widths: &[usize; FIXED_COLUMNS], command: &str) -> String {
    let mut line = String::new();
    for (cell, column) in cells.iter().zip(widths) {
        line.push_str(&pad_to(cell, *column));
        line.push_str(&" ".repeat(COLUMN_GAP));
    }
    line.push_str(command);
    format!("{}\n", line.trim_end())
}

/// Pad one cell to the width of its column.
fn pad_to(cell: &str, column: usize) -> String {
    let mut padded = cell.to_string();
    padded.push_str(&" ".repeat(column.saturating_sub(width_of(cell))));
    padded
}

/// Print the processes of the Service as JSON.
///
/// The keys are stable English words, and the values stay raw. The
/// command text keeps every byte of the Target, and the encoder
/// escapes a line break inside it.
pub fn print_process_list_json(result: &ProcessListResult) {
    let processes: Vec<serde_json::Value> = result.processes.iter().map(process_json).collect();
    let json = serde_json::json!({ "processes": processes });
    println!(
        "{}",
        serde_json::to_string_pretty(&json).unwrap_or_default()
    );
}

/// Print one process of the Service.
///
/// The lines hold every field of the table. The working directory, the
/// process number of the system, and the full command text follow. The
/// name line stands only when the record of the Controller holds a
/// name.
///
/// The name, the working directory, and the command text come from a
/// remote party. Each one stands in its visible form.
pub fn print_process_show(cat: &Catalog, process: &ProcessInfo) {
    println!("{}:  {}", cat.label_process_id(), process.id);
    println!(
        "{}:  {}",
        cat.get("label-type"),
        cat.process_kind_word(&process.kind)
    );
    println!(
        "{}:  {}",
        cat.label_controller(),
        process.controller_short_id
    );
    if !process.controller_name.is_empty() {
        println!(
            "{}:  {}",
            cat.label_name(),
            visible(&process.controller_name)
        );
    }
    println!("{}:  {}", cat.label_started(), process.started);
    println!(
        "{}:  {}",
        cat.get("label-state"),
        cat.process_state_word(&process.state)
    );
    println!(
        "{}:  {}",
        cat.label_pid(),
        process
            .pid
            .map(|pid| pid.to_string())
            .unwrap_or_else(|| UNKNOWN_VALUE.to_string())
    );
    println!("{}:  {}", cat.label_directory(), visible(&process.cwd));
    println!("{}:  {}", cat.label_command(), visible(&process.command));
}

/// Print one process of the Service as JSON.
///
/// The keys are stable English words, and the values stay raw.
pub fn print_process_show_json(process: &ProcessInfo) {
    println!(
        "{}",
        serde_json::to_string_pretty(&process_json(process)).unwrap_or_default()
    );
}

/// Print the line of the process that the stop ended.
///
/// The line names the process, the number of the signal, and the name
/// of that signal. A number outside the table of the Service keeps the
/// word of an unknown signal.
pub fn print_process_stopped(cat: &Catalog, result: &ProcessStopResult) {
    let name = lptr_daemon::signal_name(result.signal).unwrap_or(UNKNOWN_SIGNAL);
    println!(
        "{}",
        cat.msg_process_stopped(&result.id, i64::from(result.signal), name)
    );
}

/// Build the JSON value of one process.
fn process_json(process: &ProcessInfo) -> serde_json::Value {
    serde_json::json!({
        "id": process.id,
        "kind": process.kind,
        "controller_short_id": process.controller_short_id,
        "controller_name": process.controller_name,
        "started": process.started,
        "state": process.state,
        "command": process.command,
        "cwd": process.cwd,
        "pid": process.pid,
    })
}

/// The width of one cell in terminal columns.
///
/// A character of an East Asian script takes two columns, and a
/// combining mark takes none. The columns of the table therefore line
/// up under a Chinese, a Japanese, or a Korean catalog.
fn width_of(text: &str) -> usize {
    UnicodeWidthStr::width(text)
}

/// The longest start of a text inside a number of columns.
///
/// The width of a start is the width of that whole start. A mark that
/// takes no column therefore stays with the character before it. A
/// character and the sign that follows it keep one width together.
///
/// The answer ends at a character boundary, so no half character
/// reaches a row.
fn longest_start(text: &str, columns: usize) -> &str {
    let mut kept = "";
    for (index, _) in text.char_indices().skip(1) {
        let start = &text[..index];
        if width_of(start) > columns {
            break;
        }
        kept = start;
    }
    kept
}

/// Cut one text to a number of terminal columns.
///
/// A text inside the room stays. A longer text ends with the cut mark,
/// so the user sees that the row holds more. The cut keeps whole
/// characters: a character that does not fit stays out.
///
/// The mark takes one column. A room that holds no character of the
/// text and the mark gives the empty text. The row then ends at the
/// state, because the mark alone says nothing about the command.
///
/// A start of marks alone takes no column. Such a start says nothing
/// about the command either, so it gives the empty text too.
fn cut_to(text: &str, room: usize) -> String {
    if width_of(text) <= room {
        return text.to_string();
    }
    let Some(left) = room.checked_sub(CUT_MARK_WIDTH) else {
        return String::new();
    };
    let kept = longest_start(text, left);
    if width_of(kept) == 0 {
        return String::new();
    }
    format!("{kept}{CUT_MARK}")
}

/// The width of the output in columns, when a cut applies.
///
/// The answer is `None` when the output is not a terminal. The full
/// text then reaches the pipe or the file.
///
/// On a terminal the width comes from the terminal itself. A terminal
/// that reports no width leaves the `COLUMNS` variable, and a run
/// without that variable takes the default width.
fn output_width() -> Option<usize> {
    if !std::io::stdout().is_terminal() {
        return None;
    }
    Some(
        window_columns()
            .or_else(env_columns)
            .unwrap_or(DEFAULT_WIDTH),
    )
}

/// The number of columns that the terminal of the output reports.
///
/// A terminal that answers zero columns reports no width.
fn window_columns() -> Option<usize> {
    let mut size = libc::winsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: the call reads the window size of the standard output.
    // The pointer names one value of this frame, and the kernel writes
    // that value alone. The call touches no other memory.
    let answer = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &raw mut size) };
    if answer != 0 || size.ws_col == 0 {
        return None;
    }
    Some(usize::from(size.ws_col))
}

/// The number of columns of the `COLUMNS` variable.
///
/// A value outside the positive whole numbers reports no width.
fn env_columns() -> Option<usize> {
    std::env::var("COLUMNS")
        .ok()?
        .trim()
        .parse::<usize>()
        .ok()
        .filter(|columns| *columns > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build one entry of the table.
    fn entry(state: &str, command: &str) -> ProcessInfo {
        ProcessInfo {
            id: "0a1b2c3d".to_string(),
            kind: "terminal".to_string(),
            controller_short_id: "6a7b8c9d0e1f".to_string(),
            controller_name: "desk".to_string(),
            started: "2023-11-14 22:13 UTC".to_string(),
            state: state.to_string(),
            command: command.to_string(),
            cwd: "/tmp".to_string(),
            pid: Some(4242),
        }
    }

    /// Build the table of one entry.
    fn table_of(cat: &Catalog, command: &str, width: Option<usize>) -> Vec<String> {
        let result = ProcessListResult {
            processes: vec![entry("running", command)],
        };
        process_table(cat, &result, width)
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// Load one message catalog for a case.
    fn catalog(language: &str) -> Catalog {
        Catalog::load(&[language.parse().expect("a valid language tag")])
    }

    /// A text over the room ends with the cut mark.
    ///
    /// Falsification: return the text unchanged in `cut_to`. The
    /// assertion on the long text then goes RED.
    #[test]
    fn cut_to_marks_the_end() {
        assert_eq!(cut_to("sleep 600", 20), "sleep 600");
        assert_eq!(cut_to("sleep 600", 9), "sleep 600");
        assert_eq!(cut_to("sleep 600", 5), "slee…");
        assert_eq!(cut_to("sleep 600", 2), "s…");
        // The cut counts characters, not bytes.
        assert_eq!(cut_to("échoué long", 4), "éch…");
    }

    /// The cut counts the columns of the terminal.
    ///
    /// A character of an East Asian script takes two columns. The cut
    /// keeps whole characters, so a row never holds half of one.
    ///
    /// Falsification: count the characters in `width_of`. The first
    /// assertion then goes RED.
    #[test]
    fn the_cut_counts_the_columns_of_a_wide_text() {
        assert_eq!(width_of("中文"), 4, "one wide character takes two columns");
        assert_eq!(width_of("sleep"), 5);
        assert_eq!(width_of("e\u{301}"), 1, "a combining mark takes no column");

        let wide = "睡眠六百秒";
        assert_eq!(width_of(wide), 10, "five wide characters take ten columns");
        assert_eq!(cut_to(wide, 9), "睡眠六百…");
        assert_eq!(cut_to(wide, 5), "睡眠…");
        // One column of the room stays empty, because no half
        // character stands in a row.
        assert_eq!(cut_to(wide, 4), "睡…");
        assert_eq!(cut_to(wide, 2), "", "two columns hold no wide character");
        for room in 0..12 {
            assert!(
                width_of(&cut_to(wide, room)) <= room,
                "the cut of {room} columns fits its room"
            );
        }
    }

    /// A wide table fits the width of the terminal.
    ///
    /// The catalog of this case is Chinese, and the command text is
    /// Chinese as well. Each character of both takes two columns. The
    /// row fits the width of the terminal, and the cut keeps whole
    /// characters.
    ///
    /// Falsification: count the characters in `width_of`. The row is
    /// then wider than the terminal and the case goes RED.
    #[test]
    fn a_wide_table_fits_the_terminal() {
        let chinese = catalog("zh-Hans");
        let command = "睡眠六百秒 # 中文注释";
        let lines = table_of(&chinese, command, Some(70));
        assert_eq!(lines.len(), 2, "one header and one row: {lines:?}");
        for line in &lines {
            assert!(
                width_of(line) <= 70,
                "the line fits seventy columns: {line} ({} columns)",
                width_of(line)
            );
        }

        let row = &lines[1];
        let cell = row
            .rsplit("  ")
            .next()
            .expect("the row holds a command cell");
        assert!(
            cell.ends_with(CUT_MARK),
            "the command column ends with the cut mark: {cell}"
        );
        let kept = cell.trim_end_matches(CUT_MARK);
        assert!(
            command.starts_with(kept),
            "the cut keeps the first characters of the command: {kept}"
        );
        assert!(
            width_of(kept) + CUT_MARK_WIDTH <= 10,
            "the command column keeps the room of the table: {cell}"
        );
        assert!(
            lines[0].contains(&chinese.header_command())
                && row.contains(&chinese.process_state_word("running")),
            "the table carries the words of the Chinese catalog: {lines:?}"
        );
    }

    /// The cut reads the width of the text, not of one character.
    ///
    /// A sign that follows a character keeps one width with it. The
    /// emoji of this case carries such a sign. The cut therefore keeps
    /// the two together and fills the room of the row.
    ///
    /// A mark that takes no column stands at the head of the second
    /// text. One column of room holds the cut mark alone, so the row
    /// shows no command text.
    ///
    /// Falsification: add the width of each character in `cut_to`, the
    /// rule before this one. The first assertion then goes RED, and
    /// the assertion on the one column follows it.
    #[test]
    fn the_cut_reads_the_width_of_the_text() {
        let signed = "a\u{1f44d}\u{1f3fd}bcdef";
        assert_eq!(width_of(signed), 8, "the sign keeps the width of its emoji");
        assert_eq!(cut_to(signed, 5), "a\u{1f44d}\u{1f3fd}b…");
        assert_eq!(cut_to(signed, 4), "a\u{1f44d}\u{1f3fd}…");

        let marked = "\u{301}abc";
        assert_eq!(cut_to(marked, 1), "", "one column holds no command text");
        assert_eq!(cut_to(marked, 2), "\u{301}a…");
        for room in 0..10 {
            assert!(
                width_of(&cut_to(marked, room)) <= room,
                "the cut of {room} columns fits its room"
            );
        }
    }

    /// The row of a command with an emoji sequence fits the terminal.
    ///
    /// The sequence of this command joins three emoji with a joiner.
    /// The visible form shows that joiner as an escape. The cut works
    /// on that form. Every row fits its width, and the text of the row
    /// is the start of the form.
    ///
    /// Falsification: add the width of each character in `cut_to`, the
    /// rule before this one. The assertion on the room then goes RED
    /// for the rooms that split the escape.
    #[test]
    fn a_row_with_an_emoji_sequence_fits_the_terminal() {
        let command = "echo \u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}";
        let shown = crate::commands::text::visible_one_line(command);
        assert_eq!(
            shown, "echo 👨\\u{200d}👩\\u{200d}👧",
            "the joiner of the sequence stands as an escape"
        );
        for room in 0..width_of(&shown) + 2 {
            let cut = cut_to(&shown, room);
            assert!(
                width_of(&cut) <= room,
                "the cut of {room} columns fits its room: {cut}"
            );
            let kept = cut.trim_end_matches(CUT_MARK);
            assert!(
                shown.starts_with(kept),
                "the cut keeps the start of the form: {kept}"
            );
        }
    }

    /// A room under two columns holds no command text.
    ///
    /// The mark alone says nothing about the command. The row of such
    /// a table therefore ends at the state.
    ///
    /// Falsification: answer the mark for a room of one column in
    /// `cut_to`. The first assertion then goes RED.
    #[test]
    fn a_narrow_room_holds_no_command() {
        assert_eq!(cut_to("sleep 600", 1), "");
        assert_eq!(cut_to("sleep 600", 0), "");

        let cat = catalog("en");
        let state = cat.process_state_word("running");
        // The five columns before the command leave one column here.
        let lines = table_of(&cat, "sleep 600", Some(66));
        assert!(
            lines[1].ends_with(&state),
            "a row without room ends at the state: {}",
            lines[1]
        );
        assert!(
            !lines[1].contains(CUT_MARK),
            "the row holds no mark of a cut: {}",
            lines[1]
        );
    }

    /// The command column of a row holds the visible text.
    ///
    /// The command of the Controller carries an escape sequence of a
    /// terminal. It also carries a tab and a character that reorders
    /// the line. The row holds none of them, and it stays one line.
    ///
    /// A backslash of the command stands as two backslashes. The width
    /// of the row counts that form, so the row fits the terminal.
    ///
    /// Falsification: pass `process.command` to the row in
    /// `process_table`. The first assertion then goes RED.
    #[test]
    fn the_row_holds_the_visible_command() {
        let cat = catalog("en");
        let lines = table_of(&cat, "ls\u{1b}[31m\ta\u{202e}b\\c\nd", None);
        assert_eq!(lines.len(), 2, "one header and one row: {lines:?}");
        assert!(
            lines[1].ends_with("ls\\x1b[31m\\ta\\u{202e}b\\\\c d"),
            "the row holds the visible command: {}",
            lines[1]
        );
        assert!(!lines[1].contains('\u{1b}'), "no escape reaches the row");
        assert!(!lines[1].contains('\t'), "no tab reaches the row");
        assert!(
            !lines[1].contains('\u{202e}'),
            "no override reaches the row"
        );

        // The escaped form is longer than the text of the Controller.
        // The width of the row counts the form that the row prints.
        let narrow = table_of(&cat, "ls\u{1b}[31m\ta\u{202e}b\\c\nd", Some(80));
        for line in &narrow {
            assert!(
                width_of(line) <= 80,
                "the line fits eighty columns: {line} ({} columns)",
                width_of(line)
            );
        }
        assert!(
            narrow[1].contains(CUT_MARK),
            "the escaped form is over the room, so the row is cut: {}",
            narrow[1]
        );
    }

    /// Every cell of a row keeps the width of its column.
    ///
    /// Falsification: drop the padding in `pad_to`. The assertion on
    /// the header position then goes RED.
    #[test]
    fn the_columns_of_the_table_line_up() {
        let cat = catalog("en");
        let lines = table_of(&cat, "sleep 600", None);
        let header = &lines[0];
        let row = &lines[1];
        let position = header
            .find(&cat.header_command())
            .expect("the header names the command column");
        assert_eq!(
            row.len() - "sleep 600".len(),
            position,
            "the command of the row starts under its header: {row}"
        );
        assert!(row.ends_with("sleep 600"), "the row holds the command");
    }

    /// The state word of a row comes from the catalog.
    ///
    /// The three states of one process stand here, because a table of
    /// one case holds one state at a time. The starting state lives
    /// from the registration to the spawn. The ending state lives
    /// while the end of the process runs.
    ///
    /// Falsification: print `process.state` in `process_table`. The
    /// first assertion then goes RED.
    #[test]
    fn the_state_word_comes_from_the_catalog() {
        let japanese = catalog("ja");
        for state in ["starting", "running", "ending"] {
            let word = japanese.process_state_word(state);
            assert_ne!(word, state, "the Japanese catalog holds the state {state}");
            let result = ProcessListResult {
                processes: vec![entry(state, "sleep 600")],
            };
            let table = process_table(&japanese, &result, None);
            assert!(
                table.contains(&word),
                "the row must hold the word {word}: {table}"
            );
        }
    }
}
