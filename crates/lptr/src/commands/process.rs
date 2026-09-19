//! Handlers for the `lptr process` commands.
//!
//! `process list` prints one row per process that the Service runs for
//! a Controller. `process show` prints one process in full, and
//! `process stop` ends one of them. Each one reads the local Service
//! over the IPC socket. Every label comes from the message catalog,
//! and the command text of the process never does.

use crate::commands::terminal::UNKNOWN_SIGNAL;
use lptr::i18n::Catalog;
use lptr_ipc::{ProcessInfo, ProcessListResult, ProcessStopResult};
use std::io::IsTerminal;

/// The width of the output when no source names one.
const DEFAULT_WIDTH: usize = 80;

/// The space between two columns of the table.
const COLUMN_GAP: usize = 2;

/// The last character of a command text that the table cut.
const CUT_MARK: char = '…';

/// The value of a field that the entry does not hold.
const UNKNOWN_VALUE: &str = "-";

/// Print the processes of the Service as a table.
///
/// The columns are ID, TYPE, CONTROLLER, STARTED, STATE, and COMMAND.
/// The rows come in start order. Without a row the command prints the
/// catalog message alone.
///
/// The COMMAND column holds one line: a line break of the text becomes
/// a space. On a terminal the column ends at the width that the other
/// columns leave. The cut mark is then the last character. On a pipe
/// the full one-line text follows.
pub fn print_process_list(cat: &Catalog, result: &ProcessListResult) {
    if result.processes.is_empty() {
        println!("{}", cat.msg_no_processes());
        return;
    }

    let header_id = cat.header_id();
    let header_type = cat.get("header-type");
    let header_controller = cat.header_controller();
    let header_started = cat.header_started();
    let header_state = cat.get("header-state");
    let header_command = cat.header_command();

    let cells: Vec<(&str, String, &str, &str, String, String)> = result
        .processes
        .iter()
        .map(|process| {
            (
                process.id.as_str(),
                cat.process_kind_word(&process.kind),
                process.controller_short_id.as_str(),
                process.started.as_str(),
                cat.process_state_word(&process.state),
                one_line(&process.command),
            )
        })
        .collect();

    let mut w_id = width_of(&header_id);
    let mut w_kind = width_of(&header_type);
    let mut w_controller = width_of(&header_controller);
    let mut w_started = width_of(&header_started);
    let mut w_state = width_of(&header_state);
    for (id, kind, controller, started, state, _) in &cells {
        w_id = w_id.max(width_of(id));
        w_kind = w_kind.max(width_of(kind));
        w_controller = w_controller.max(width_of(controller));
        w_started = w_started.max(width_of(started));
        w_state = w_state.max(width_of(state));
    }

    // The width of every column before the command, with the space
    // between the columns.
    let before_command = w_id + w_kind + w_controller + w_started + w_state + 5 * COLUMN_GAP;
    let room = output_width().map(|width| width.saturating_sub(before_command));

    println!(
        "{:<w_id$}  {:<w_kind$}  {:<w_controller$}  {:<w_started$}  {:<w_state$}  {}",
        header_id, header_type, header_controller, header_started, header_state, header_command,
    );
    for (id, kind, controller, started, state, command) in &cells {
        let command = match room {
            Some(room) => cut_to(command, room),
            None => command.clone(),
        };
        // A row without room for the command ends at the state. The
        // trim keeps the space of that gap out of the line.
        let row = format!(
            "{id:<w_id$}  {kind:<w_kind$}  {controller:<w_controller$}  {started:<w_started$}  {state:<w_state$}  {command}"
        );
        println!("{}", row.trim_end());
    }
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
        println!("{}:  {}", cat.label_name(), process.controller_name);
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
    println!("{}:  {}", cat.label_directory(), process.cwd);
    println!("{}:  {}", cat.label_command(), process.command);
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

/// The width of one cell in characters.
fn width_of(text: &str) -> usize {
    text.chars().count()
}

/// Build one line from a command text.
///
/// A line break of the text becomes a space, so one process keeps one
/// row. Every other character stays.
fn one_line(command: &str) -> String {
    command
        .chars()
        .map(|character| match character {
            '\n' | '\r' => ' ',
            other => other,
        })
        .collect()
}

/// Cut one text to a number of characters.
///
/// A text inside the room stays. A longer text ends with the cut mark,
/// so the user sees that the row holds more. A room of zero gives the
/// empty text.
fn cut_to(text: &str, room: usize) -> String {
    if width_of(text) <= room {
        return text.to_string();
    }
    if room == 0 {
        return String::new();
    }
    let mut cut: String = text.chars().take(room - 1).collect();
    cut.push(CUT_MARK);
    cut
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

    /// A line break of a command becomes one space.
    ///
    /// Falsification: return the text unchanged in `one_line`. The
    /// first assertion then goes RED.
    #[test]
    fn one_line_holds_no_break() {
        assert_eq!(one_line("echo a\nb"), "echo a b");
        assert_eq!(one_line("echo a\r\nb"), "echo a  b");
        assert_eq!(one_line("echo \"a b\""), "echo \"a b\"");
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
        assert_eq!(cut_to("sleep 600", 1), "…");
        assert_eq!(cut_to("sleep 600", 0), "");
        // The cut counts characters, not bytes.
        assert_eq!(cut_to("échoué long", 4), "éch…");
    }
}
