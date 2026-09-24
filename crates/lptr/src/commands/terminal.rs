//! The terminal command of the CLI.
//!
//! `terminal exec` runs one command on a Point and carries its two
//! outputs back. It writes every byte of the Target unchanged: the
//! standard output of the Target goes to the standard output of this
//! process, and the error output goes to the error output. Every line of
//! the CLI itself comes from the message catalog and goes to the error
//! output.
//!
//! `terminal new` creates a terminal session and prints its name.
//! `terminal list` prints the terminal sessions of a Point as a table or
//! as JSON. A name, a path, and a shell come from the Target, so each
//! one stands in its visible form in the table.

use lptr::client::{self, ClientError, StreamEnd};
use lptr::i18n::Catalog;
use lptr::output::print_line;
use lptr::text::{COLUMN_GAP, pad_to, visible_one_line, width_of};
use lptr_ipc::*;
use std::io::Write;
use std::path::Path;

/// The number of columns of a session without a client terminal.
pub const DEFAULT_COLS: u16 = 80;

/// The number of rows of a session without a client terminal.
pub const DEFAULT_ROWS: u16 = 24;

/// The number of columns of the session table.
const SESSION_COLUMNS: usize = 7;

/// Check a session name of the command line.
///
/// A name that breaks a rule is a usage error, exit code 2. The Target
/// checks the same rules again.
pub fn parse_session_name(name: &str) -> Result<String, String> {
    lptr_cap_terminal::session_msg::check_session_name(name)
        .map(|()| name.to_string())
        .map_err(|error| error.to_string())
}

/// Check a detach key sequence of the command line.
///
/// A broken sequence is a usage error, exit code 2.
pub fn parse_detach_keys(text: &str) -> Result<String, String> {
    lptr::attach::keys::parse_detach_keys(text)
        .map(|_| text.to_string())
        .map_err(|error| error.to_string())
}

/// Print the name of a new terminal session.
///
/// The name comes from the Target, so it stands in its visible form. A
/// failed write of the line is ignored.
pub fn print_started(result: &TerminalNewResult) {
    print_line(visible_one_line(&result.name));
}

/// Print the terminal sessions of a Point as a table.
///
/// The columns are NAME, ID, SHELL, DIRECTORY, CREATED, ATTACHED, and
/// STATE. A holder of another protocol range gives its catalog line. A
/// Point without a terminal session gives the catalog line alone.
pub fn print_session_list(cat: &Catalog, result: &TerminalListResult) {
    print!("{}", session_table(cat, result));
}

/// Build the table of the terminal sessions.
fn session_table(cat: &Catalog, result: &TerminalListResult) -> String {
    let mut table = String::new();
    if result.holder == "needs_restart" {
        table.push_str(&cat.get("msg-terminal-holder-needs-restart"));
        table.push('\n');
    }
    if result.sessions.is_empty() {
        if result.holder != "needs_restart" {
            table.push_str(&cat.get("msg-terminal-list-empty"));
            table.push('\n');
        }
        return table;
    }
    let header: [String; SESSION_COLUMNS] = [
        cat.get("header-peer-name"),
        cat.get("header-id"),
        cat.get("header-shell"),
        cat.get("header-directory"),
        cat.get("header-created"),
        cat.get("header-attached"),
        cat.get("header-state"),
    ];
    let rows: Vec<[String; SESSION_COLUMNS]> = result
        .sessions
        .iter()
        .map(|session| {
            [
                visible_one_line(&session.name),
                visible_one_line(&session.id),
                visible_one_line(&session.shell),
                visible_one_line(&session.start_dir),
                lptr_daemon::format_unix_time(session.created / 1000),
                session.attached.to_string(),
                match session.state.as_str() {
                    "running" => cat.process_state_word("running"),
                    other => visible_one_line(other),
                },
            ]
        })
        .collect();
    let mut widths = header.each_ref().map(|cell| width_of(cell));
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(width_of(cell));
        }
    }
    for row in std::iter::once(&header).chain(rows.iter()) {
        let mut line = String::new();
        for (index, (cell, width)) in row.iter().zip(widths).enumerate() {
            if index + 1 == SESSION_COLUMNS {
                line.push_str(cell);
            } else {
                line.push_str(&pad_to(cell, width + COLUMN_GAP));
            }
        }
        table.push_str(line.trim_end());
        table.push('\n');
    }
    table
}

/// Print the terminal sessions of a Point as JSON.
///
/// The keys stay stable, and each text is the exact text of the Target.
pub fn print_session_list_json(result: &TerminalListResult) {
    let sessions: Vec<serde_json::Value> = result
        .sessions
        .iter()
        .map(|session| {
            serde_json::json!({
                "name": session.name,
                "id": session.id,
                "shell": session.shell,
                "directory": session.start_dir,
                "created_ms": session.created,
                "creator": {
                    "short_id": session.creator_short_id,
                    "name": session.creator_name,
                },
                "shell_pid": session.shell_pid,
                "attached": session.attached,
                "state": session.state,
            })
        })
        .collect();
    let json = serde_json::json!({ "holder": result.holder, "sessions": sessions });
    println!(
        "{}",
        serde_json::to_string_pretty(&json).unwrap_or_default()
    );
}

/// The exit code of a command that a signal ended.
///
/// The Controller reports this number plus the signal number, the rule
/// of a shell.
pub const SIGNAL_EXIT_BASE: i32 = 128;

/// The number of the interrupt signal.
///
/// The person ends a command with Ctrl-C. The Controller then reports
/// the code of that signal, the rule of a shell.
const INTERRUPT_SIGNAL: i32 = 2;

/// Run one command on a Point and return the exit code of the CLI.
///
/// The call prints the output of the command as it arrives. It returns
/// the exit code of the command, or the code of a failure of this
/// command line.
pub async fn run_exec(
    cat: &Catalog,
    data_dir: &Path,
    point: String,
    cwd: Option<String>,
    words: Vec<String>,
) -> i32 {
    let params = match encode_body(&TerminalExecParams { point, words, cwd }) {
        Ok(params) => params,
        Err(error) => return report(cat, &ClientError::Protocol(error.to_string())),
    };
    // The person ends the command with Ctrl-C. The task below turns
    // that signal into the stop input of the flow. The Service then
    // asks the Target to end the process group.
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let interrupt = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = stop_tx.send(());
        }
    });
    let end = client::call_stream(
        data_dir,
        CMD_TERMINAL_EXEC,
        &params,
        print_update,
        Some(stop_rx),
    )
    .await;
    // The command ended on its own. The signal task needs no further
    // turn.
    interrupt.abort();
    match end {
        Ok(StreamEnd::Final(Some(body))) => final_code(cat, &body),
        Ok(StreamEnd::Final(None)) => report(
            cat,
            &ClientError::Protocol("a reply without a result".to_string()),
        ),
        // The person ended the command. The Controller prints no line
        // of its own and reports the code of the interrupt.
        Ok(StreamEnd::Stopped) => {
            flush_output();
            SIGNAL_EXIT_BASE.saturating_add(INTERRUPT_SIGNAL)
        }
        Err(error) => report(cat, &error),
    }
}

/// Print one update of the reply stream.
///
/// A started update carries the identifier of the process alone. An
/// output update carries the bytes of one descriptor.
fn print_update(body: &[u8]) -> Result<(), ClientError> {
    match decode_body::<TerminalExecUpdate>(body) {
        Ok(TerminalExecUpdate::Started { .. }) => Ok(()),
        Ok(TerminalExecUpdate::Output { fd, data }) => {
            write_output(fd, &data);
            Ok(())
        }
        Err(error) => Err(ClientError::Protocol(error.to_string())),
    }
}

/// Read the final reply and return the exit code of the CLI.
///
/// A command that ended on its own gives its own code. A command that a
/// signal ended gives 128 plus the number, and one catalog line names
/// the signal.
fn final_code(cat: &Catalog, body: &[u8]) -> i32 {
    let result: TerminalExecResult = match decode_body(body) {
        Ok(result) => result,
        Err(error) => return report(cat, &ClientError::Protocol(error.to_string())),
    };
    flush_output();
    if let Some(signal) = result.signal {
        let name = result
            .signal_name
            .unwrap_or_else(|| UNKNOWN_SIGNAL.to_string());
        eprintln!("{}", cat.msg_exec_ended_by_signal(i64::from(signal), &name));
        return SIGNAL_EXIT_BASE.saturating_add(signal);
    }
    result.code.unwrap_or(EXIT_CODE_ERROR)
}

/// The name of a signal that the table of the Target does not hold.
pub const UNKNOWN_SIGNAL: &str = "unknown";

/// Write one block of output to its own descriptor.
///
/// The bytes cross unchanged: no line conversion and no translation.
/// Every block leaves this process at once, so the person sees the
/// output of the command as it happens.
fn write_output(fd: u8, data: &[u8]) {
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    let sink: &mut dyn Write = if fd == FD_STDERR { &mut err } else { &mut out };
    let _ = sink.write_all(data);
    let _ = sink.flush();
}

/// Send every buffered byte of both outputs.
fn flush_output() {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
}

/// Print one failure of this command and return its exit code.
///
/// A Service that stops under the stream carries its own code. Every
/// other failure of this command line carries the error code.
fn report(cat: &Catalog, error: &ClientError) -> i32 {
    flush_output();
    eprintln!("{}: {}", cat.error_prefix(), cat.render_client_error(error));
    match error {
        ClientError::ServiceStopped => EXIT_CODE_STOPPED,
        _ => EXIT_CODE_ERROR,
    }
}
