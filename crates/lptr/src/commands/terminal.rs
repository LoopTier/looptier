//! The terminal command of the CLI.
//!
//! `terminal exec` runs one command on a Point and carries its two
//! outputs back. It writes every byte of the Target unchanged: the
//! standard output of the Target goes to the standard output of this
//! process, and the error output goes to the error output. Every line of
//! the CLI itself comes from the message catalog and goes to the error
//! output. With `--session` the command runs in a terminal session of the
//! Point. With `--async` it runs on, and the command prints its handle
//! alone. `terminal result` reads the result of that handle once. With
//! `--json` both commands print one JSON line per event.
//!
//! `terminal new` creates a terminal session and prints its name.
//! `terminal list` prints the terminal sessions of a Point as a table or
//! as JSON. `terminal show` prints one session with its attached clients,
//! and `terminal stop` prints how the shell of a stopped session ended. A
//! name, a path, and a shell come from the Target, so each one stands in
//! its visible form in a human line.

use lptr::client::{self, ClientError, StreamEnd};
use lptr::defaults::ResolvedPoint;
use lptr::i18n::Catalog;
use lptr::output::{eprint_line, print_line};
use lptr::text::{COLUMN_GAP, pad_to, visible, visible_one_line, width_of};
use lptr::watch::ListForm;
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

/// Check a session selector of the command line.
///
/// A selector is a session name, or `$` and a session ID. A selector that
/// breaks a rule is a usage error, exit code 2. The Target checks the
/// same rules again.
pub fn parse_session_selector(selector: &str) -> Result<String, String> {
    lptr_cap_terminal::session_msg::check_session_selector(selector)
        .map(|()| selector.to_string())
        .map_err(|error| error.to_string())
}

/// Check a handle of the command line: `<session>:<n>`.
///
/// A broken handle is a usage error, exit code 2.
pub fn parse_handle(handle: &str) -> Result<String, String> {
    lptr_cap_terminal::session_msg::split_handle(handle)
        .map(|_| handle.to_string())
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
pub fn session_table(cat: &Catalog, result: &TerminalListResult) -> String {
    table_with(
        cat,
        result,
        "msg-terminal-holder-needs-restart",
        "msg-terminal-list-empty",
    )
}

/// Build the table of the terminal sessions of this Point, for a watch.
///
/// A watch follows this Point alone, so its lines name this Point and not
/// the target Point.
fn own_session_table(cat: &Catalog, result: &TerminalListResult) -> String {
    table_with(
        cat,
        result,
        "msg-terminal-holder-needs-restart-here",
        "msg-terminal-list-empty-here",
    )
}

/// Build the table of the terminal sessions with the catalog keys of the
/// holder line and of the empty line.
fn table_with(cat: &Catalog, result: &TerminalListResult, restart: &str, empty: &str) -> String {
    let mut table = String::new();
    if result.holder == "needs_restart" {
        table.push_str(&cat.get(restart));
        table.push('\n');
    }
    if result.sessions.is_empty() {
        if result.holder != "needs_restart" {
            table.push_str(&cat.get(empty));
            table.push('\n');
        }
        return table;
    }
    let header = session_headers(cat);
    let rows: Vec<[String; SESSION_COLUMNS]> = result
        .sessions
        .iter()
        .map(|session| session_cells(cat, session))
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

/// The headers of the columns of the session table.
fn session_headers(cat: &Catalog) -> [String; SESSION_COLUMNS] {
    [
        cat.get("header-peer-name"),
        cat.get("header-id"),
        cat.get("header-shell"),
        cat.get("header-directory"),
        cat.get("header-created"),
        cat.get("header-attached"),
        cat.get("header-state"),
    ]
}

/// The cells of one row of the session table.
fn session_cells(cat: &Catalog, session: &TerminalSessionEntry) -> [String; SESSION_COLUMNS] {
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
}

/// The line of one holder state of this Point on a pipe.
///
/// The table holds a line for a holder of another protocol range alone.
/// A watch on a pipe also names the start and the end of a holder.
/// `restart` is the catalog key of the line of that other range. It
/// names the kind of the sessions of the list.
pub(crate) fn holder_line(cat: &Catalog, holder: &str, restart: &str) -> String {
    match holder {
        "needs_restart" => cat.get(restart),
        "running" => cat.get("msg-terminal-holder-running"),
        _ => cat.get("msg-terminal-holder-absent"),
    }
}

/// Set the `holder` field of a session list and name its line.
///
/// The list has no other field outside its rows.
fn session_list_field(
    cat: &Catalog,
    result: &mut TerminalListResult,
    field: &str,
    value: &[u8],
) -> Result<Option<String>, ClientError> {
    if field != "holder" {
        return Ok(None);
    }
    result.holder = lptr::watch::decode(value)?;
    Ok(Some(holder_line(
        cat,
        &result.holder,
        "msg-terminal-holder-needs-restart-here",
    )))
}

/// The parts of `terminal list` that its watch needs.
///
/// The key of a row is its session ID. The cells are those of the table,
/// and the JSON row is the row of `terminal list --json`. The `holder`
/// field gives its own line.
pub fn session_list_form() -> ListForm<TerminalListResult, TerminalSessionEntry> {
    ListForm {
        rows: |result| &mut result.sessions,
        key: |session| session.id.clone(),
        json: session_list_json,
        row_json: session_json,
        table: own_session_table,
        headers: |cat| session_headers(cat).to_vec(),
        cells: |cat, session| session_cells(cat, session).to_vec(),
        field: session_list_field,
    }
}

/// Print the terminal sessions of a Point as JSON.
///
/// The keys stay stable, and each text is the exact text of the Target.
pub fn print_session_list_json(result: &TerminalListResult) {
    let json = session_list_json(result);
    print_line(serde_json::to_string_pretty(&json).unwrap_or_default());
}

/// The JSON object of the list, as `terminal list --json` prints it.
pub fn session_list_json(result: &TerminalListResult) -> serde_json::Value {
    let sessions: Vec<serde_json::Value> = result.sessions.iter().map(session_json).collect();
    serde_json::json!({ "holder": result.holder, "sessions": sessions })
}

/// The JSON value of one terminal session, with the keys of a list row.
fn session_json(session: &TerminalSessionEntry) -> serde_json::Value {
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
}

/// A Controller for a human line: the short ID, then the visible name.
///
/// A Controller without a name shows the short ID alone.
fn controller_text(short_id: &str, name: &str) -> String {
    if name.is_empty() {
        visible_one_line(short_id)
    } else {
        format!(
            "{}{}{}",
            visible_one_line(short_id),
            " ".repeat(COLUMN_GAP),
            visible_one_line(name)
        )
    }
}

/// Print one terminal session with its attached clients and exec children.
///
/// The lines hold every field of a list row, then the creator and the process
/// ID of the shell. One line per attached client follows with its Controller,
/// its attach time, and its kind. One line per exec child follows with its
/// process ID, its handle, and its state. Every text of the Target stands in
/// its visible form.
pub fn print_session_show(cat: &Catalog, result: &TerminalShowResult) {
    for line in session_show_lines(cat, result) {
        print_line(line);
    }
}

/// Build the lines of one terminal session.
fn session_show_lines(cat: &Catalog, result: &TerminalShowResult) -> Vec<String> {
    let session = &result.session;
    let field = |key: &str, value: String| format!("{}:  {value}", cat.get(key));
    let state = match session.state.as_str() {
        "running" => cat.process_state_word("running"),
        other => visible_one_line(other),
    };
    let mut lines = vec![
        field("label-name", visible(&session.name)),
        field("label-session-id", visible(&session.id)),
        field("label-shell", visible(&session.shell)),
        field("label-directory", visible(&session.start_dir)),
        field(
            "label-created",
            lptr_daemon::format_unix_time(session.created / 1000),
        ),
        field("label-attached", session.attached.to_string()),
        field("label-state", state),
        field(
            "label-creator",
            controller_text(&session.creator_short_id, &session.creator_name),
        ),
        field("label-pid", session.shell_pid.to_string()),
    ];
    for client in &result.clients {
        let kind = match client.kind.as_str() {
            "interactive" => cat.get("kind-interactive"),
            "control" => cat.get("kind-control"),
            other => visible_one_line(other),
        };
        let gap = " ".repeat(COLUMN_GAP);
        lines.push(field(
            "label-client",
            format!(
                "{}{gap}{}{gap}{kind}",
                controller_text(&client.short_id, &client.name),
                lptr_daemon::format_unix_time(client.attached / 1000),
            ),
        ));
    }
    for child in &result.children {
        lines.push(field("label-process-id", child_text(cat, child)));
    }
    lines
}

/// The text of one exec child on a show line.
///
/// The text holds the child ID, the handle of an asynchronous child, and
/// the state. A running child shows the word of the running state. A child
/// that ended shows the line of its end, as `process stop` names it.
fn child_text(cat: &Catalog, child: &TerminalChildEntry) -> String {
    let id = visible_one_line(&child.id);
    let state = match (child.code, child.signal) {
        (Some(code), _) => cat.msg_process_exited(&id, i64::from(code)),
        (None, Some(number)) => cat.msg_process_stopped(
            &id,
            i64::from(number),
            lptr_daemon::signal_name(number).unwrap_or(UNKNOWN_SIGNAL),
        ),
        (None, None) => cat.process_state_word("running"),
    };
    let gap = " ".repeat(COLUMN_GAP);
    match &child.handle {
        Some(handle) => format!("{id}{gap}{}{gap}{state}", visible_one_line(handle)),
        None => format!("{id}{gap}{state}"),
    }
}

/// Print one terminal session as JSON.
///
/// The session carries the keys of a list row. The keys `clients` and
/// `children` follow, with the exact texts of the Target.
pub fn print_session_show_json(result: &TerminalShowResult) {
    let mut json = session_json(&result.session);
    let clients: Vec<serde_json::Value> = result
        .clients
        .iter()
        .map(|client| {
            serde_json::json!({
                "client": client.client,
                "short_id": client.short_id,
                "name": client.name,
                "attached_ms": client.attached,
                "kind": client.kind,
            })
        })
        .collect();
    let children: Vec<serde_json::Value> = result
        .children
        .iter()
        .map(|child| {
            serde_json::json!({
                "id": child.id,
                "handle": child.handle,
                "controller": {
                    "short_id": child.controller_short_id,
                    "name": child.controller_name,
                },
                "command": child.command,
                "cwd": child.cwd,
                "pid": child.pid,
                "code": child.code,
                "signal": child.signal,
            })
        })
        .collect();
    if let Some(object) = json.as_object_mut() {
        object.insert("clients".to_string(), clients.into());
        object.insert("children".to_string(), children.into());
    }
    print_line(serde_json::to_string_pretty(&json).unwrap_or_default());
}

/// Print how the shell of a stopped terminal session ended.
///
/// The line names the signal or the exit code of the shell. A shell that
/// ignored the hang-up still runs, and the line names its process ID.
pub fn print_session_stopped(cat: &Catalog, result: &TerminalStopResult) {
    print_line(session_stopped_line(cat, result.end));
}

/// Build the line of a stopped terminal session.
fn session_stopped_line(cat: &Catalog, end: ProcessEnd) -> String {
    match end {
        ProcessEnd::Signal { number } => {
            cat.getn1("msg-session-ended-signal", "signal", i64::from(number))
        }
        ProcessEnd::Exited { code } => cat.getn1("msg-session-ended-code", "code", i64::from(code)),
        // A process ID is a name, not a quantity. It stays one text.
        ProcessEnd::StillRunning { pid } => {
            cat.get1("msg-session-ended-still-running", "pid", &pid.to_string())
        }
    }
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

/// What `terminal exec` asks for.
#[derive(Debug, Clone)]
pub struct ExecArgs {
    /// The Point (prefix or full Device ID) and its source.
    pub point: ResolvedPoint,
    /// The network of the Session, when the command line names one.
    pub network: Option<String>,
    /// The selector of the terminal session that runs the command.
    pub session: Option<String>,
    /// Whether the command runs on after the reply.
    pub run_async: bool,
    /// The working directory on the Point.
    pub cwd: Option<String>,
    /// Whether the output is JSON lines.
    pub json: bool,
    /// The words of the command.
    pub words: Vec<String>,
}

/// Run one command on a Point and return the exit code of the CLI.
///
/// The call prints the output of the command as it arrives. It returns
/// the exit code of the command, or the code of a failure of this
/// command line. An asynchronous command prints its handle alone and
/// returns 0.
pub async fn run_exec(cat: &Catalog, data_dir: &Path, args: ExecArgs) -> i32 {
    let json = args.json;
    let params = TerminalExecParams {
        point: args.point.value.clone(),
        words: args.words,
        cwd: args.cwd,
        session: args.session,
        run_async: args.run_async,
        network: args.network,
    };
    let params = match encode_body(&params) {
        Ok(params) => params,
        Err(error) => return report(cat, &ClientError::Protocol(error.to_string())),
    };
    run_stream(cat, data_dir, &args.point, CMD_TERMINAL_EXEC, &params, json).await
}

/// Read the result of one handle and return the exit code of the CLI.
///
/// The call waits until the child ends, with no deadline. It prints the
/// output and returns the exit code of the child. Ctrl-C ends the wait
/// alone and returns 130: the child and its result stay on the Point.
pub async fn run_result(
    cat: &Catalog,
    data_dir: &Path,
    point: &ResolvedPoint,
    network: Option<String>,
    handle: String,
    json: bool,
) -> i32 {
    let params = match encode_body(&TerminalResultParams {
        point: point.value.clone(),
        handle,
        network,
    }) {
        Ok(params) => params,
        Err(error) => return report(cat, &ClientError::Protocol(error.to_string())),
    };
    run_stream(cat, data_dir, point, CMD_TERMINAL_RESULT, &params, json).await
}

/// Run one streamed command of the exec family and return its exit code.
///
/// A result read has no deadline for its first message: the end of the
/// child can come after any time. The deadline list of the client gives
/// it none. A failure names the source of the Point when the Service
/// does not know the Point.
async fn run_stream(
    cat: &Catalog,
    data_dir: &Path,
    point: &ResolvedPoint,
    cmd: &str,
    params: &[u8],
    json: bool,
) -> i32 {
    // The person ends the command with Ctrl-C. The task below turns
    // that signal into the stop input of the flow. The Service then
    // asks the Target to end the process group, or it ends the read.
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let interrupt = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = stop_tx.send(());
        }
    });
    let mut queued: Option<String> = None;
    let on_update = |body: &[u8]| print_update(body, json, &mut queued);
    let end = client::call_stream(data_dir, cmd, params, on_update, Some(stop_rx)).await;
    // The command ended on its own. The signal task needs no further
    // turn.
    interrupt.abort();
    match end {
        Ok(StreamEnd::Final(Some(body))) => final_code(cat, &body, json),
        Ok(StreamEnd::Final(None)) => match queued {
            Some(handle) => {
                if json {
                    print_line(serde_json::json!({ "type": "queued", "handle": handle }));
                } else {
                    print_line(handle);
                }
                0
            }
            None => report(
                cat,
                &ClientError::Protocol("a reply without a result".to_string()),
            ),
        },
        // The person ended the command. The Controller prints no line
        // of its own and reports the code of the interrupt.
        Ok(StreamEnd::Stopped) => {
            flush_output();
            SIGNAL_EXIT_BASE.saturating_add(INTERRUPT_SIGNAL)
        }
        Err(error) => {
            let code = report(cat, &error);
            point.print_error_note(cat, &error);
            code
        }
    }
}

/// Print one update of the reply stream.
///
/// A started update carries the identifier of the process alone. An
/// output update carries the bytes of one descriptor: unchanged, or as
/// one JSON line. A queued update carries the handle of an asynchronous
/// child, which the final prints.
fn print_update(body: &[u8], json: bool, queued: &mut Option<String>) -> Result<(), ClientError> {
    match decode_body::<TerminalExecUpdate>(body) {
        Ok(TerminalExecUpdate::Started { .. }) => Ok(()),
        Ok(TerminalExecUpdate::Output { fd, data }) => {
            if json {
                print_line(output_line(fd, &data));
            } else {
                write_output(fd, &data);
            }
            Ok(())
        }
        Ok(TerminalExecUpdate::Queued { handle, .. }) => {
            *queued = Some(handle);
            Ok(())
        }
        Err(error) => Err(ClientError::Protocol(error.to_string())),
    }
}

/// The JSON line of one output block: `type`, `fd`, `data`, `encoding`.
///
/// The bytes follow the rule of the control client: UTF-8 text, else
/// standard base64.
fn output_line(fd: u8, data: &[u8]) -> serde_json::Value {
    let mut fields = serde_json::Map::new();
    fields.insert("type".into(), "output".into());
    fields.insert("fd".into(), fd.into());
    lptr::attach::control::put_bytes(&mut fields, data);
    serde_json::Value::Object(fields)
}

/// Read the final reply and return the exit code of the CLI.
///
/// A command that ended on its own gives its own code. A command that a
/// signal ended gives 128 plus the number. Without `json`, one catalog
/// line names the signal. With `json`, one `exit` line carries the code
/// or the signal.
fn final_code(cat: &Catalog, body: &[u8], json: bool) -> i32 {
    let result: TerminalExecResult = match decode_body(body) {
        Ok(result) => result,
        Err(error) => return report(cat, &ClientError::Protocol(error.to_string())),
    };
    flush_output();
    if json {
        let line = match (result.code, result.signal) {
            (_, Some(signal)) => serde_json::json!({ "type": "exit", "signal": signal }),
            (code, None) => serde_json::json!({ "type": "exit", "code": code }),
        };
        print_line(line);
    }
    if let Some(signal) = result.signal {
        if !json {
            let name = result
                .signal_name
                .unwrap_or_else(|| UNKNOWN_SIGNAL.to_string());
            eprint_line(cat.msg_exec_ended_by_signal(i64::from(signal), &name));
        }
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
    eprint_line(format!(
        "{}: {}",
        cat.error_prefix(),
        cat.render_client_error(error)
    ));
    match error {
        ClientError::ServiceStopped => EXIT_CODE_STOPPED,
        _ => EXIT_CODE_ERROR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Load one message catalog for a case.
    fn catalog(language: &str) -> Catalog {
        Catalog::load(&[language.parse().expect("a valid language tag")])
    }

    /// The holder line of a terminal watch names the terminal sessions.
    ///
    /// A holder of another protocol range gives the line of this Point.
    /// The line names the restart of the holder and its terminal
    /// sessions, and no Agent session. The result takes the new holder
    /// word. A holder that runs and an absent holder keep their own
    /// lines. A field of another name gives no line.
    ///
    /// Falsification: let `session_list_field` pass the key of the Agent
    /// session list to `holder_line`. The line then names Agent sessions,
    /// and the test goes RED.
    #[test]
    fn the_holder_line_of_a_watch_names_terminal_sessions() {
        let cat = catalog("en");
        let mut result = TerminalListResult {
            holder: "running".to_string(),
            sessions: Vec::new(),
        };
        let field = |result: &mut TerminalListResult, holder: &str| {
            let value = lptr_ipc::encode_body(&holder).expect("the value encodes");
            session_list_field(&cat, result, "holder", &value)
                .expect("the value decodes")
                .expect("the holder field has a line")
        };
        let line = field(&mut result, "needs_restart");
        assert_eq!(
            line,
            "the session holder of this point runs another version. \
             To use its terminal sessions, run: lptr holder restart"
        );
        assert!(!line.contains("Agent session"), "{line}");
        assert_eq!(result.holder, "needs_restart");
        assert_eq!(
            field(&mut result, "running"),
            "the session holder of this point runs"
        );
        assert_eq!(
            field(&mut result, "absent"),
            "no session holder runs on this point"
        );
        let value = lptr_ipc::encode_body(&"x").expect("the value encodes");
        let other = session_list_field(&cat, &mut result, "sessions", &value);
        assert!(matches!(other, Ok(None)), "another field has no line");
    }

    /// The stop line names each of the three ends in its own form.
    ///
    /// Falsification: map `Exited` to the signal line in
    /// `session_stopped_line`. The code assertion then goes RED.
    #[test]
    fn stop_line_names_each_end() {
        let cat = catalog("en");
        assert_eq!(
            session_stopped_line(&cat, ProcessEnd::Signal { number: 1 }),
            cat.getn1("msg-session-ended-signal", "signal", 1)
        );
        assert_eq!(
            session_stopped_line(&cat, ProcessEnd::Exited { code: 7 }),
            cat.getn1("msg-session-ended-code", "code", 7)
        );
        let running = session_stopped_line(&cat, ProcessEnd::StillRunning { pid: 1_234_567 });
        assert_eq!(
            running,
            cat.get1("msg-session-ended-still-running", "pid", "1234567")
        );
        assert!(
            running.contains("1234567"),
            "the PID stays one number: {running}"
        );
    }

    /// The show lines hold every field, and each text of the Target in
    /// its visible form.
    ///
    /// The session name and a Controller name carry an escape sequence.
    /// No line holds the escape character, and each line holds its label.
    /// The client lines name the kind of each client from the catalog. One
    /// line per exec child names its ID, its handle, and its state. The
    /// state is the running word, or the line of its end.
    ///
    /// Falsification: print `session.name` unchanged in
    /// `session_show_lines`. The escape assertion then goes RED. Drop the
    /// child lines of `session_show_lines`: the child assertion goes RED.
    #[test]
    fn show_lines_hold_every_field() {
        let cat = catalog("en");
        let result = TerminalShowResult {
            session: TerminalSessionEntry {
                id: "0a1b2c3d".to_string(),
                name: "bad\u{1b}[31m".to_string(),
                shell: "/bin/sh".to_string(),
                start_dir: "/tmp".to_string(),
                created: 1_700_000_000_000,
                creator_short_id: "abcdef012345".to_string(),
                creator_name: "desk".to_string(),
                shell_pid: 4242,
                attached: 2,
                state: "running".to_string(),
            },
            clients: vec![
                TerminalClientEntry {
                    client: 1,
                    short_id: "abcdef012345".to_string(),
                    name: "desk\u{1b}]0;x\u{7}".to_string(),
                    attached: 1_700_000_060_000,
                    kind: "interactive".to_string(),
                },
                TerminalClientEntry {
                    client: 2,
                    short_id: "fedcba543210".to_string(),
                    name: String::new(),
                    attached: 1_700_000_120_000,
                    kind: "control".to_string(),
                },
            ],
            children: vec![
                child_entry("c0000001", Some("build:1"), None, None),
                child_entry("c0000002", None, None, None),
                child_entry("c0000003", Some("build:2"), Some(5), None),
                child_entry("c0000004", Some("build:3"), None, Some(9)),
            ],
        };
        let lines = session_show_lines(&cat, &result);
        assert!(
            lines.iter().all(|line| !line.contains('\u{1b}')),
            "{lines:?}"
        );
        for key in [
            "label-name",
            "label-session-id",
            "label-shell",
            "label-directory",
            "label-created",
            "label-attached",
            "label-state",
            "label-creator",
            "label-pid",
        ] {
            let label = format!("{}:  ", cat.get(key));
            assert!(
                lines.iter().any(|line| line.starts_with(&label)),
                "a line for {key}: {lines:?}"
            );
        }
        assert!(lines.contains(&format!("{}:  4242", cat.get("label-pid"))));
        assert!(lines.contains(&format!("{}:  2", cat.get("label-attached"))));
        let clients: Vec<&String> = lines
            .iter()
            .filter(|line| line.starts_with(&cat.get("label-client")))
            .collect();
        assert_eq!(clients.len(), 2, "one line per client");
        assert!(clients[0].ends_with(&cat.get("kind-interactive")));
        assert!(clients[1].ends_with(&cat.get("kind-control")));
        assert!(clients[1].contains("fedcba543210"));
        let label = format!("{}:  ", cat.get("label-process-id"));
        let children: Vec<&String> = lines
            .iter()
            .filter(|line| line.starts_with(&label))
            .collect();
        let gap = " ".repeat(COLUMN_GAP);
        let running = cat.process_state_word("running");
        assert_eq!(
            children,
            vec![
                &format!("{label}c0000001{gap}build:1{gap}{running}"),
                &format!("{label}c0000002{gap}{running}"),
                &format!(
                    "{label}c0000003{gap}build:2{gap}{}",
                    cat.msg_process_exited("c0000003", 5)
                ),
                &format!(
                    "{label}c0000004{gap}build:3{gap}{}",
                    cat.msg_process_stopped("c0000004", 9, "SIGKILL")
                ),
            ],
            "one line per child with its handle and its state"
        );
    }

    /// One exec child of a show answer, for a test.
    fn child_entry(
        id: &str,
        handle: Option<&str>,
        code: Option<i32>,
        signal: Option<i32>,
    ) -> TerminalChildEntry {
        TerminalChildEntry {
            id: id.to_string(),
            handle: handle.map(str::to_string),
            controller_short_id: "abcdef012345".to_string(),
            controller_name: "desk".to_string(),
            command: "make".to_string(),
            cwd: "/tmp".to_string(),
            pid: 4343,
            code,
            signal,
        }
    }
}
