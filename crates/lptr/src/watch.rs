//! The runner of a `--watch` command.
//!
//! A watch sends one `watch` request and reads its stream: the snapshot
//! first, then one change per event. The runner prints the stream in one
//! of three forms. With `--json` every line is one JSON object whose first
//! key is `event`. On a terminal without `--json` the table redraws in
//! place. On a pipe without `--json` the table prints once and then one
//! text line per change. The runner flushes the output after every line.
//!
//! The watch ends on Ctrl-C: the signal ends the process, and the Service
//! sees the closed connection. A Service that stops gives one `lost` line
//! and the exit code of a stopped Service. An error final gives one
//! `lost` line with its code and exit code 1. A reader of the output that
//! goes away ends the watch quietly with exit code 0.

use crate::client::{self, ClientError, StreamEnd};
use crate::i18n::Catalog;
use lptr_ipc::*;
use std::io::{IsTerminal, Write};
use std::path::Path;

/// The cursor move to the top left corner (ECMA-48 CUP).
pub const CURSOR_HOME: &str = "\x1b[H";

/// The erase of the whole screen (ECMA-48 ED with the parameter 2).
pub const ERASE_SCREEN: &str = "\x1b[2J";

/// The `event` value of the first line of a watch.
pub const EVENT_SNAPSHOT: &str = "snapshot";

/// The `event` value of a change line.
pub const EVENT_CHANGE: &str = "change";

/// The `event` value of the last line of a watch that ended on its own.
pub const EVENT_LOST: &str = "lost";

/// The `reason` of a lost line when the Service stopped.
pub const REASON_SERVICE_STOPPED: &str = "service_stopped";

/// The output form of a watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// One JSON object per line, `event` first.
    Json,
    /// The table redraws in place on a terminal.
    Terminal,
    /// The table once, then one text line per change.
    Pipe,
}

impl Form {
    /// The form of this run.
    ///
    /// `--json` selects the JSON Lines form on every output. Without it
    /// a terminal gets the redraw and every other output gets the lines.
    pub fn of(json: bool) -> Self {
        if json {
            Form::Json
        } else if std::io::stdout().is_terminal() {
            Form::Terminal
        } else {
            Form::Pipe
        }
    }
}

/// The view of one command on the client side.
///
/// The view decodes the snapshot and keeps the state behind the table.
/// It applies every change to that state and names the text lines of
/// the change.
pub trait WatchView {
    /// Take the snapshot body and keep its state.
    ///
    /// The answer is the JSON object of the one-shot `--json` form of
    /// the command, with the same keys and values.
    fn snapshot(&mut self, body: &[u8]) -> Result<serde_json::Value, ClientError>;

    /// Apply one change and name the text lines of the pipe form.
    ///
    /// A row change gives the row in the column form of the table, with
    /// the kind word first. A field change gives the changed line of the
    /// table. A change that the view keeps no line for gives none.
    fn change(&mut self, cat: &Catalog, change: &ChangeBody) -> Result<Vec<String>, ClientError>;

    /// Write the whole table of the current state.
    ///
    /// The runner calls it once on a pipe, and after every change on a
    /// terminal.
    fn write_table(&self, cat: &Catalog, out: &mut dyn Write) -> std::io::Result<()>;
}

/// The view of a command whose change lines are not built yet.
///
/// The view prints the snapshot in the one-shot form of the command: the
/// `--json` object, or the table. It keeps no state for a change. The
/// Service sends no change for such a command yet, so the watch stays
/// silent after the snapshot. The view of each list command replaces
/// this one when its change source exists.
pub struct SnapshotView<R> {
    /// The decoded snapshot.
    result: Option<R>,
    /// The JSON object of the one-shot `--json` form.
    json: fn(&R) -> serde_json::Value,
    /// The table of the one-shot form.
    table: fn(&Catalog, &R) -> String,
}

impl<R> SnapshotView<R> {
    /// Build the view from the two one-shot forms of the command.
    pub fn new(json: fn(&R) -> serde_json::Value, table: fn(&Catalog, &R) -> String) -> Self {
        Self {
            result: None,
            json,
            table,
        }
    }
}

impl<R: serde::de::DeserializeOwned> WatchView for SnapshotView<R> {
    fn snapshot(&mut self, body: &[u8]) -> Result<serde_json::Value, ClientError> {
        let result: R =
            decode_body(body).map_err(|error| ClientError::Protocol(error.to_string()))?;
        let value = (self.json)(&result);
        self.result = Some(result);
        Ok(value)
    }

    fn change(&mut self, _cat: &Catalog, _change: &ChangeBody) -> Result<Vec<String>, ClientError> {
        Ok(Vec::new())
    }

    fn write_table(&self, cat: &Catalog, out: &mut dyn Write) -> std::io::Result<()> {
        match &self.result {
            Some(result) => out.write_all((self.table)(cat, result).as_bytes()),
            None => Ok(()),
        }
    }
}

/// The kind word of a row change in the language of the person.
pub fn kind_word(cat: &Catalog, kind: ChangeKind) -> String {
    match kind {
        ChangeKind::Added => cat.get("kind-change-added"),
        ChangeKind::Updated => cat.get("kind-change-updated"),
        ChangeKind::Removed => cat.get("kind-change-removed"),
    }
}

/// The header of the first column of a change line on a pipe.
pub fn change_header(cat: &Catalog) -> String {
    cat.get("header-change")
}

/// Run one watch and return the exit code.
///
/// `cmd` is the IPC name of the command and `params` its encoded params.
/// The call sends one request and prints the stream until it ends.
pub async fn run(
    cat: &Catalog,
    data_dir: &Path,
    cmd: &str,
    params: Vec<u8>,
    json: bool,
    view: &mut dyn WatchView,
) -> i32 {
    let request = match encode_body(&WatchParams {
        cmd: cmd.to_string(),
        params,
    }) {
        Ok(request) => request,
        Err(error) => return report(cat, &ClientError::Protocol(error.to_string())),
    };
    let mut feed = Feed::new(cat, Form::of(json), view, std::io::stdout());
    let end =
        client::call_stream(data_dir, CMD_WATCH, &request, |body| feed.take(body), None).await;
    if feed.closed {
        return 0;
    }
    let code = match end {
        Ok(StreamEnd::Final(_)) => 0,
        Ok(StreamEnd::Stopped) => EXIT_CODE_ERROR,
        Err(ClientError::ServiceStopped) => {
            let text = cat.render_client_error(&ClientError::ServiceStopped);
            lost_unless_closed(&mut feed, REASON_SERVICE_STOPPED, &text);
            EXIT_CODE_STOPPED
        }
        Err(ClientError::IpcError(error)) => {
            lost_unless_closed(&mut feed, &error.code, &cat.render_ipc_error(&error));
            EXIT_CODE_ERROR
        }
        Err(error) => report(cat, &error),
    };
    // The lost line can find the closed output too. The watch then ends
    // quietly, as at a change line.
    if feed.closed { 0 } else { code }
}

/// Print the lost end, or mark the feed closed when stdout has no reader.
///
/// The JSON form writes its lost line to stdout, and that write finds a
/// closed output. The table and line forms write their text on stderr.
/// They write nothing to stdout there, so they probe stdout first.
fn lost_unless_closed<W: Write>(feed: &mut Feed<'_, W>, reason: &str, text: &str) {
    if feed.form != Form::Json && crate::output::stdout_closed() {
        feed.closed = true;
        return;
    }
    feed.lost(reason, text);
}

/// Print one failure that ended the watch before its stream, and
/// return the exit code.
fn report(cat: &Catalog, error: &ClientError) -> i32 {
    let _ = std::io::stdout().flush();
    crate::output::eprint_line(format!(
        "{}: {}",
        cat.error_prefix(),
        cat.render_client_error(error)
    ));
    match error {
        ClientError::ServiceStopped => EXIT_CODE_STOPPED,
        _ => EXIT_CODE_ERROR,
    }
}

/// The state of one watch in the client.
pub struct Feed<'a, W: Write> {
    /// The catalog of the text lines.
    cat: &'a Catalog,
    /// The output form.
    form: Form,
    /// The view of the command.
    view: &'a mut dyn WatchView,
    /// The output: the standard output of the command.
    out: W,
    /// The reader of the output went away.
    pub closed: bool,
}

impl<'a, W: Write> Feed<'a, W> {
    /// Build the feed of one watch.
    pub fn new(cat: &'a Catalog, form: Form, view: &'a mut dyn WatchView, out: W) -> Self {
        Self {
            cat,
            form,
            view,
            out,
            closed: false,
        }
    }

    /// Take one update of the stream and print it in the form.
    pub fn take(&mut self, body: &[u8]) -> Result<(), ClientError> {
        let update: WatchUpdate =
            decode_body(body).map_err(|error| ClientError::Protocol(error.to_string()))?;
        match update {
            WatchUpdate::Snapshot(snapshot) => {
                let value = self.view.snapshot(&snapshot)?;
                match self.form {
                    Form::Json => self.write_json(EVENT_SNAPSHOT, &value),
                    Form::Terminal => self.redraw(),
                    Form::Pipe => self.write_table(),
                }
            }
            WatchUpdate::Change(change) => {
                let lines = self.view.change(self.cat, &change)?;
                match self.form {
                    Form::Json => {
                        let value = change_value(&change)?;
                        self.write_json(EVENT_CHANGE, &value)
                    }
                    Form::Terminal => self.redraw(),
                    Form::Pipe => {
                        let mut text = String::new();
                        for line in lines {
                            text.push_str(&line);
                            text.push('\n');
                        }
                        self.write(text.as_bytes())
                    }
                }
            }
        }
    }

    /// Print the end of a watch that the person did not ask for.
    ///
    /// The JSON form prints one `lost` object with the reason. A reader
    /// that went away marks the feed as closed, and nothing else prints.
    /// The other forms print the catalog line of the reason on the
    /// standard error.
    pub fn lost(&mut self, reason: &str, text: &str) {
        match self.form {
            Form::Json => {
                let line = format!(
                    "{{\"event\":\"{EVENT_LOST}\",\"reason\":{}}}\n",
                    serde_json::Value::String(reason.to_string())
                );
                let _ = self.write(line.as_bytes());
            }
            Form::Terminal | Form::Pipe => {
                let _ = self.out.flush();
                crate::output::eprint_line(format!("{}: {text}", self.cat.error_prefix()));
            }
        }
    }

    /// Write one JSON line with `event` first.
    fn write_json(&mut self, event: &str, value: &serde_json::Value) -> Result<(), ClientError> {
        let line = json_line(event, value)?;
        self.write(line.as_bytes())
    }

    /// Erase the screen and write the whole table.
    fn redraw(&mut self) -> Result<(), ClientError> {
        let mut text = Vec::new();
        text.extend_from_slice(CURSOR_HOME.as_bytes());
        text.extend_from_slice(ERASE_SCREEN.as_bytes());
        self.view
            .write_table(self.cat, &mut text)
            .map_err(ClientError::Io)?;
        self.write(&text)
    }

    /// Write the whole table once.
    fn write_table(&mut self) -> Result<(), ClientError> {
        let mut text = Vec::new();
        self.view
            .write_table(self.cat, &mut text)
            .map_err(ClientError::Io)?;
        self.write(&text)
    }

    /// Write bytes to the output and flush them.
    ///
    /// A reader that went away ends the feed: the command then exits
    /// quietly with 0.
    fn write(&mut self, data: &[u8]) -> Result<(), ClientError> {
        let written = self.out.write_all(data).and_then(|()| self.out.flush());
        match written {
            Ok(()) => Ok(()),
            Err(error) => {
                self.closed = error.kind() == std::io::ErrorKind::BrokenPipe;
                Err(ClientError::Io(error))
            }
        }
    }
}

/// One JSON line: the `event` key first, then the keys of the object.
///
/// The JSON map of the CLI sorts its keys by name. The line therefore
/// starts with `{"event":"<event>",`. The compact body of the object
/// follows without its opening brace.
pub fn json_line(event: &str, value: &serde_json::Value) -> Result<String, ClientError> {
    let Some(object) = value.as_object() else {
        return Err(ClientError::Protocol(
            "the watch body is not an object".to_string(),
        ));
    };
    let body =
        serde_json::to_string(object).map_err(|error| ClientError::Protocol(error.to_string()))?;
    let rest = body.strip_prefix('{').unwrap_or(&body);
    let separator = if rest == "}" { "" } else { "," };
    Ok(format!(
        "{{\"event\":{}{separator}{rest}\n",
        serde_json::Value::String(event.to_string())
    ))
}

/// The JSON object of one change body, without the `event` key.
///
/// The row form gives `kind` and `row`. The field form gives `field`
/// and `value`. The embedded CBOR of the row or the value decodes to
/// JSON with its keys and values unchanged.
pub fn change_value(change: &ChangeBody) -> Result<serde_json::Value, ClientError> {
    Ok(match change {
        ChangeBody::Row { kind, row } => serde_json::json!({
            "kind": kind.as_str(),
            "row": json_of(row)?,
        }),
        ChangeBody::Field { field, value } => serde_json::json!({
            "field": field,
            "value": json_of(value)?,
        }),
    })
}

/// Decode one embedded CBOR value to JSON.
pub fn json_of(body: &[u8]) -> Result<serde_json::Value, ClientError> {
    decode_body::<serde_json::Value>(body).map_err(|error| ClientError::Protocol(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A view that keeps the raw snapshot and one line per change.
    struct TestView {
        /// The lines of the table.
        rows: Vec<String>,
    }

    impl WatchView for TestView {
        fn snapshot(&mut self, body: &[u8]) -> Result<serde_json::Value, ClientError> {
            let value = json_of(body)?;
            self.rows = vec![format!("count: {}", value["count"])];
            Ok(value)
        }

        fn change(
            &mut self,
            _cat: &Catalog,
            change: &ChangeBody,
        ) -> Result<Vec<String>, ClientError> {
            let ChangeBody::Field { value, .. } = change else {
                return Ok(Vec::new());
            };
            self.rows = vec![format!("count: {}", json_of(value)?)];
            Ok(self.rows.clone())
        }

        fn write_table(&self, _cat: &Catalog, out: &mut dyn Write) -> std::io::Result<()> {
            for row in &self.rows {
                writeln!(out, "{row}")?;
            }
            Ok(())
        }
    }

    /// The update bodies of one snapshot and one field change.
    fn updates() -> (Vec<u8>, Vec<u8>) {
        let snapshot = encode_body(&serde_json::json!({"count": 1, "name": "a"})).expect("encode");
        let snapshot = encode_body(&WatchUpdate::Snapshot(snapshot)).expect("encode");
        let change = encode_body(&WatchUpdate::Change(ChangeBody::Field {
            field: "count".to_string(),
            value: encode_body(&2u64).expect("encode"),
        }))
        .expect("encode");
        (snapshot, change)
    }

    /// A writer that fails like a closed pipe.
    struct ClosedPipe;

    impl Write for ClosedPipe {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The JSON form puts `event` first on every line and keeps the
    /// keys and values of the body. The lost line names its reason.
    ///
    /// Falsification: write the body before the event in `json_line`.
    /// The prefix assertions go RED.
    #[test]
    fn json_lines_put_the_event_first() {
        let cat = Catalog::english();
        let mut view = TestView { rows: Vec::new() };
        let mut out = Vec::new();
        let (snapshot, change) = updates();
        {
            let mut feed = Feed::new(&cat, Form::Json, &mut view, &mut out);
            feed.take(&snapshot).expect("the snapshot prints");
            feed.take(&change).expect("the change prints");
            feed.lost(REASON_SERVICE_STOPPED, "unused");
        }
        let text = String::from_utf8(out).expect("utf-8");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines,
            [
                "{\"event\":\"snapshot\",\"count\":1,\"name\":\"a\"}",
                "{\"event\":\"change\",\"field\":\"count\",\"value\":2}",
                "{\"event\":\"lost\",\"reason\":\"service_stopped\"}",
            ]
        );
        assert!(text.ends_with('\n'), "every line ends with a line feed");
        let empty = json_line("snapshot", &serde_json::json!({})).expect("a line");
        assert_eq!(empty, "{\"event\":\"snapshot\"}\n");
        let row = change_value(&ChangeBody::Row {
            kind: ChangeKind::Removed,
            row: encode_body(&serde_json::json!({"id": "x"})).expect("encode"),
        })
        .expect("a value");
        assert_eq!(
            json_line("change", &row).expect("a line"),
            "{\"event\":\"change\",\"kind\":\"removed\",\"row\":{\"id\":\"x\"}}\n"
        );
    }

    /// The terminal form writes the cursor move, the erase, and the whole
    /// table at the snapshot and at every change. The pipe form writes
    /// the table once and then one line per change.
    ///
    /// Falsification: drop `ERASE_SCREEN` from `redraw`. The terminal
    /// assertion goes RED.
    #[test]
    fn terminal_redraws_and_pipe_lists() {
        let cat = Catalog::english();
        let (snapshot, change) = updates();

        let mut view = TestView { rows: Vec::new() };
        let mut out = Vec::new();
        {
            let mut feed = Feed::new(&cat, Form::Terminal, &mut view, &mut out);
            feed.take(&snapshot).expect("the snapshot prints");
            feed.take(&change).expect("the change prints");
        }
        assert_eq!(
            String::from_utf8(out).expect("utf-8"),
            "\x1b[H\x1b[2Jcount: 1\n\x1b[H\x1b[2Jcount: 2\n"
        );

        let mut view = TestView { rows: Vec::new() };
        let mut out = Vec::new();
        {
            let mut feed = Feed::new(&cat, Form::Pipe, &mut view, &mut out);
            feed.take(&snapshot).expect("the snapshot prints");
            feed.take(&change).expect("the change prints");
        }
        assert_eq!(
            String::from_utf8(out).expect("utf-8"),
            "count: 1\ncount: 2\n"
        );
    }

    /// A closed output marks the feed as closed, so the command ends
    /// quietly with 0.
    ///
    /// Falsification: compare with `ErrorKind::Other` in `Feed::write`.
    /// The assertion goes RED.
    #[test]
    fn a_closed_output_marks_the_feed() {
        let cat = Catalog::english();
        let (snapshot, _) = updates();
        let mut view = TestView { rows: Vec::new() };
        let mut feed = Feed::new(&cat, Form::Json, &mut view, ClosedPipe);
        assert!(feed.take(&snapshot).is_err(), "the write fails");
        assert!(feed.closed, "the feed is closed");

        let mut view = TestView { rows: Vec::new() };
        let mut feed = Feed::new(&cat, Form::Json, &mut view, ClosedPipe);
        feed.lost(REASON_SERVICE_STOPPED, "unused");
        assert!(feed.closed, "the lost line finds the closed output too");
    }

    /// The kind words and the header come from the catalog.
    #[test]
    fn kind_words_come_from_the_catalog() {
        let cat = Catalog::english();
        assert_eq!(kind_word(&cat, ChangeKind::Added), "added");
        assert_eq!(kind_word(&cat, ChangeKind::Updated), "updated");
        assert_eq!(kind_word(&cat, ChangeKind::Removed), "removed");
        assert_eq!(change_header(&cat), "CHANGE");
    }
}
