//! The terminal command of the CLI.
//!
//! The command runs one command on a Point and carries its two outputs
//! back. It writes every byte of the Target unchanged: the standard
//! output of the Target goes to the standard output of this process,
//! and the error output goes to the error output. Every line of the CLI
//! itself comes from the message catalog and goes to the error output.

use lptr::client::{self, ClientError, StreamEnd};
use lptr::i18n::Catalog;
use lptr_ipc::*;
use std::io::Write;
use std::path::Path;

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
