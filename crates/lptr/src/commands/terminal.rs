//! The terminal command of the CLI.
//!
//! The command runs one command on a Point and carries its two outputs
//! back. It writes every byte of the Target unchanged: the standard
//! output of the Target goes to the standard output of this process,
//! and the error output goes to the error output. Every line of the CLI
//! itself comes from the message catalog and goes to the error output.

use lptr::client::{self, ClientError};
use lptr::i18n::Catalog;
use lptr_ipc::*;
use std::io::Write;
use std::path::Path;

/// The exit code of a command that a signal ended.
///
/// The Controller reports this number plus the signal number, the rule
/// of a shell.
pub const SIGNAL_EXIT_BASE: i32 = 128;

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
    let (mut reader, mut writer) = match client::open_connection(data_dir).await {
        Ok(halves) => halves,
        Err(error) => return report(cat, &error),
    };
    if let Err(error) = client::send_request(&mut writer, CMD_TERMINAL_EXEC, &params).await {
        return report(cat, &error);
    }
    exchange(cat, &mut reader).await
}

/// Read the reply stream of one exec and print what it carries.
///
/// The first message of the Service carries the deadline of a simple
/// command. After that message no deadline applies, because a silent
/// command can run for any time.
async fn exchange(cat: &Catalog, reader: &mut tokio::net::unix::OwnedReadHalf) -> i32 {
    let mut started = false;
    loop {
        let message: Result<ServerMsg, CodecError> = if started {
            read_msg(reader).await
        } else {
            let bound = tokio::time::Duration::from_secs(client::CLIENT_REPLY_TIMEOUT_SECS);
            match tokio::time::timeout(bound, read_msg(reader)).await {
                Ok(message) => message,
                Err(_) => {
                    return report(
                        cat,
                        &ClientError::NoReply(client::CLIENT_REPLY_TIMEOUT_SECS),
                    );
                }
            }
        };
        let message = match message {
            Ok(message) => message,
            // The Service stopped in the middle of the stream. The
            // code of a stopped Service covers this end.
            Err(_) => {
                eprintln!(
                    "{}: {}",
                    cat.error_prefix(),
                    cat.error_service_stopped_mid_stream()
                );
                return EXIT_CODE_STOPPED;
            }
        };
        match message {
            ServerMsg::Update { body } => {
                started = true;
                match decode_body::<TerminalExecUpdate>(&body) {
                    Ok(TerminalExecUpdate::Started { .. }) => {}
                    Ok(TerminalExecUpdate::Output { fd, data }) => write_output(fd, &data),
                    Err(error) => {
                        return report(cat, &ClientError::Protocol(error.to_string()));
                    }
                }
            }
            ServerMsg::Final {
                ok: true,
                result: Some(body),
                ..
            } => return final_code(cat, &body),
            ServerMsg::Final {
                ok: true,
                result: None,
                ..
            } => {
                return report(
                    cat,
                    &ClientError::Protocol("a reply without a result".to_string()),
                );
            }
            ServerMsg::Final {
                error: Some(error), ..
            } => return report(cat, &ClientError::IpcError(error)),
            ServerMsg::Final { error: None, .. } => {
                return report(
                    cat,
                    &ClientError::Protocol("an error reply without an error".to_string()),
                );
            }
        }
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
const UNKNOWN_SIGNAL: &str = "unknown";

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
fn report(cat: &Catalog, error: &ClientError) -> i32 {
    flush_output();
    eprintln!("{}: {}", cat.error_prefix(), cat.render_client_error(error));
    EXIT_CODE_ERROR
}
