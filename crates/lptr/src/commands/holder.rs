//! Handlers for the `lptr holder` group: the lines of `holder stop`.
//!
//! The Service runs the stop with the holder of the Point. The command
//! prints the outcome: the no-holder line, the list of a dry run, the
//! stop line, or the refusal with each open session.

use std::path::Path;

use lptr::i18n::Catalog;
use lptr::output::print_line;
use lptr_ipc::{
    CMD_HOLDER_RESTART, CMD_HOLDER_STOP, EXIT_CODE_ERROR, HolderRestartParams, HolderRestartResult,
    HolderSessionRef, HolderStopParams, HolderStopResult,
};

use crate::client::ClientError;
use crate::commands::agent::{Target, fetch, fetch_then, target};
use crate::commands::text::visible_one_line;

/// The arguments of `holder stop` after the parser.
pub struct StopArgs {
    /// The Point of the command, when the person named one.
    pub point: Option<String>,
    /// End the open sessions with the holder.
    pub force: bool,
    /// List the sessions and stop nothing.
    pub dry_run: bool,
    /// The network of the Session to another Point.
    pub network: Option<String>,
}

/// `lptr holder stop [<point>] [--force | --dry-run]`: stop the session
/// holder of a Point, and give the exit code.
///
/// Without a source of a Point the command runs on this Point. The exit
/// code is 0 for a stop, a dry run, and no holder. Open sessions without
/// a flag refuse the stop with exit code 1. So does every failure.
pub fn run_stop(cat: &Catalog, data_dir: &Path, args: StopArgs) -> i32 {
    let target = match target(cat, args.point) {
        Ok(target) => target,
        Err(code) => return code,
    };
    let params = HolderStopParams {
        point: target.value(),
        force: args.force,
        dry_run: args.dry_run,
        network: args.network,
    };
    let result: HolderStopResult = match fetch(cat, data_dir, &target, CMD_HOLDER_STOP, &params) {
        Ok(result) => result,
        Err(code) => return code,
    };
    let outcome = stop_outcome(cat, &result, args.dry_run);
    for line in &outcome.stdout {
        print_line(line);
    }
    for line in &outcome.stderr {
        eprintln!("{line}");
    }
    outcome.code
}

/// The arguments of `holder restart` after the parser.
pub struct RestartArgs {
    /// The Point; absent for the own Point.
    pub point: Option<String>,
    /// Whether a failed check stops the old holder.
    pub force: bool,
    /// Whether the command runs the checks alone and changes nothing.
    pub dry_run: bool,
    /// The network of the Session.
    pub network: Option<String>,
}

/// The codes of a failed check before the exec. The old holder then still
/// runs with each session.
const CHECK_CODES: [&str; 4] = [
    lptr_cap_terminal::session_msg::ERR_RESTART_UNSUPPORTED,
    lptr_cap_terminal::session_msg::ERR_STATE_VERSION,
    lptr_cap_terminal::session_msg::ERR_RESTART_FAILED,
    lptr_cap_terminal::session_msg::ERR_INPUT_STALLED,
];

/// `lptr holder restart [<point>] [--force]`: move the session holder of a
/// Point to the installed binary in place, and give the exit code.
///
/// The exit code is 0 for a restart, a forced restart, a dry run, and no
/// holder. A failed check prints the error line and exits 1. The next line
/// says that the old holder still runs, and it names the `--force` form.
/// Every other failure exits 1 too.
pub fn run_restart(cat: &Catalog, data_dir: &Path, args: RestartArgs) -> i32 {
    let target = match target(cat, args.point) {
        Ok(target) => target,
        Err(code) => return code,
    };
    let params = HolderRestartParams {
        point: target.value(),
        force: args.force,
        dry_run: args.dry_run,
        only_other_build: false,
        network: args.network,
    };
    // With `--force` a failed check stops the old holder, so the line
    // with the `--force` form prints only without it.
    let force = args.force;
    let old_runs = |error: &ClientError| {
        if !force && is_check_failure(error) {
            eprintln!("{}", cat.get("msg-holder-old-runs"));
        }
    };
    let result: HolderRestartResult = match fetch_then(
        cat,
        data_dir,
        &target,
        CMD_HOLDER_RESTART,
        &params,
        old_runs,
    ) {
        Ok(result) => result,
        Err(code) => return code,
    };
    if let Some(check) = result.check.as_ref().filter(|_| result.running)
        && let Some(code) = check.code.as_deref().filter(|_| !check.passed)
    {
        eprintln!("{}: {}", cat.error_prefix(), cat.get(&check_key(code)));
    }
    for line in restart_lines(cat, &result) {
        print_line(&line);
    }
    0
}

/// Report whether an error is a failed check before the exec. The old
/// holder then still runs with each session.
fn is_check_failure(error: &ClientError) -> bool {
    matches!(error, ClientError::IpcError(error) if CHECK_CODES.contains(&error.code.as_str()))
}

/// The end of the holder step after an install.
#[derive(Debug)]
pub enum HolderStepEnd {
    /// The step ran: the holder moved, or it had no reason to move.
    Ran,
    /// The check of the new binary refused the saved state. The old
    /// holder runs on with every session.
    CheckFailed,
    /// Another failure. The error line is printed.
    Failed,
}

/// The upgrade step of `service install`. A holder of another build moves
/// to the build of the Service in place.
///
/// The step sends `holder_restart` with `only_other_build`. Equal builds
/// and no holder print nothing. A restart prints the line of `holder
/// restart` when `print` is true. A failed check prints the error line,
/// then one warning line that names `lptr holder restart --force`. Every
/// other failure prints its error line alone. The answer says how the
/// step ended. The install keeps exit code 0 on each end, because the
/// Service is installed and runs.
pub fn upgrade_after_install(cat: &Catalog, data_dir: &Path, print: bool) -> HolderStepEnd {
    let params = HolderRestartParams {
        only_other_build: true,
        ..HolderRestartParams::default()
    };
    let check_failed = std::cell::Cell::new(false);
    let warn = |error: &ClientError| {
        if is_check_failure(error) {
            check_failed.set(true);
            eprintln!("{}", cat.get("warn-install-holder-check"));
        }
    };
    let result = match fetch_then::<_, HolderRestartResult>(
        cat,
        data_dir,
        &Target::Own,
        CMD_HOLDER_RESTART,
        &params,
        warn,
    ) {
        Ok(result) => result,
        Err(_) if check_failed.get() => return HolderStepEnd::CheckFailed,
        Err(_) => return HolderStepEnd::Failed,
    };
    if result.restarted && print {
        for line in restart_lines(cat, &result) {
            print_line(&line);
        }
    }
    HolderStepEnd::Ran
}

/// The catalog key of the error line of a failed check.
fn check_key(code: &str) -> String {
    format!("error-{}", code.replace('_', "-"))
}

/// The lines of the result of one `holder restart`.
///
/// No holder gives the no-holder line. A restart gives the line with the
/// two builds, the session count, and the time. A forced restart gives the
/// forced line with the count of the sessions that ended.
pub fn restart_lines(cat: &Catalog, result: &HolderRestartResult) -> Vec<String> {
    let count = i64::from(result.sessions.unwrap_or(0));
    if !result.running {
        return vec![cat.get("msg-holder-none")];
    }
    if result.forced {
        return vec![cat.getn1("msg-holder-restart-forced", "count", count)];
    }
    let before = visible_one_line(result.before.as_deref().unwrap_or_default());
    let after = visible_one_line(result.after.as_deref().unwrap_or_default());
    if let Some(check) = &result.check {
        let count = i64::try_from(check.sessions.len()).unwrap_or(i64::MAX);
        if check.passed {
            return vec![cat.get_count_args(
                "msg-holder-restart-dry-run",
                ("count", count),
                &[("before", &before), ("after", &after)],
            )];
        }
        let mut lines = vec![cat.getn1("msg-holder-restart-dry-run-failed", "count", count)];
        lines.extend(
            check
                .sessions
                .iter()
                .map(|session| session_line(cat, session)),
        );
        return lines;
    }
    let millis = result.millis.unwrap_or(0).to_string();
    vec![cat.get_count_args(
        "msg-holder-restarted",
        ("count", count),
        &[("before", &before), ("after", &after), ("millis", &millis)],
    )]
}

/// The lines and the exit code of one `holder stop`.
#[derive(Debug, PartialEq, Eq)]
pub struct StopOutcome {
    /// The lines on standard output.
    pub stdout: Vec<String>,
    /// The lines on standard error.
    pub stderr: Vec<String>,
    /// The exit code.
    pub code: i32,
}

/// The lines and the exit code of the result of one `holder stop`.
///
/// No holder gives the no-holder line. A dry run gives its count line and
/// one line per session. A stop gives the stop line with the count. A
/// refusal gives the `sessions_open` line and one line per session on
/// standard error, and exit code 1.
pub fn stop_outcome(cat: &Catalog, result: &HolderStopResult, dry_run: bool) -> StopOutcome {
    let count = i64::try_from(result.sessions.len()).unwrap_or(i64::MAX);
    if !result.running {
        return StopOutcome {
            stdout: vec![cat.get("msg-holder-none")],
            stderr: Vec::new(),
            code: 0,
        };
    }
    if dry_run {
        let mut stdout = vec![cat.getn1("msg-holder-stop-dry-run", "count", count)];
        stdout.extend(
            result
                .sessions
                .iter()
                .map(|session| session_line(cat, session)),
        );
        return StopOutcome {
            stdout,
            stderr: Vec::new(),
            code: 0,
        };
    }
    if result.stopped {
        return StopOutcome {
            stdout: vec![cat.getn1("msg-holder-stopped", "count", count)],
            stderr: Vec::new(),
            code: 0,
        };
    }
    let mut stderr = vec![format!(
        "{}: {}",
        cat.error_prefix(),
        cat.get("error-sessions-open")
    )];
    stderr.extend(
        result
            .sessions
            .iter()
            .map(|session| session_line(cat, session)),
    );
    StopOutcome {
        stdout: Vec::new(),
        stderr,
        code: EXIT_CODE_ERROR,
    }
}

/// The line of one session of a stop: its name, its ID, and its kind.
fn session_line(cat: &Catalog, session: &HolderSessionRef) -> String {
    let kind = if session.kind == lptr_cap_terminal::session_msg::KIND_AGENT {
        cat.get("msg-holder-session-agent")
    } else {
        cat.get("msg-holder-session-terminal")
    };
    format!(
        "  {}",
        cat.get3(
            "msg-holder-session",
            "name",
            &visible_one_line(&session.name),
            "id",
            &visible_one_line(&session.id),
            "kind",
            &kind,
        )
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(name: &str, id: &str, kind: &str) -> HolderSessionRef {
        HolderSessionRef {
            id: id.to_string(),
            name: name.to_string(),
            kind: kind.to_string(),
        }
    }

    /// Each result gives its lines and its exit code.
    ///
    /// No holder gives the no-holder line and 0. A dry run lists each
    /// session and gives 0. A dry run with no session gives one line. A stop gives its line and 0. A refusal names
    /// each session with its ID on standard error and gives 1.
    #[test]
    fn each_result_gives_its_lines() {
        let cat = Catalog::english();
        let sessions = vec![
            session("alpha", "3fa9c01b", "terminal"),
            session("task-1", "0c1d2e3f", "agent"),
        ];
        let none = stop_outcome(&cat, &HolderStopResult::default(), false);
        assert_eq!(none.stdout, ["no session holder runs on the point"]);
        assert_eq!(none.code, 0);
        let running = HolderStopResult {
            running: true,
            stopped: false,
            sessions: sessions.clone(),
        };
        let dry = stop_outcome(&cat, &running, true);
        assert_eq!(
            dry.stdout,
            [
                "the stop ends 2 sessions:",
                "  alpha ($3fa9c01b), a terminal session",
                "  task-1 ($0c1d2e3f), an Agent session",
            ]
        );
        assert_eq!(dry.code, 0);
        let empty = HolderStopResult {
            running: true,
            ..HolderStopResult::default()
        };
        assert_eq!(
            stop_outcome(&cat, &empty, true).stdout,
            ["the stop ends no session"],
            "a dry run with no session prints no colon and no list"
        );
        let refused = stop_outcome(&cat, &running, false);
        assert!(refused.stdout.is_empty());
        assert!(refused.stderr[0].starts_with("error: sessions are open"));
        assert_eq!(refused.stderr[1], "  alpha ($3fa9c01b), a terminal session");
        assert_eq!(refused.code, 1);
        let stopped = stop_outcome(
            &cat,
            &HolderStopResult {
                stopped: true,
                ..running
            },
            false,
        );
        assert_eq!(
            stopped.stdout,
            ["the session holder stopped, and 2 sessions ended"]
        );
        assert_eq!(stopped.code, 0);
    }

    /// Only the codes of a failed check before the exec count as a check
    /// failure.
    ///
    /// `state_version`, `input_stalled`, `restart_unsupported`, and
    /// `restart_failed` give true. `holder_lost`, `restart_running`,
    /// `holder_unavailable`, and a missing Service give false.
    ///
    /// Falsification: let `is_check_failure` be true for every IPC error.
    /// The `holder_lost` assertion then goes RED.
    #[test]
    fn only_the_codes_of_a_check_count_as_a_check_failure() {
        use lptr_cap_terminal::session_msg as msg;
        let ipc = |code: &str| {
            ClientError::IpcError(lptr_ipc::IpcError::simple(code, "error-holder-lost"))
        };
        for code in [
            msg::ERR_STATE_VERSION,
            msg::ERR_INPUT_STALLED,
            msg::ERR_RESTART_UNSUPPORTED,
            msg::ERR_RESTART_FAILED,
        ] {
            assert!(is_check_failure(&ipc(code)), "{code} is a check failure");
        }
        for code in [
            msg::ERR_HOLDER_LOST,
            msg::ERR_RESTART_RUNNING,
            msg::ERR_HOLDER_UNAVAILABLE,
        ] {
            assert!(!is_check_failure(&ipc(code)), "{code} is no check failure");
        }
        assert!(
            !is_check_failure(&ClientError::NoService),
            "a missing Service is no check failure"
        );
    }
}
