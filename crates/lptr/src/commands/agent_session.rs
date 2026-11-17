//! Handlers for the `lptr agent session` commands.
//!
//! `agent session new` starts an Agent session in a directory of a Point
//! and attaches to it; with `-d` it prints the session name. `attach`
//! enters a session, `list` and `show` print the sessions, `send` and
//! `interrupt` write keys into a session, and `stop` ends one. The Point
//! comes from the positional value, `LPTR_POINT`, or the default Point.
//! With none of them the command runs on this Point.
//!
//! A name, a path, a branch, and a native session ID come from the
//! Target. Every human line holds the visible form of such a text. The
//! `--json` form carries the exact text.

use std::io::Read;
use std::path::Path;

use clap::Subcommand;
use lptr::i18n::Catalog;
use lptr::output::print_line;
use lptr::text::{COLUMN_GAP, pad_to, visible, visible_one_line, width_of};
use lptr::watch::{ListForm, ListWatch};
use lptr_ipc::{
    AgentSessionActionResult, AgentSessionEntry, AgentSessionListParams, AgentSessionListResult,
    AgentSessionNewParams, AgentSessionNewResult, AgentSessionParams, AgentSessionSendParams,
    AgentSessionSendResult, AgentSessionShowResult, AgentSessionStopResult,
    CMD_AGENT_SESSION_INTERRUPT, CMD_AGENT_SESSION_LIST, CMD_AGENT_SESSION_NEW,
    CMD_AGENT_SESSION_SEND, CMD_AGENT_SESSION_SHOW, CMD_AGENT_SESSION_STOP, ProcessEnd,
};

use crate::commands::agent::{Target, Usage, call, target};

/// The cell of a value that the Target does not know.
const NO_VALUE: &str = "-";

/// The most bytes of one prompt: the bound of the `agent` stream.
///
/// The bound stays under the message cap of the IPC socket.
pub const MAX_PROMPT_BYTES: usize = lptr_cap_agent::agent_msg::MAX_PROMPT_BYTES;

/// The first character of a selector that names a saved session by its
/// native session ID.
const NATIVE_PREFIX: char = '@';

/// The number of columns of the session table.
const SESSION_COLUMNS: usize = 9;

/// The catalog key of the line of a holder of another protocol range on
/// this Point. The table and the holder line of a watch print it.
const OWN_HOLDER_RESTART: &str = "msg-agent-holder-needs-restart-here";

/// The `agent session` actions.
#[derive(Subcommand)]
pub enum AgentSessionAction {
    /// Start an Agent session on a Point.
    ///
    /// Without `-d`, the command attaches and needs a terminal.
    ///
    /// Example: `lptr agent session new <point> --agent codex-work --cwd /src -d`.
    #[command(
        override_usage = "lptr agent session new [<point>] --agent <agent> --cwd <path> [--branch <branch>] [--name <name>] [-d | --detached] [--network <name>]"
    )]
    New {
        /// The Point (prefix or full Device ID). Omit it to use the
        /// default Point or this Point.
        #[arg(value_name = "point", num_args = 0..=1)]
        point: Vec<String>,
        /// The Agent ID.
        #[arg(long, value_name = "agent")]
        agent: String,
        /// The absolute session directory on the Point.
        #[arg(long, value_name = "path")]
        cwd: String,
        /// The existing branch to check out before the start.
        #[arg(long, value_name = "branch")]
        branch: Option<String>,
        /// The session name.
        #[arg(long, value_name = "name", value_parser = crate::commands::terminal::parse_session_name)]
        name: Option<String>,
        /// Start the session and return at once, without an attach.
        #[arg(short = 'd', long = "detached")]
        detached: bool,
        /// Open the Session over this network only.
        #[arg(long, value_name = "name")]
        network: Option<String>,
    },
    /// Attach to an Agent session of a Point.
    ///
    /// Example: `lptr agent session attach <point> task-1`.
    #[command(
        override_usage = "lptr agent session attach [<point>] <session> [--agent <agent>] [--detach-keys <keys>] [--network <name>]"
    )]
    Attach {
        /// `[<point>] <session>`, split by the count of the values.
        #[arg(
            value_names = ["point", "session"],
            num_args = 1..=2,
            required = true,
            hide = true
        )]
        args: Vec<String>,
        /// The Agent of a session of the form `@<native-id>`.
        #[arg(long, value_name = "agent")]
        agent: Option<String>,
        /// The detach key sequence in the docker format, or `none`.
        #[arg(long, value_parser = crate::commands::terminal::parse_detach_keys)]
        detach_keys: Option<String>,
        /// Read the session as data: one JSON line per event, and no keys.
        #[arg(long, hide = true)]
        control: bool,
        /// Open the Session over this network only.
        #[arg(long, value_name = "name")]
        network: Option<String>,
    },
    /// List the Agent sessions of a Point.
    ///
    /// Example: `lptr agent session list <point> --json`.
    #[command(
        override_usage = "lptr agent session list [<point>] [--agent <agent>] [--all] [--watch] [--json] [--network <name>]"
    )]
    List {
        /// The Point (prefix or full Device ID). Omit it to use the
        /// default Point or this Point.
        #[arg(value_name = "point", num_args = 0..=1)]
        point: Vec<String>,
        /// Keep the sessions of this Agent alone.
        #[arg(long, value_name = "agent")]
        agent: Option<String>,
        /// Add the saved sessions of the agent stores on the Point.
        #[arg(long)]
        all: bool,
        /// Print the state, then each change, until the command stops.
        /// The watch follows this Point only.
        #[arg(long)]
        watch: bool,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
        /// Open the Session over this network only.
        #[arg(long, value_name = "name")]
        network: Option<String>,
    },
    /// Show one Agent session of a Point.
    ///
    /// Example: `lptr agent session show <point> task-1 --json`.
    #[command(
        override_usage = "lptr agent session show [<point>] <session> [--json] [--network <name>]"
    )]
    Show {
        /// `[<point>] <session>`, split by the count of the values.
        #[arg(
            value_names = ["point", "session"],
            num_args = 1..=2,
            required = true,
            hide = true
        )]
        args: Vec<String>,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
        /// Open the Session over this network only.
        #[arg(long, value_name = "name")]
        network: Option<String>,
    },
    /// Write a prompt into an Agent session, then send Enter.
    ///
    /// Example: `lptr agent session send <point> task-1 "run the tests"`.
    #[command(
        override_usage = "lptr agent session send [<point>] <session> [<prompt> | --stdin] [--network <name>]"
    )]
    Send {
        /// `[<point>] <session> [<prompt>]`, split by the count of the
        /// values and `--stdin`. A prompt that starts with a hyphen comes
        /// after `--`, so a flag after the values stays a flag.
        #[arg(
            value_names = ["point", "session", "prompt"],
            num_args = 1..=3,
            required = true,
            hide = true
        )]
        args: Vec<String>,
        /// Read the whole prompt from the standard input.
        #[arg(long)]
        stdin: bool,
        /// Open the Session over this network only.
        #[arg(long, value_name = "name")]
        network: Option<String>,
    },
    /// Send the interrupt key of the Agent type to a session.
    ///
    /// Example: `lptr agent session interrupt <point> task-1`.
    #[command(
        override_usage = "lptr agent session interrupt [<point>] <session> [--network <name>]"
    )]
    Interrupt {
        /// `[<point>] <session>`, split by the count of the values.
        #[arg(
            value_names = ["point", "session"],
            num_args = 1..=2,
            required = true,
            hide = true
        )]
        args: Vec<String>,
        /// Open the Session over this network only.
        #[arg(long, value_name = "name")]
        network: Option<String>,
    },
    /// Stop an Agent session of a Point.
    ///
    /// Example: `lptr agent session stop <point> task-1`.
    #[command(override_usage = "lptr agent session stop [<point>] <session> [--network <name>]")]
    Stop {
        /// `[<point>] <session>`, split by the count of the values.
        #[arg(
            value_names = ["point", "session"],
            num_args = 1..=2,
            required = true,
            hide = true
        )]
        args: Vec<String>,
        /// Open the Session over this network only.
        #[arg(long, value_name = "name")]
        network: Option<String>,
    },
}

/// The values of one Agent session start, after the checks of the
/// command line.
pub(crate) struct NewSession {
    /// The Agent ID.
    pub agent: String,
    /// The absolute session directory on the Point.
    pub cwd: String,
    /// The existing branch to check out before the start.
    pub branch: Option<String>,
    /// The session name.
    pub name: Option<String>,
    /// Return at once, without an attach.
    pub detached: bool,
    /// The network of the Session.
    pub network: Option<String>,
}

/// Start one Agent session on a Point and return the exit code.
///
/// Without `detached` the command attaches. With it the command prints
/// the session name. `file agent` comes here with the absolute path of
/// its folder.
pub(crate) fn start(cat: &Catalog, data_dir: &Path, target: &Target, new: NewSession) -> i32 {
    let NewSession {
        agent,
        cwd,
        branch,
        name,
        detached,
        network,
    } = new;
    if !detached {
        let attach = lptr::attach::Target::AgentNew {
            agent,
            cwd,
            branch,
            name,
        };
        return run_attach(cat, data_dir, target, network, attach, None, false);
    }
    let params = AgentSessionNewParams {
        point: target.value(),
        agent,
        cwd,
        branch,
        name,
        cols: crate::commands::terminal::DEFAULT_COLS,
        rows: crate::commands::terminal::DEFAULT_ROWS,
        attach: false,
        network,
    };
    call(
        cat,
        data_dir,
        target,
        CMD_AGENT_SESSION_NEW,
        &params,
        |started: AgentSessionNewResult| {
            print_line(cat.get1(
                "msg-agent-session-started",
                "name",
                &visible_one_line(&started.name),
            ));
        },
    )
}

/// Run one `agent session` action and return the exit code.
pub fn run(cat: &Catalog, data_dir: &Path, action: AgentSessionAction, usage: Usage) -> i32 {
    match action {
        AgentSessionAction::New {
            point,
            agent,
            cwd,
            branch,
            name,
            detached,
            network,
        } => {
            if !Path::new(&cwd).is_absolute() {
                usage(
                    "session new",
                    cat.get1(
                        "usage-agent-session-cwd-absolute",
                        "path",
                        &visible_one_line(&cwd),
                    ),
                );
            }
            check_agent_id(cat, &agent, "session new", usage);
            let (point, _) = lptr::defaults::split_point(point, 0);
            let target = match target(cat, point) {
                Ok(target) => target,
                Err(code) => return code,
            };
            let new = NewSession {
                agent,
                cwd,
                branch,
                name,
                detached,
                network,
            };
            start(cat, data_dir, &target, new)
        }
        AgentSessionAction::Attach {
            args,
            agent,
            detach_keys,
            control,
            network,
        } => {
            let (point, session) = point_and_session(args, "session attach", usage, true);
            if session.starts_with(NATIVE_PREFIX) && agent.is_none() {
                usage(
                    "session attach",
                    cat.get("usage-agent-session-native-agent"),
                );
            }
            if let Some(agent) = &agent {
                check_agent_id(cat, agent, "session attach", usage);
            }
            let target = match target(cat, point) {
                Ok(target) => target,
                Err(code) => return code,
            };
            let attach = lptr::attach::Target::AgentExisting { session, agent };
            run_attach(
                cat,
                data_dir,
                &target,
                network,
                attach,
                detach_keys,
                control,
            )
        }
        AgentSessionAction::List {
            point,
            agent,
            all,
            watch,
            json,
            network,
        } => {
            if let Some(agent) = &agent {
                check_agent_id(cat, agent, "session list", usage);
            }
            // The watch follows the records and the holder of this Point
            // alone, and it reads no agent store. A Point, a network, and
            // the saved sessions are usage errors.
            if watch {
                if !point.is_empty() || network.is_some() {
                    usage("session list", cat.get("usage-agent-session-watch-point"));
                }
                if all {
                    usage("session list", cat.get("usage-agent-session-watch-all"));
                }
                return run_watch(cat, data_dir, agent, json);
            }
            let (point, _) = lptr::defaults::split_point(point, 0);
            let target = match target(cat, point) {
                Ok(target) => target,
                Err(code) => return code,
            };
            let params = AgentSessionListParams {
                point: target.value(),
                agent,
                all,
                network,
            };
            call(
                cat,
                data_dir,
                &target,
                CMD_AGENT_SESSION_LIST,
                &params,
                |result: AgentSessionListResult| {
                    if json {
                        print_line(
                            serde_json::to_string_pretty(&list_json(&result)).unwrap_or_default(),
                        );
                    } else {
                        print!("{}", list_table(cat, &result));
                        // The JSON form carries the warnings in its
                        // document. The table form names each on the
                        // error output.
                        for line in warning_lines(cat, &result) {
                            lptr::output::eprint_line(line);
                        }
                    }
                },
            )
        }
        AgentSessionAction::Show {
            args,
            json,
            network,
        } => {
            let (point, session) = point_and_session(args, "session show", usage, false);
            let target = match target(cat, point) {
                Ok(target) => target,
                Err(code) => return code,
            };
            let params = AgentSessionParams {
                point: target.value(),
                session,
                network,
            };
            call(
                cat,
                data_dir,
                &target,
                CMD_AGENT_SESSION_SHOW,
                &params,
                |shown: AgentSessionShowResult| {
                    if json {
                        print_line(show_json(&shown));
                    } else {
                        for line in show_lines(cat, &shown, now_millis()) {
                            print_line(line);
                        }
                    }
                },
            )
        }
        AgentSessionAction::Send {
            args,
            stdin,
            network,
        } => {
            let (point, session, prompt) = send_args(cat, args, stdin, usage);
            let data = match prompt {
                Some(prompt) => prompt.into_bytes(),
                None => read_stdin(cat, usage),
            };
            if data.len() > MAX_PROMPT_BYTES {
                usage(
                    "session send",
                    cat.get1(
                        "usage-agent-session-prompt-too-large",
                        "bytes",
                        &data.len().to_string(),
                    ),
                );
            }
            let target = match target(cat, point) {
                Ok(target) => target,
                Err(code) => return code,
            };
            let params = AgentSessionSendParams {
                point: target.value(),
                session,
                data,
                paste: stdin,
                network,
            };
            call(
                cat,
                data_dir,
                &target,
                CMD_AGENT_SESSION_SEND,
                &params,
                |sent: AgentSessionSendResult| {
                    // The number selects the plural form of the line.
                    print_line(cat.getn1(
                        "msg-agent-session-sent",
                        "bytes",
                        i64::try_from(sent.bytes).unwrap_or(i64::MAX),
                    ));
                },
            )
        }
        AgentSessionAction::Interrupt { args, network } => {
            let (point, session) = point_and_session(args, "session interrupt", usage, false);
            let target = match target(cat, point) {
                Ok(target) => target,
                Err(code) => return code,
            };
            let params = AgentSessionParams {
                point: target.value(),
                session,
                network,
            };
            call(
                cat,
                data_dir,
                &target,
                CMD_AGENT_SESSION_INTERRUPT,
                &params,
                |_: AgentSessionActionResult| {
                    print_line(cat.get("msg-agent-session-interrupted"));
                },
            )
        }
        AgentSessionAction::Stop { args, network } => {
            let (point, session) = point_and_session(args, "session stop", usage, false);
            let target = match target(cat, point) {
                Ok(target) => target,
                Err(code) => return code,
            };
            let params = AgentSessionParams {
                point: target.value(),
                session,
                network,
            };
            call(
                cat,
                data_dir,
                &target,
                CMD_AGENT_SESSION_STOP,
                &params,
                |stopped: AgentSessionStopResult| {
                    print_line(stopped_line(cat, stopped.end));
                },
            )
        }
    }
}

/// Check an Agent ID of the command line: a usage error, code 2.
pub(crate) fn check_agent_id(cat: &Catalog, agent: &str, action: &str, usage: Usage) {
    if lptr_cap_agent::model::check_id(agent).is_err() {
        usage(
            action,
            cat.get1("usage-agent-id", "id", &visible_one_line(agent)),
        );
    }
}

/// Split `[<point>] <session>` and check the selector.
///
/// `native` lets a selector of the form `@<native-id>` pass.
fn point_and_session(
    args: Vec<String>,
    action: &str,
    usage: Usage,
    native: bool,
) -> (Option<String>, String) {
    let (point, rest) = lptr::defaults::split_point(args, 1);
    let session = rest.into_iter().next().unwrap_or_default();
    if let Err(error) = check_selector(&session, native) {
        usage(action, error);
    }
    (point, session)
}

/// Check one session selector of the command line.
///
/// A name and `$` with an ID follow the rules of a terminal session.
/// With `native`, `@` and a native session ID pass too.
fn check_selector(session: &str, native: bool) -> Result<(), String> {
    if native && let Some(id) = session.strip_prefix(NATIVE_PREFIX) {
        if id.is_empty() || id.chars().any(char::is_control) {
            return Err(format!("invalid session {session:?}"));
        }
        return Ok(());
    }
    lptr_cap_terminal::session_msg::check_session_selector(session)
        .map_err(|error| error.to_string())
}

/// Split the values of `send`: `[<point>] <session> [<prompt>]`.
///
/// With `--stdin` the values are `[<point>] <session>`. Without it the
/// last value is the prompt. A prompt with `--stdin`, and no prompt at
/// all, are usage errors.
fn send_args(
    cat: &Catalog,
    args: Vec<String>,
    stdin: bool,
    usage: Usage,
) -> (Option<String>, String, Option<String>) {
    let mut args = args;
    let prompt = if stdin {
        if args.len() == 3 {
            usage("session send", cat.get("usage-agent-session-prompt-both"));
        }
        None
    } else {
        if args.len() < 2 {
            usage("session send", cat.get("usage-agent-session-prompt-none"));
        }
        args.pop()
    };
    let (point, session) = point_and_session(args, "session send", usage, false);
    (point, session, prompt)
}

/// Read the whole standard input as the prompt.
///
/// A read past the prompt bound stops at one byte over it. The bound
/// check thus needs no read of the rest.
fn read_stdin(cat: &Catalog, usage: Usage) -> Vec<u8> {
    let mut data = Vec::new();
    let limit = u64::try_from(MAX_PROMPT_BYTES + 1).unwrap_or(u64::MAX);
    if let Err(error) = std::io::stdin().take(limit).read_to_end(&mut data) {
        usage("session send", error.to_string());
    }
    if data.len() > MAX_PROMPT_BYTES {
        usage(
            "session send",
            cat.get1(
                "usage-agent-session-prompt-too-large",
                "bytes",
                &format!("{}+", MAX_PROMPT_BYTES),
            ),
        );
    }
    data
}

/// Run one attach of an Agent session and return its exit code.
fn run_attach(
    cat: &Catalog,
    data_dir: &Path,
    target: &Target,
    network: Option<String>,
    attach: lptr::attach::Target,
    detach_keys: Option<String>,
    control: bool,
) -> i32 {
    let point = match target {
        Target::Own => None,
        Target::Point(point) => Some(point),
    };
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!(
                "{}: {}",
                cat.error_prefix(),
                cat.render_client_error(&lptr::client::ClientError::Io(error))
            );
            return lptr_ipc::EXIT_CODE_ERROR;
        }
    };
    if control {
        return runtime.block_on(lptr::attach::control::run(
            cat, data_dir, point, network, attach,
        ));
    }
    runtime.block_on(lptr::attach::run(
        cat,
        data_dir,
        point,
        network,
        attach,
        detach_keys,
    ))
}

/// Run the watch of the Agent sessions of this Point and return its
/// exit code.
///
/// The watch prints the state and then each change, until the command
/// stops. `agent` keeps the rows of one Agent.
fn run_watch(cat: &Catalog, data_dir: &Path, agent: Option<String>, json: bool) -> i32 {
    let params = AgentSessionListParams {
        point: None,
        agent,
        all: false,
        network: None,
    };
    let params = match lptr_ipc::encode_body(&params) {
        Ok(params) => params,
        Err(error) => {
            eprintln!("{}: {error}", cat.error_prefix());
            return lptr_ipc::EXIT_CODE_ERROR;
        }
    };
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!(
                "{}: {}",
                cat.error_prefix(),
                cat.render_client_error(&lptr::client::ClientError::Io(error))
            );
            return lptr_ipc::EXIT_CODE_ERROR;
        }
    };
    runtime.block_on(lptr::watch::run(
        cat,
        data_dir,
        CMD_AGENT_SESSION_LIST,
        params,
        json,
        &mut ListWatch::new(session_list_form()),
    ))
}

/// The time now, in milliseconds since the Unix epoch.
fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// The visible form of an optional text, or `-`.
fn cell(value: Option<&str>) -> String {
    value.map_or_else(|| NO_VALUE.to_string(), visible_one_line)
}

/// The word of one session state.
fn state_word(cat: &Catalog, state: &str) -> String {
    match state {
        "running" => cat.process_state_word("running"),
        "ended" => cat.get("state-ended"),
        "saved" => cat.get("state-saved"),
        other => visible_one_line(other),
    }
}

/// Build the table of `agent session list`.
///
/// The columns are NAME, ID, AGENT, DIRECTORY, BRANCH, CREATED, ATTACHED,
/// STATE, and NATIVE. A holder of another protocol range gives its
/// catalog line, which names Agent sessions. Without a row the table
/// holds the catalog line alone.
pub fn list_table(cat: &Catalog, result: &AgentSessionListResult) -> String {
    table_with(
        cat,
        result,
        "msg-agent-holder-needs-restart",
        "msg-agent-session-list-empty",
    )
}

/// Build the table of the Agent sessions of this Point, for a watch.
///
/// A watch follows this Point alone, so its lines name this Point and not
/// the target Point.
fn own_list_table(cat: &Catalog, result: &AgentSessionListResult) -> String {
    table_with(
        cat,
        result,
        OWN_HOLDER_RESTART,
        "msg-agent-session-list-empty-here",
    )
}

/// The headers of the columns of the session table.
fn session_headers(cat: &Catalog) -> [String; SESSION_COLUMNS] {
    [
        cat.get("header-peer-name"),
        cat.get("header-id"),
        cat.get("header-agent"),
        cat.get("header-directory"),
        cat.get("header-branch"),
        cat.get("header-created"),
        cat.get("header-attached"),
        cat.get("header-state"),
        cat.get("header-native"),
    ]
}

/// Build the table of the Agent sessions with the catalog keys of the
/// holder line and of the empty line.
fn table_with(
    cat: &Catalog,
    result: &AgentSessionListResult,
    restart: &str,
    empty: &str,
) -> String {
    let mut table = String::new();
    if result.holder == "needs_restart" {
        table.push_str(&cat.get(restart));
        table.push('\n');
    }
    if result.sessions.is_empty() && result.saved.is_empty() {
        if result.holder != "needs_restart" {
            table.push_str(&cat.get(empty));
            table.push('\n');
        }
        return table;
    }
    let header = session_headers(cat);
    let mut rows: Vec<[String; SESSION_COLUMNS]> = result
        .sessions
        .iter()
        .map(|session| session_cells(cat, session))
        .collect();
    rows.extend(result.saved.iter().map(|saved| {
        [
            NO_VALUE.to_string(),
            NO_VALUE.to_string(),
            visible_one_line(&saved.agent),
            cell(saved.directory.as_deref()),
            NO_VALUE.to_string(),
            saved.created.map_or_else(
                || NO_VALUE.to_string(),
                |created| lptr_daemon::format_unix_time(created / 1000),
            ),
            NO_VALUE.to_string(),
            cat.get("state-saved"),
            visible_one_line(&saved.native_id),
        ]
    }));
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

/// The warning lines of `agent session list --all`.
///
/// Each store that did not read gives one line. The line names the Agent
/// ID, and the path or the command. An Agent with more saved sessions
/// than the list shows gives one line with the count that is left out.
pub fn warning_lines(cat: &Catalog, result: &AgentSessionListResult) -> Vec<String> {
    result
        .warnings
        .iter()
        .map(|warning| {
            let agent = visible_one_line(&warning.agent);
            let left_out = (warning.code == lptr_ipc::WARN_SAVED_LEFT_OUT)
                .then(|| warning.detail.parse::<i64>().ok())
                .flatten();
            match left_out {
                Some(count) => {
                    cat.get_count1("msg-agent-saved-left-out", "count", count, "agent", &agent)
                }
                None => cat.get2(
                    "msg-agent-store-warning",
                    "agent",
                    &agent,
                    "detail",
                    &visible_one_line(&warning.detail),
                ),
            }
        })
        .collect()
}

/// The cells of one row of the session table.
fn session_cells(cat: &Catalog, session: &AgentSessionEntry) -> [String; SESSION_COLUMNS] {
    [
        visible_one_line(&session.name),
        visible_one_line(&session.id),
        visible_one_line(&session.agent),
        visible_one_line(&session.directory),
        cell(session.branch.as_deref()),
        lptr_daemon::format_unix_time(session.created / 1000),
        session.attached.to_string(),
        state_word(cat, &session.state),
        cell(session.native_id.as_deref()),
    ]
}

/// The JSON document of `agent session list --json`.
///
/// The keys are those of the IPC result, and each text is the exact text
/// of the Target.
pub fn list_json(result: &AgentSessionListResult) -> serde_json::Value {
    serde_json::json!({
        "holder": result.holder,
        "sessions": result.sessions,
        "saved": result.saved,
        "warnings": result.warnings,
    })
}

/// Set the `holder` field of a session list and name its line.
///
/// The list has no other field outside its rows.
fn session_list_field(
    cat: &Catalog,
    result: &mut AgentSessionListResult,
    field: &str,
    value: &[u8],
) -> Result<Option<String>, lptr::client::ClientError> {
    if field != "holder" {
        return Ok(None);
    }
    result.holder = lptr::watch::decode(value)?;
    Ok(Some(crate::commands::terminal::holder_line(
        cat,
        &result.holder,
        OWN_HOLDER_RESTART,
    )))
}

/// The parts of `agent session list` that its watch needs.
///
/// The key of a row is its LoopTier ID. The cells are those of the table,
/// and the JSON row is the row of `agent session list --json`. The
/// `holder` field gives its own line.
pub fn session_list_form() -> ListForm<AgentSessionListResult, AgentSessionEntry> {
    ListForm {
        rows: |result| &mut result.sessions,
        key: |session| session.id.clone(),
        json: list_json,
        row_json: |session| serde_json::to_value(session).unwrap_or_default(),
        table: own_list_table,
        headers: |cat| session_headers(cat).to_vec(),
        cells: |cat, session| session_cells(cat, session).to_vec(),
        field: session_list_field,
    }
}

/// The text of a duration in whole seconds: `1h 2m 3s`, `2m 3s`, or `3s`.
fn duration_text(millis: u64) -> String {
    let seconds = millis / 1000;
    let (hours, minutes, seconds) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    match (hours, minutes) {
        (0, 0) => format!("{seconds}s"),
        (0, _) => format!("{minutes}m {seconds}s"),
        _ => format!("{hours}h {minutes}m {seconds}s"),
    }
}

/// Build the lines of `agent session show`.
///
/// The record fields come first: the name, the LoopTier ID, the Agent,
/// and the type. The directory, the branch, the creator, and the
/// creation time follow. The process fields follow: the duration, the state, the holder
/// session ID, the PID, and the native ID. One line per attached client
/// ends the output. `now` is the time of the show, in milliseconds.
pub fn show_lines(cat: &Catalog, shown: &AgentSessionShowResult, now: u64) -> Vec<String> {
    let session = &shown.session;
    let field = |key: &str, value: String| format!("{}:  {value}", cat.get(key));
    let gap = " ".repeat(COLUMN_GAP);
    let agent = if session.agent_name.is_empty() {
        visible_one_line(&session.agent)
    } else {
        format!(
            "{}{gap}{}",
            visible_one_line(&session.agent),
            visible_one_line(&session.agent_name)
        )
    };
    let creator = if session.creator_name.is_empty() {
        visible_one_line(&session.creator_short_id)
    } else {
        format!(
            "{}{gap}{}",
            visible_one_line(&session.creator_short_id),
            visible_one_line(&session.creator_name)
        )
    };
    let duration = match (session.state.as_str(), session.started) {
        ("running", Some(started)) => duration_text(now.saturating_sub(started)),
        _ => NO_VALUE.to_string(),
    };
    let mut lines = vec![
        field("label-name", visible(&session.name)),
        field("label-session-id", visible(&session.id)),
        field("label-agent", agent),
        field("label-type", visible_one_line(&session.agent_type)),
        field("label-directory", visible(&session.directory)),
        field("label-branch", cell(session.branch.as_deref())),
        field("label-creator", creator),
        field(
            "label-created",
            lptr_daemon::format_unix_time(session.created / 1000),
        ),
        field("label-duration", duration),
        field("label-state", state_word(cat, &session.state)),
        field("label-holder-session", cell(session.session.as_deref())),
        field(
            "label-pid",
            session
                .pid
                .map_or_else(|| NO_VALUE.to_string(), |pid| pid.to_string()),
        ),
        field("label-native-id", cell(session.native_id.as_deref())),
    ];
    for client in &shown.clients {
        let kind = match client.kind.as_str() {
            "interactive" => cat.get("kind-interactive"),
            "control" => cat.get("kind-control"),
            other => visible_one_line(other),
        };
        let controller = if client.name.is_empty() {
            visible_one_line(&client.short_id)
        } else {
            format!(
                "{}{gap}{}",
                visible_one_line(&client.short_id),
                visible_one_line(&client.name)
            )
        };
        lines.push(field(
            "label-client",
            format!(
                "{controller}{gap}{}{gap}{kind}",
                lptr_daemon::format_unix_time(client.attached / 1000)
            ),
        ));
    }
    lines
}

/// The JSON object of `agent session show --json`: the keys of a list
/// row and the key `clients`.
pub fn show_json(shown: &AgentSessionShowResult) -> String {
    let mut json = serde_json::to_value(&shown.session).unwrap_or_default();
    if let Some(object) = json.as_object_mut() {
        object.insert(
            "clients".to_string(),
            serde_json::to_value(&shown.clients).unwrap_or_default(),
        );
    }
    serde_json::to_string_pretty(&json).unwrap_or_default()
}

/// The line of a stopped session: one of the three results, or the line
/// of an ended record.
fn stopped_line(cat: &Catalog, end: Option<ProcessEnd>) -> String {
    match end {
        Some(ProcessEnd::Signal { number }) => cat.getn1(
            "msg-agent-session-stopped-signal",
            "signal",
            i64::from(number),
        ),
        Some(ProcessEnd::Exited { code }) => {
            cat.getn1("msg-agent-session-stopped-code", "code", i64::from(code))
        }
        // A process ID is a name, not a quantity. It stays one text.
        Some(ProcessEnd::StillRunning { pid }) => {
            cat.get1("msg-agent-session-stopped-running", "pid", &pid.to_string())
        }
        None => cat.get("msg-agent-session-stopped-ended"),
    }
}

/// Localize the help of the `agent session` group and its actions.
pub fn localize_help(group: clap::Command, cat: &Catalog) -> clap::Command {
    let group = group
        .about(cat.get("msg-agent-session-help"))
        .long_about(format!(
            "{}\n\n{}",
            cat.get("msg-agent-session-help"),
            cat.service_help_example(
                "`lptr agent session new <point> --agent codex-work --cwd /src -d`"
            )
        ));
    group.mut_subcommands(|action| {
        let (about, example) = match action.get_name() {
            "new" => (
                "msg-agent-session-new-help",
                "`lptr agent session new <point> --agent codex-work --cwd /src -d`",
            ),
            "attach" => (
                "msg-agent-session-attach-help",
                "`lptr agent session attach <point> task-1`",
            ),
            "list" => (
                "msg-agent-session-list-help",
                "`lptr agent session list <point> --json`",
            ),
            "show" => (
                "msg-agent-session-show-help",
                "`lptr agent session show <point> task-1 --json`",
            ),
            "send" => (
                "msg-agent-session-send-help",
                "`lptr agent session send <point> task-1 \"run the tests\"`",
            ),
            "interrupt" => (
                "msg-agent-session-interrupt-help",
                "`lptr agent session interrupt <point> task-1`",
            ),
            "stop" => (
                "msg-agent-session-stop-help",
                "`lptr agent session stop <point> task-1`",
            ),
            _ => return action,
        };
        let name = action.get_name().to_string();
        let about = cat.get(about);
        // The session and the prompt are hidden values, so no option
        // line shows their help. The long help names their rules.
        let mut long = about.clone();
        let rules: &[&str] = match name.as_str() {
            "attach" => &["msg-agent-session-attach-selector-help"],
            "send" => &[
                "msg-agent-session-selector-help",
                "msg-agent-session-prompt-help",
            ],
            "show" | "interrupt" | "stop" => &["msg-agent-session-selector-help"],
            _ => &[],
        };
        for key in rules {
            long.push_str("\n\n");
            long.push_str(&cat.get(key));
        }
        long.push_str("\n\n");
        long.push_str(&cat.service_help_example(example));
        action.about(about).long_about(long).mut_args(|arg| {
            let key = match (arg.get_id().as_str(), name.as_str()) {
                ("point", _) => "msg-agent-point-help",
                ("agent", "list") => "msg-agent-session-list-agent-help",
                ("agent", _) => "msg-agent-session-agent-help",
                ("cwd", _) => "msg-agent-session-cwd-help",
                ("branch", _) => "msg-agent-session-branch-help",
                ("name", _) => "msg-agent-session-name-help",
                ("detached", _) => "msg-agent-session-detached-help",
                ("all", _) => "msg-agent-session-all-help",
                ("watch", _) => "msg-terminal-list-watch-help",
                ("detach_keys", _) => "msg-agent-session-detach-keys-help",
                ("stdin", _) => "msg-agent-session-stdin-help",
                ("json", _) => "msg-agent-json-help",
                ("network", _) => "msg-agent-network-help",
                _ => return arg,
            };
            arg.help(cat.get(key))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A selector of the command line: a name, or `$` and an ID. `@` with
    /// a native ID passes where the command takes it. Elsewhere `@` starts
    /// a plain name.
    #[test]
    fn the_selector_rules() {
        assert!(check_selector("task-1", false).is_ok());
        assert!(check_selector("$0a1b2c3d", false).is_ok());
        assert!(check_selector("@019a", true).is_ok());
        // Without the native form, `@019a` is a plain session name.
        assert!(check_selector("@019a", false).is_ok());
        assert!(check_selector("@", true).is_err());
        assert!(check_selector("a:b", false).is_err());
    }

    /// A warning of saved sessions that are left out prints its count
    /// line, with the singular form for one session. A store that did not
    /// read prints the store line with its detail.
    ///
    /// Falsification: print every warning with the store line. The count
    /// lines then read "did not read", and the test goes RED.
    #[test]
    fn the_warning_lines() {
        let cat = Catalog::english();
        let warning = |code: &str, detail: &str| lptr_ipc::StoreWarning {
            agent: "codex-work".to_string(),
            code: code.to_string(),
            detail: detail.to_string(),
        };
        let result = AgentSessionListResult {
            holder: "running".to_string(),
            sessions: Vec::new(),
            saved: Vec::new(),
            warnings: vec![
                warning("saved_left_out", "1"),
                warning("saved_left_out", "37"),
                warning("store_unreadable", "/home/u/.codex/sessions"),
            ],
        };
        let lines = warning_lines(&cat, &result);
        assert_eq!(lines.len(), 3);
        assert!(
            lines[0]
                .starts_with("the list leaves out 1 older saved session of the Agent codex-work;"),
            "{}",
            lines[0]
        );
        assert!(
            lines[1].starts_with(
                "the list leaves out 37 older saved sessions of the Agent codex-work;"
            ),
            "{}",
            lines[1]
        );
        assert!(lines[1].ends_with("--agent codex-work"), "{}", lines[1]);
        assert_eq!(
            lines[2],
            "the saved sessions of the Agent codex-work did not read: /home/u/.codex/sessions"
        );
    }

    /// The holder lines of a list of Agent sessions name Agent sessions.
    ///
    /// A holder of another protocol range gives one line. The list of a
    /// target Point names the target point. The table of a watch and the
    /// holder line of a watch name this Point. Each line names the
    /// restart of the holder and Agent sessions, and no terminal session.
    /// A holder that runs and an absent holder keep their own lines.
    ///
    /// Falsification: let `session_list_field` pass the key of the
    /// terminal list to `holder_line`. The holder line of a watch then
    /// names terminal sessions, and the test goes RED.
    #[test]
    fn the_holder_lines_name_agent_sessions() {
        let cat = Catalog::english();
        let mut result = AgentSessionListResult {
            holder: "needs_restart".to_string(),
            sessions: Vec::new(),
            saved: Vec::new(),
            warnings: Vec::new(),
        };
        let target = "the session holder of the target point runs another version. \
                      To use Agent sessions, run: lptr holder restart <point>";
        let here = "the session holder of this point runs another version. \
                    To use Agent sessions, run: lptr holder restart";
        assert_eq!(list_table(&cat, &result), format!("{target}\n"));
        assert_eq!(own_list_table(&cat, &result), format!("{here}\n"));

        let field = |result: &mut AgentSessionListResult, holder: &str| {
            let value = lptr_ipc::encode_body(&holder).expect("the value encodes");
            session_list_field(&cat, result, "holder", &value)
                .expect("the value decodes")
                .expect("the holder field has a line")
        };
        result.holder = "running".to_string();
        assert_eq!(field(&mut result, "needs_restart"), here);
        assert_eq!(result.holder, "needs_restart");
        assert_eq!(
            field(&mut result, "running"),
            "the session holder of this point runs"
        );
        assert_eq!(
            field(&mut result, "absent"),
            "no session holder runs on this point"
        );
    }

    /// The duration reads in hours, minutes, and seconds.
    #[test]
    fn the_duration_text() {
        assert_eq!(duration_text(3_500), "3s");
        assert_eq!(duration_text(125_000), "2m 5s");
        assert_eq!(duration_text(3_725_000), "1h 2m 5s");
    }
}
