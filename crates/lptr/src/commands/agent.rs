//! Handlers for the `lptr agent` commands.
//!
//! `agent list` and `agent show` read the Agent registry of a Point with
//! the availability of each Agent. `agent add`, `agent set`, and `agent
//! remove` change it. Each command checks its values before the IPC
//! call: a value outside a rule is a usage error, code 2. The Point
//! comes from the positional value, `LPTR_POINT`, or the default Point.
//! With none of them the command runs on this Point.
//!
//! A display name, an argument, a path, and a version come from a remote
//! party or from the user. Every human line holds the visible form of
//! such a text. The `--json` form carries the exact text. No human line
//! prints an environment value.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use clap::{Args, Subcommand};
use lptr::client::{self, ClientError};
use lptr::defaults::{self, DefaultsError, ResolvedPoint};
use lptr::i18n::Catalog;
use lptr::output::print_line;
use lptr_cap_agent::model::{self, AgentType, FieldKind};
use lptr_ipc::{
    AgentAddParams, AgentAddResult, AgentListParams, AgentListResult, AgentParams,
    AgentRemoveResult, AgentSetParams, AgentSetResult, AgentShowResult, Availability,
    CMD_AGENT_ADD, CMD_AGENT_LIST, CMD_AGENT_REMOVE, CMD_AGENT_SET, CMD_AGENT_SHOW,
};

use crate::commands::text::{COLUMN_GAP, pad_to, visible_one_line, width_of};

/// The cell of a value that the entry does not hold.
const NO_VALUE: &str = "-";

/// The `agent` actions.
#[derive(Subcommand)]
pub enum AgentAction {
    /// List the Agents of a Point.
    ///
    /// Example: `lptr agent list <point> --json`.
    #[command(override_usage = "lptr agent list [<point>] [--network <name>] [--json]")]
    List {
        /// The Point (prefix or full Device ID). Omit it to use the
        /// default Point or this Point.
        #[arg(value_name = "point", num_args = 0..=1)]
        point: Vec<String>,
        /// Open the Session over this network only.
        #[arg(long, value_name = "name")]
        network: Option<String>,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show one Agent of a Point.
    ///
    /// Example: `lptr agent show <point> codex-work`.
    #[command(override_usage = "lptr agent show [<point>] <id> [--network <name>] [--json]")]
    Show {
        /// `[<point>] <id>`, split by the count of the values.
        #[arg(
            value_names = ["point", "id"],
            num_args = 1..=2,
            required = true,
            hide = true
        )]
        args: Vec<String>,
        /// Open the Session over this network only.
        #[arg(long, value_name = "name")]
        network: Option<String>,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Add an Agent to a Point.
    ///
    /// Example: `lptr agent add codex-work --type codex --name "Codex (work)"
    /// --profile work`.
    #[command(
        override_usage = "lptr agent add [<point>] <id> --type <type> --name <display> [typed fields] [--exec <path>] [--arg <a>]... [--env K=V]... [--network <name>]"
    )]
    Add {
        /// `[<point>] <id>`, split by the count of the values.
        #[arg(
            value_names = ["point", "id"],
            num_args = 1..=2,
            required = true,
            hide = true
        )]
        args: Vec<String>,
        /// The Agent type.
        #[arg(long = "type", value_name = "type", value_parser = clap::builder::PossibleValuesParser::new(AgentType::WORDS))]
        agent_type: String,
        /// The display name.
        #[arg(long, value_name = "display")]
        name: String,
        #[command(flatten)]
        fields: AgentFields,
        #[command(flatten)]
        launch: LaunchArgs,
        /// Open the Session over this network only.
        #[arg(long, value_name = "name")]
        network: Option<String>,
    },
    /// Change the fields of one Agent of a Point.
    ///
    /// The ID and the type never change. An empty value clears an
    /// optional field.
    ///
    /// Example: `lptr agent set codex-work --profile home`.
    #[command(
        override_usage = "lptr agent set [<point>] <id> [--name <display>] [typed fields] [--exec <path>] [--arg <a>]... [--env K=V]... [--no-args] [--no-env] [--network <name>]"
    )]
    Set {
        /// `[<point>] <id>`, split by the count of the values.
        #[arg(
            value_names = ["point", "id"],
            num_args = 1..=2,
            required = true,
            hide = true
        )]
        args: Vec<String>,
        /// The new display name.
        #[arg(long, value_name = "display")]
        name: Option<String>,
        #[command(flatten)]
        fields: AgentFields,
        #[command(flatten)]
        launch: LaunchArgs,
        /// Remove every launch argument.
        #[arg(long, conflicts_with = "arg")]
        no_args: bool,
        /// Remove every environment variable.
        #[arg(long, conflicts_with = "env")]
        no_env: bool,
        /// Open the Session over this network only.
        #[arg(long, value_name = "name")]
        network: Option<String>,
    },
    /// The Agent sessions of a Point.
    ///
    /// Example: `lptr agent session new <point> --agent codex-work --cwd /src -d`.
    Session {
        #[command(subcommand)]
        action: crate::commands::agent_session::AgentSessionAction,
    },
    /// Remove an Agent from a Point.
    ///
    /// Example: `lptr agent remove codex-work`.
    #[command(override_usage = "lptr agent remove [<point>] <id> [--network <name>]")]
    Remove {
        /// `[<point>] <id>`, split by the count of the values.
        #[arg(
            value_names = ["point", "id"],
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

/// The typed fields of every Agent type.
///
/// One type takes its own fields only. The check of a command refuses a
/// field of another type.
#[derive(Args, Default)]
pub struct AgentFields {
    /// The Codex home folder.
    #[arg(long = "codex-home", value_name = "dir")]
    codex_home: Option<String>,
    /// The Codex profile.
    #[arg(long, value_name = "name")]
    profile: Option<String>,
    /// The Claude Code configuration folder.
    #[arg(long = "config-dir", value_name = "dir")]
    config_dir: Option<String>,
    /// The Claude Code permission mode.
    #[arg(long = "permission-mode", value_name = "mode")]
    permission_mode: Option<String>,
    /// The Pi agent folder.
    #[arg(long = "agent-dir", value_name = "dir")]
    agent_dir: Option<String>,
    /// The Pi session folder.
    #[arg(long = "session-dir", value_name = "dir")]
    session_dir: Option<String>,
    /// The Pi provider.
    #[arg(long, value_name = "name")]
    provider: Option<String>,
    /// The Pi model pattern.
    #[arg(long = "pi-model", value_name = "pattern")]
    pi_model: Option<String>,
    /// The Pi thinking level.
    #[arg(long, value_name = "level")]
    thinking: Option<String>,
    /// The OpenCode configuration file.
    #[arg(long = "config-file", value_name = "path")]
    config_file: Option<String>,
}

impl AgentFields {
    /// The fields that the command gave, by flag, in the order of the
    /// field table.
    fn given(&self) -> Vec<(&'static str, &str)> {
        [
            ("codex-home", &self.codex_home),
            ("profile", &self.profile),
            ("config-dir", &self.config_dir),
            ("permission-mode", &self.permission_mode),
            ("agent-dir", &self.agent_dir),
            ("session-dir", &self.session_dir),
            ("provider", &self.provider),
            ("pi-model", &self.pi_model),
            ("thinking", &self.thinking),
            ("config-file", &self.config_file),
        ]
        .into_iter()
        .filter_map(|(flag, value)| value.as_deref().map(|value| (flag, value)))
        .collect()
    }
}

/// The executable, the launch arguments, and the environment.
#[derive(Args, Default)]
pub struct LaunchArgs {
    /// The absolute path of the executable.
    #[arg(long, value_name = "path")]
    exec: Option<String>,
    /// One launch argument; repeat it for each argument.
    #[arg(long = "arg", value_name = "a", allow_hyphen_values = true)]
    arg: Vec<String>,
    /// One environment variable as K=V; repeat it for each variable.
    #[arg(long = "env", value_name = "K=V")]
    env: Vec<String>,
}

/// A usage error of one action: the clap format and code 2.
pub type Usage = fn(&str, String) -> !;

/// Run one `agent` action and return the exit code.
pub fn run(cat: &Catalog, data_dir: &Path, action: AgentAction, usage: Usage) -> i32 {
    match action {
        AgentAction::Session { action } => {
            crate::commands::agent_session::run(cat, data_dir, action, usage)
        }
        AgentAction::List {
            point,
            network,
            json,
        } => {
            let (point, _) = defaults::split_point(point, 0);
            let target = match target(cat, point) {
                Ok(target) => target,
                Err(code) => return code,
            };
            let params = AgentListParams {
                point: target.value(),
                network,
            };
            call(
                cat,
                data_dir,
                &target,
                CMD_AGENT_LIST,
                &params,
                |result: AgentListResult| {
                    if json {
                        print_line(list_json(&result));
                    } else {
                        print!("{}", list_table(cat, &result));
                    }
                },
            )
        }
        AgentAction::Show {
            args,
            network,
            json,
        } => {
            let (point, id) = point_and_id(args, "show", cat, usage);
            let target = match target(cat, point) {
                Ok(target) => target,
                Err(code) => return code,
            };
            let params = AgentParams {
                point: target.value(),
                network,
                agent: id,
            };
            call(
                cat,
                data_dir,
                &target,
                CMD_AGENT_SHOW,
                &params,
                |shown: AgentShowResult| {
                    if json {
                        print_line(show_json(&shown));
                    } else {
                        for line in show_lines(cat, &shown) {
                            print_line(line);
                        }
                    }
                },
            )
        }
        AgentAction::Add {
            args,
            agent_type,
            name,
            fields,
            launch,
            network,
        } => {
            let (point, id) = point_and_id(args, "add", cat, usage);
            let agent_type = AgentType::from_word(&agent_type);
            let typed = check_fields(cat, &agent_type, &fields, "add", usage);
            check_dependent_fields(cat, &agent_type, &typed, "add", usage);
            let exec = check_exec(cat, &agent_type, launch.exec, "add", usage);
            if agent_type == AgentType::Custom && exec.is_none() {
                usage("add", cat.get("usage-agent-custom-exec"));
            }
            let env = parse_env(cat, &launch.env, "add", usage);
            let entry = model::AgentEntry {
                id: id.clone(),
                agent_type: agent_type.clone(),
                name: name.clone(),
                exec: exec.clone(),
                fields: typed.clone(),
                args: launch.arg.clone(),
                env: env.clone(),
                // The Service writes the time of the add. The same width
                // here makes the two checks agree at the bound.
                created: now_unix(),
            };
            check_entry_size(cat, &entry, "add", usage);
            let target = match target(cat, point) {
                Ok(target) => target,
                Err(code) => return code,
            };
            let params = AgentAddParams {
                point: target.value(),
                network,
                id,
                agent_type: agent_type.as_word().to_string(),
                name,
                exec,
                fields: typed,
                args: launch.arg,
                env,
            };
            call(
                cat,
                data_dir,
                &target,
                CMD_AGENT_ADD,
                &params,
                |added: AgentAddResult| {
                    print_line(cat.agent_added(
                        &visible_one_line(&added.id),
                        &added.agent_type,
                        &added.availability.state,
                    ));
                },
            )
        }
        AgentAction::Set {
            args,
            name,
            fields,
            launch,
            no_args,
            no_env,
            network,
        } => {
            let (point, id) = point_and_id(args, "set", cat, usage);
            let nothing = name.is_none()
                && fields.given().is_empty()
                && launch.exec.is_none()
                && launch.arg.is_empty()
                && launch.env.is_empty()
                && !no_args
                && !no_env;
            if nothing {
                usage("set", cat.get("usage-agent-set-no-field"));
            }
            let env = parse_env(cat, &launch.env, "set", usage);
            let target = match target(cat, point) {
                Ok(target) => target,
                Err(code) => return code,
            };
            // The type of the entry decides its fields, so the command
            // reads the entry first.
            let read = AgentParams {
                point: target.value(),
                network: network.clone(),
                agent: id.clone(),
            };
            let shown: AgentShowResult = match fetch(cat, data_dir, &target, CMD_AGENT_SHOW, &read)
            {
                Ok(shown) => shown,
                Err(code) => return code,
            };
            let agent_type = AgentType::from_word(&shown.agent_type);
            let (typed, exec) = if agent_type.is_known() {
                let typed = check_fields(cat, &agent_type, &fields, "set", usage);
                let exec = match launch.exec {
                    Some(exec) if exec.is_empty() => {
                        if agent_type == AgentType::Custom {
                            usage("set", cat.get("usage-agent-custom-exec"));
                        }
                        Some(exec)
                    }
                    other => check_exec(cat, &agent_type, other, "set", usage),
                };
                (typed, exec)
            } else {
                // The Point refuses a change of an unknown type itself.
                let table = model::all_fields();
                let typed = fields
                    .given()
                    .into_iter()
                    .filter_map(|(flag, value)| {
                        let spec = table.iter().find(|spec| spec.flag == flag)?;
                        Some((spec.json.to_string(), value.to_string()))
                    })
                    .collect();
                (typed, launch.exec)
            };
            let params = AgentSetParams {
                point: target.value(),
                network,
                agent: id,
                name,
                exec,
                fields: Some(typed).filter(|typed: &BTreeMap<String, String>| !typed.is_empty()),
                args: if no_args {
                    Some(Vec::new())
                } else {
                    Some(launch.arg).filter(|args| !args.is_empty())
                },
                env: if no_env {
                    Some(BTreeMap::new())
                } else {
                    Some(env).filter(|env| !env.is_empty())
                },
                agent_type: None,
                id: None,
            };
            if agent_type.is_known() {
                let changed = changed_entry(&shown, &params);
                check_dependent_fields(cat, &agent_type, &changed.fields, "set", usage);
                check_entry_size(cat, &changed, "set", usage);
            }
            call(
                cat,
                data_dir,
                &target,
                CMD_AGENT_SET,
                &params,
                |result: AgentSetResult| {
                    print_line(cat.agent_changed(&result.changed.join(", ")));
                },
            )
        }
        AgentAction::Remove { args, network } => {
            let (point, id) = point_and_id(args, "remove", cat, usage);
            let target = match target(cat, point) {
                Ok(target) => target,
                Err(code) => return code,
            };
            let params = AgentParams {
                point: target.value(),
                network,
                agent: id,
            };
            call(
                cat,
                data_dir,
                &target,
                CMD_AGENT_REMOVE,
                &params,
                |removed: AgentRemoveResult| {
                    print_line(cat.agent_removed(&visible_one_line(&removed.id)));
                },
            )
        }
    }
}

/// The Point of one command.
pub(crate) enum Target {
    /// No source names a Point: the command runs on this Point.
    Own,
    /// A source names a Point.
    Point(ResolvedPoint),
}

impl Target {
    /// The Point value of the IPC params; none for this Point.
    pub(crate) fn value(&self) -> Option<String> {
        match self {
            Target::Own => None,
            Target::Point(point) => Some(point.value.clone()),
        }
    }
}

/// Resolve the Point of one command and print its stderr line.
///
/// The positional value wins, then `LPTR_POINT`, then the default Point
/// of the config. Without any of them the command runs on this Point.
/// Another failure prints its line and gives code 1.
pub(crate) fn target(cat: &Catalog, positional: Option<String>) -> Result<Target, i32> {
    match defaults::resolve_point_here(positional) {
        Ok(point) => {
            point.announce(cat);
            Ok(Target::Point(point))
        }
        Err(DefaultsError::NoDefaultPoint) => Ok(Target::Own),
        Err(error) => Err(error.report(cat)),
    }
}

/// Split `[<point>] <id>` and check the ID rule.
fn point_and_id(
    args: Vec<String>,
    action: &str,
    cat: &Catalog,
    usage: Usage,
) -> (Option<String>, String) {
    let (point, rest) = defaults::split_point(args, 1);
    let id = rest.into_iter().next().unwrap_or_default();
    if model::check_id(&id).is_err() {
        usage(
            action,
            cat.get1("usage-agent-id", "id", &visible_one_line(&id)),
        );
    }
    (point, id)
}

/// Check the typed fields of one command against the type.
///
/// A field of another type and a value outside a select list are usage
/// errors. An empty value passes: it clears a field of `agent set`.
fn check_fields(
    cat: &Catalog,
    agent_type: &AgentType,
    fields: &AgentFields,
    action: &str,
    usage: Usage,
) -> BTreeMap<String, String> {
    let mut typed = BTreeMap::new();
    for (flag, value) in fields.given() {
        let Some(spec) = agent_type.fields().iter().find(|spec| spec.flag == flag) else {
            usage(
                action,
                cat.get3(
                    "usage-agent-foreign-field",
                    "type",
                    agent_type.as_word(),
                    "flag",
                    flag,
                    "flags",
                    &agent_type.flag_list(),
                ),
            );
        };
        if let FieldKind::Select(values) = spec.kind
            && !value.is_empty()
            && !values.contains(&value)
        {
            usage(
                action,
                cat.get3(
                    "usage-agent-select",
                    "value",
                    &visible_one_line(value),
                    "flag",
                    flag,
                    "values",
                    &values.join(", "),
                ),
            );
        }
        typed.insert(spec.json.to_string(), value.to_string());
    }
    typed
}

/// Check the rules between the typed fields of an entry after a command.
///
/// A Pi provider needs a model.
fn check_dependent_fields(
    cat: &Catalog,
    agent_type: &AgentType,
    fields: &BTreeMap<String, String>,
    action: &str,
    usage: Usage,
) {
    if model::check_dependent_fields(agent_type, fields) == Err(model::ModelError::ModelMissing) {
        usage(action, cat.get("usage-agent-pi-model-needed"));
    }
}

/// Check the executable path of one command: it must be absolute.
fn check_exec(
    cat: &Catalog,
    agent_type: &AgentType,
    exec: Option<String>,
    action: &str,
    usage: Usage,
) -> Option<String> {
    let exec = exec?;
    if model::check_exec(agent_type, Some(&exec)) == Err(model::ModelError::ExecRelative) {
        usage(
            action,
            cat.get1(
                "usage-agent-exec-absolute",
                "path",
                &visible_one_line(&exec),
            ),
        );
    }
    Some(exec)
}

/// The current time in UTC Unix seconds.
fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Check that the entry of a command fits one frame body of the wire.
///
/// The Service runs the same check. An entry over it is a usage error.
fn check_entry_size(cat: &Catalog, entry: &model::AgentEntry, action: &str, usage: Usage) {
    if model::check_size(entry).is_err() {
        usage(action, cat.get("usage-agent-size"));
    }
}

/// The entry that a `set` gives, from the shown entry and the change.
///
/// A remote Point shows no environment value. Such a value counts as
/// empty here, so the check of the command never refuses too much. The
/// Service checks the whole entry again.
fn changed_entry(shown: &AgentShowResult, change: &AgentSetParams) -> model::AgentEntry {
    let mut fields = shown.fields.clone();
    for (name, value) in change.fields.iter().flatten() {
        if value.is_empty() {
            fields.remove(name);
        } else {
            fields.insert(name.clone(), value.clone());
        }
    }
    let exec = match &change.exec {
        Some(exec) if exec.is_empty() => None,
        Some(exec) => Some(exec.clone()),
        None => shown.exec.clone(),
    };
    let env = change.env.clone().unwrap_or_else(|| {
        shown
            .env
            .iter()
            .map(|(key, value)| (key.clone(), value.clone().unwrap_or_default()))
            .collect()
    });
    model::AgentEntry {
        id: shown.id.clone(),
        agent_type: AgentType::from_word(&shown.agent_type),
        name: change.name.clone().unwrap_or_else(|| shown.name.clone()),
        exec,
        fields,
        args: change.args.clone().unwrap_or_else(|| shown.args.clone()),
        env,
        created: shown.created,
    }
}

/// Read the `--env K=V` values of one command.
///
/// A value without `=`, a key outside the key rule, and a key that
/// repeats are usage errors. So are more than 64 keys and a value over
/// 4 096 bytes. The value is the text after the first `=`.
fn parse_env(
    cat: &Catalog,
    values: &[String],
    action: &str,
    usage: Usage,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for value in values {
        let Some((key, text)) = value
            .split_once('=')
            .filter(|(key, _)| model::check_env_key(key))
        else {
            usage(
                action,
                cat.get1("usage-agent-env-form", "value", &visible_one_line(value)),
            );
        };
        if env.insert(key.to_string(), text.to_string()).is_some() {
            usage(action, cat.get1("usage-agent-env-repeat", "key", key));
        }
    }
    // The count and the value bounds hold before the IPC call too. The
    // line is the one of the Service for the same refusal.
    if let Err(error) = model::check_env(&env) {
        usage(
            action,
            cat.get1("error-agent-invalid-params", "detail", &error.detail()),
        );
    }
    env
}

/// Send one request and decode its result.
///
/// A failure prints its error line with the line of the Point source,
/// and gives code 1.
pub(crate) fn fetch<P: serde::Serialize, R: serde::de::DeserializeOwned>(
    cat: &Catalog,
    data_dir: &Path,
    target: &Target,
    cmd: &str,
    params: &P,
) -> Result<R, i32> {
    fetch_then(cat, data_dir, target, cmd, params, |_| {})
}

/// Send one request and decode its result, as [`fetch`] does.
///
/// After the error line of a failure, `after_error` reads the error. A
/// command then prints a line of its own for some codes.
pub(crate) fn fetch_then<P: serde::Serialize, R: serde::de::DeserializeOwned>(
    cat: &Catalog,
    data_dir: &Path,
    target: &Target,
    cmd: &str,
    params: &P,
    after_error: impl Fn(&ClientError),
) -> Result<R, i32> {
    let failed = |error: ClientError| {
        eprintln!(
            "{}: {}",
            cat.error_prefix(),
            cat.render_client_error(&error)
        );
        if let Target::Point(point) = target {
            point.print_error_note(cat, &error);
        }
        after_error(&error);
        lptr_ipc::EXIT_CODE_ERROR
    };
    let body = lptr_ipc::encode_body(params)
        .map_err(|error| failed(ClientError::Protocol(error.to_string())))?;
    let runtime = tokio::runtime::Runtime::new().map_err(|error| failed(ClientError::Io(error)))?;
    let reply = runtime
        .block_on(client::call_with_params(data_dir, cmd, &body))
        .map_err(failed)?;
    lptr_ipc::decode_body(&reply.unwrap_or_default())
        .map_err(|error| failed(ClientError::Protocol(format!("decode reply: {error}"))))
}

/// Send one request, print its result with `print`, and give the code.
pub(crate) fn call<P: serde::Serialize, R: serde::de::DeserializeOwned>(
    cat: &Catalog,
    data_dir: &Path,
    target: &Target,
    cmd: &str,
    params: &P,
    print: impl FnOnce(R),
) -> i32 {
    match fetch(cat, data_dir, target, cmd, params) {
        Ok(result) => {
            print(result);
            0
        }
        Err(code) => code,
    }
}

/// The visible form of an optional text, or `-`.
fn cell(value: Option<&str>) -> String {
    value.map_or_else(|| NO_VALUE.to_string(), visible_one_line)
}

/// Build the table of `agent list`.
///
/// The columns are AGENT, TYPE, NAME, AVAILABILITY, and VERSION, in the
/// order of the registry file. Without a row the table holds the catalog
/// line alone.
pub fn list_table(cat: &Catalog, result: &AgentListResult) -> String {
    if result.agents.is_empty() {
        return format!("{}\n", cat.get("msg-agent-none"));
    }
    let header = [
        cat.get("header-agent"),
        cat.get("header-type"),
        cat.get("header-agent-name"),
        cat.get("header-availability"),
        cat.get("header-version"),
    ];
    let rows: Vec<[String; 5]> = result
        .agents
        .iter()
        .map(|row| {
            [
                visible_one_line(&row.id),
                visible_one_line(&row.agent_type),
                visible_one_line(&row.name),
                visible_one_line(&row.availability.state),
                cell(row.availability.version.as_deref()),
            ]
        })
        .collect();
    let mut widths = header.each_ref().map(|cell| width_of(cell));
    for row in &rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(width_of(cell));
        }
    }
    let gap = " ".repeat(COLUMN_GAP);
    let line = |cells: &[String; 5]| {
        let mut text = String::new();
        for (index, cell) in cells.iter().enumerate() {
            if index + 1 == cells.len() {
                text.push_str(cell);
            } else {
                text.push_str(&pad_to(cell, widths[index]));
                text.push_str(&gap);
            }
        }
        text.push('\n');
        text
    };
    let mut table = line(&header);
    for row in &rows {
        table.push_str(&line(row));
    }
    table
}

/// The catalog label of one typed field.
fn field_label(cat: &Catalog, flag: &str) -> String {
    let key = match flag {
        "codex-home" => "label-agent-codex-home",
        "profile" => "label-agent-profile",
        "config-dir" => "label-agent-config-dir",
        "permission-mode" => "label-agent-permission-mode",
        "agent-dir" => "label-agent-agent-dir",
        "session-dir" => "label-agent-session-dir",
        "provider" => "label-agent-provider",
        "pi-model" => "label-agent-pi-model",
        "thinking" => "label-agent-thinking",
        "config-file" => "label-agent-config-file",
        other => return other.to_string(),
    };
    cat.get(key)
}

/// The text of one availability: the state word, then the probed path
/// and the version or the cause in brackets.
fn availability_text(availability: &Availability) -> String {
    let mut parts = Vec::new();
    if let Some(path) = &availability.path {
        parts.push(visible_one_line(path));
    }
    if let Some(version) = &availability.version {
        parts.push(visible_one_line(version));
    }
    if let Some(cause) = &availability.cause {
        parts.push(visible_one_line(cause));
    }
    let state = visible_one_line(&availability.state);
    if parts.is_empty() {
        state
    } else {
        format!("{state} ({})", parts.join(", "))
    }
}

/// Build the lines of `agent show`.
///
/// The lines name the ID, the type, the display name, and the executable
/// path. Each typed field of the type follows, with `-` when unset. The
/// arguments stand on one line, then the environment keys, the created
/// time, and the availability. No line holds an environment value.
pub fn show_lines(cat: &Catalog, shown: &AgentShowResult) -> Vec<String> {
    let agent_type = AgentType::from_word(&shown.agent_type);
    let mut lines = vec![
        format!(
            "{}:  {}",
            cat.get("label-agent-id"),
            visible_one_line(&shown.id)
        ),
        format!(
            "{}:  {}",
            cat.get("label-type"),
            visible_one_line(&shown.agent_type)
        ),
        format!("{}:  {}", cat.label_name(), visible_one_line(&shown.name)),
        format!(
            "{}:  {}",
            cat.get("label-executable"),
            cell(shown.exec.as_deref())
        ),
    ];
    for spec in agent_type.fields() {
        lines.push(format!(
            "{}:  {}",
            field_label(cat, spec.flag),
            cell(shown.fields.get(spec.json).map(String::as_str))
        ));
    }
    let args = if shown.args.is_empty() {
        NO_VALUE.to_string()
    } else {
        shown
            .args
            .iter()
            .map(|arg| visible_one_line(arg))
            .collect::<Vec<_>>()
            .join(" ")
    };
    lines.push(format!("{}:  {args}", cat.get("label-arguments")));
    let keys: BTreeSet<&String> = shown.env.keys().collect();
    let keys = if keys.is_empty() {
        NO_VALUE.to_string()
    } else {
        keys.into_iter()
            .map(|key| visible_one_line(key))
            .collect::<Vec<_>>()
            .join(", ")
    };
    lines.push(format!("{}:  {keys}", cat.get("label-environment")));
    lines.push(format!(
        "{}:  {}",
        cat.get("label-created"),
        lptr_daemon::format_unix_time(shown.created)
    ));
    lines.push(format!(
        "{}:  {}",
        cat.get("label-availability"),
        availability_text(&shown.availability)
    ));
    lines
}

/// The JSON value of one availability.
fn availability_json(availability: &Availability) -> serde_json::Value {
    serde_json::json!({
        "state": availability.state,
        "path": availability.path,
        "version": availability.version,
        "cause": availability.cause,
    })
}

/// The JSON document of `agent list`, on one line.
///
/// The keys are stable English words, and the values stay raw.
pub fn list_json(result: &AgentListResult) -> String {
    let agents: Vec<serde_json::Value> = result
        .agents
        .iter()
        .map(|row| {
            serde_json::json!({
                "id": row.id,
                "type": row.agent_type,
                "name": row.name,
                "availability": availability_json(&row.availability),
            })
        })
        .collect();
    serde_json::json!({ "agents": agents }).to_string()
}

/// The JSON document of `agent show`, on one line.
///
/// `env` holds each value on this Point and `null` for each key of a
/// remote Point. `created` holds the time form of the human line.
pub fn show_json(shown: &AgentShowResult) -> String {
    serde_json::json!({
        "id": shown.id,
        "type": shown.agent_type,
        "name": shown.name,
        "exec": shown.exec,
        "fields": shown.fields,
        "args": shown.args,
        "env": shown.env,
        "created": lptr_daemon::format_unix_time(shown.created),
        "availability": availability_json(&shown.availability),
    })
    .to_string()
}

/// Set the help texts of the `agent` rows from the catalog.
///
/// The walk visits each action and each argument by name. A renamed
/// action or flag therefore changes nothing and never panics.
pub fn localize_help(group: clap::Command, cat: &Catalog) -> clap::Command {
    let group = group.about(cat.get("msg-agent-help")).long_about(format!(
        "{}\n\n{}",
        cat.get("msg-agent-help"),
        cat.service_help_example(
            "`lptr agent add codex-work --type codex --name \"Codex (work)\"`"
        )
    ));
    group.mut_subcommands(|action| {
        let (about, example) = match action.get_name() {
            "list" => ("msg-agent-list-help", "`lptr agent list <point> --json`"),
            "show" => (
                "msg-agent-show-help",
                "`lptr agent show <point> codex-work`",
            ),
            "add" => (
                "msg-agent-add-help",
                "`lptr agent add codex-work --type codex --name \"Codex (work)\" --profile work`",
            ),
            "set" => (
                "msg-agent-set-help",
                "`lptr agent set codex-work --profile home`",
            ),
            "remove" => ("msg-agent-remove-help", "`lptr agent remove codex-work`"),
            "session" => return crate::commands::agent_session::localize_help(action, cat),
            _ => return action,
        };
        let about = cat.get(about);
        let long = format!("{about}\n\n{}", cat.service_help_example(example));
        action.about(about).long_about(long).mut_args(|arg| {
            let key = match arg.get_id().as_str() {
                "point" => "msg-agent-point-help",
                "args" => "msg-agent-id-help",
                "agent_type" => "msg-agent-type-help",
                "name" => "msg-agent-name-help",
                "exec" => "msg-agent-exec-help",
                "arg" => "msg-agent-arg-help",
                "env" => "msg-agent-env-help",
                "no_args" => "msg-agent-no-args-help",
                "no_env" => "msg-agent-no-env-help",
                "json" => "msg-agent-json-help",
                "network" => "msg-agent-network-help",
                "codex_home" => "msg-agent-codex-home-help",
                "profile" => "msg-agent-profile-help",
                "config_dir" => "msg-agent-config-dir-help",
                "permission_mode" => "msg-agent-permission-mode-help",
                "agent_dir" => "msg-agent-agent-dir-help",
                "session_dir" => "msg-agent-session-dir-help",
                "provider" => "msg-agent-provider-help",
                "pi_model" => "msg-agent-pi-model-help",
                "thinking" => "msg-agent-thinking-help",
                "config_file" => "msg-agent-config-file-help",
                _ => return arg,
            };
            arg.help(cat.get(key))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One availability of the cases.
    fn found(state: &str, version: Option<&str>) -> Availability {
        Availability {
            state: state.to_string(),
            path: Some("/bin/x".to_string()),
            version: version.map(str::to_string),
            cause: None,
        }
    }

    /// The table holds the columns in their order, and the custom row
    /// reads `-` for its version.
    #[test]
    fn the_table_holds_the_five_columns() {
        let cat = Catalog::english();
        let result = AgentListResult {
            agents: vec![
                lptr_ipc::AgentRow {
                    id: "codex-work".to_string(),
                    agent_type: "codex".to_string(),
                    name: "Codex (work)".to_string(),
                    availability: found("available", Some("fake codex 1.0")),
                },
                lptr_ipc::AgentRow {
                    id: "my-1".to_string(),
                    agent_type: "custom".to_string(),
                    name: "Mine\u{1b}[31m".to_string(),
                    availability: found("available", None),
                },
            ],
        };
        let table = list_table(&cat, &result);
        let lines: Vec<&str> = table.lines().collect();
        let header: Vec<&str> = lines[0].split_whitespace().collect();
        assert_eq!(header, ["AGENT", "TYPE", "NAME", "AVAILABILITY", "VERSION"]);
        assert!(lines[1].ends_with("fake codex 1.0"), "{table}");
        assert!(lines[2].ends_with(" -"), "{table}");
        assert!(
            !table.contains('\u{1b}'),
            "a control character stays visible"
        );
        assert_eq!(
            list_table(&cat, &AgentListResult { agents: Vec::new() }),
            format!("{}\n", cat.get("msg-agent-none"))
        );
    }
}
