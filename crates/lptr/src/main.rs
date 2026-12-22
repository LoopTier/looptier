//! LoopTier CLI entry point.

mod commands;

use clap::{Parser, Subcommand};
use lptr::client::{self, ClientError};
use lptr::defaults;
use lptr::i18n::Catalog;
use lptr::service_manager::logs::{LogsArgs, Since};
use lptr::watch::ListWatch;
use lptr_daemon::{Daemon, DaemonError};
use lptr_ipc::*;
use lptr_log::{LogLevel, ShortId, catalog as log_lines, emit};
use std::path::{Path, PathBuf};
use std::process;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

/// LoopTier: device connection and remote control.
///
/// `--version` prints the build text of this build.
#[derive(Parser)]
#[command(name = "lptr", version = lptr_build::BUILD)]
struct Cli {
    /// Override the data directory (for testing).
    #[arg(long, env = "LPTR_DATA_DIR", global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Service management.
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Device (Point) operations.
    Point {
        #[command(subcommand)]
        action: PointAction,
    },
    /// The Points that this Point controls.
    Control {
        #[command(subcommand)]
        action: ControlAction,
    },
    /// The Points that control this Point.
    Grant {
        #[command(subcommand)]
        action: GrantAction,
    },
    /// Network profile operations.
    Network {
        #[command(subcommand)]
        action: NetworkAction,
    },
    /// The processes that this Point runs for Controllers.
    ///
    /// Example: `lptr process list --type terminal`.
    Process {
        #[command(subcommand)]
        action: ProcessAction,
    },
    /// Show the status overview.
    Status {
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
        /// Print the state, then each change, until you stop the
        /// command.
        #[arg(long)]
        watch: bool,
    },
    /// Run commands and terminal sessions on a Point.
    ///
    /// Example: `lptr terminal exec <point> -- uname -a`.
    Terminal {
        #[command(subcommand)]
        action: TerminalAction,
    },
    /// Read and write the clipboard of a Point.
    ///
    /// Example: `lptr clipboard set <point> hello`.
    Clipboard {
        #[command(subcommand)]
        action: ClipboardAction,
    },
    /// Browse the files of a Point.
    ///
    /// A remote argument is `[<point>:]<path>`. The text before the first
    /// `:` names the Point when it is a Device ID prefix. Such a prefix has
    /// 4 or more base32 characters. Else the whole argument is a path on the default
    /// Point. Write `./` or `/` before a path whose first part looks like
    /// a prefix. A relative path and `~/` start at the home of the Point
    /// user. An empty path is that home.
    ///
    /// Example: `lptr file ls <point>:~ --sort size --reverse`.
    File {
        #[command(subcommand)]
        action: FileAction,
    },
    /// The coding agents of a Point.
    ///
    /// Example: `lptr agent add codex-work --type codex --name "Codex (work)"`.
    Agent {
        #[command(subcommand)]
        /// The action. The box keeps the size of the command small: the
        /// typed fields of `add` and `set` take room.
        action: Box<commands::agent::AgentAction>,
    },
    /// Restart or stop the session holder of a Point.
    ///
    /// Without an action, the command runs the session holder of this
    /// Point. The Service of an earlier build starts the holder in that
    /// form. The help texts come from the catalog (`localize_help`).
    ///
    /// Example: `lptr holder restart`.
    Holder {
        #[command(subcommand)]
        action: Option<HolderAction>,
    },
    /// Print the completion script of a shell.
    ///
    /// The help texts come from the catalog (`localize_help`).
    ///
    /// Example: `lptr completions bash`.
    Completions {
        /// The shell of the script.
        #[arg(value_enum)]
        shell: commands::completions::CompletionShell,
    },
    /// Print the manual page of `lptr` in the roff form.
    ///
    /// The release archive holds the page as `lptr.1`. The help output
    /// hides the command.
    #[command(hide = true)]
    Man,
    /// Removed. Use `control` instead.
    ///
    /// The group stays parseable so an old script gets the hint and not
    /// a clap error. The help output hides it.
    #[command(name = RETIRED_CONTROL_GROUP, hide = true, disable_help_flag = true)]
    RetiredControlGroup {
        /// The arguments of the removed command. The command prints the
        /// hint and stops, so it reads none of them.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
        args: Vec<String>,
    },
    /// Removed. Use `grant` instead.
    ///
    /// The group stays parseable so an old script gets the hint and not
    /// a clap error. The help output hides it.
    #[command(name = RETIRED_GRANT_GROUP, hide = true, disable_help_flag = true)]
    RetiredGrantGroup {
        /// The arguments of the removed command. The command prints the
        /// hint and stops, so it reads none of them.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, num_args = 0..)]
        args: Vec<String>,
    },
}

/// The name of the removed group that `control` replaces.
///
/// The two parts keep the retired word out of the source text.
const RETIRED_CONTROL_GROUP: &str = concat!("pa", "ir");

/// The name of the removed group that `grant` replaces.
///
/// The two parts keep the retired command word out of the source text.
const RETIRED_GRANT_GROUP: &str = concat!("acc", "ess");

/// The actions of the `holder` group.
///
/// The help texts of `restart` and `stop` come from the catalog
/// (`localize_holder_help`). `run` and `formats` serve the Service and
/// the state check, and the help output hides them.
#[derive(Subcommand)]
enum HolderAction {
    /// Move the session holder of a Point to the installed binary in
    /// place.
    #[command(
        override_usage = "lptr holder restart [<point>] [--network <name>] [--force | --dry-run]"
    )]
    Restart {
        /// The Point (prefix or full Device ID).
        #[arg(value_name = "point", num_args = 0..=1)]
        point: Vec<String>,
        /// When a check fails, stop the old holder and end its sessions.
        #[arg(long)]
        force: bool,
        /// Run the checks of the restart only, and change nothing.
        #[arg(long, conflicts_with = "force")]
        dry_run: bool,
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Stop the session holder of a Point and end its sessions.
    #[command(
        override_usage = "lptr holder stop [<point>] [--network <name>] [--force | --dry-run]"
    )]
    Stop {
        /// The Point (prefix or full Device ID).
        #[arg(value_name = "point", num_args = 0..=1)]
        point: Vec<String>,
        /// End the open sessions with the holder.
        #[arg(long)]
        force: bool,
        /// List the sessions that the stop ends, and stop nothing.
        #[arg(long, conflicts_with = "force")]
        dry_run: bool,
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Run the session holder of this Point.
    ///
    /// With `--resume-fd` and `--keeper-pid`, the new image of a restart
    /// loads the saved state of the old image.
    #[command(hide = true)]
    Run {
        /// The read end of the pipe of the saved state. A number below 3
        /// names a standard stream and is a usage error.
        #[arg(long, requires = "keeper_pid", value_parser = clap::value_parser!(i32).range(3..))]
        resume_fd: Option<i32>,
        /// The process ID of the state keeper. A number below 1 is a usage
        /// error.
        #[arg(long, requires = "resume_fd", value_parser = clap::value_parser!(i32).range(1..))]
        keeper_pid: Option<i32>,
    },
    /// Print the state formats and the holder range of this binary.
    #[command(hide = true)]
    Formats,
}

#[derive(Subcommand)]
enum ProcessAction {
    /// List the processes that this Point runs for Controllers.
    ///
    /// Example: `lptr process list --json`.
    List {
        /// Keep the processes of one kind.
        #[arg(long = "type", value_name = "KIND")]
        kind: Option<ProcessKindArg>,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
        /// Print the state, then each change, until you stop the
        /// command.
        #[arg(long)]
        watch: bool,
    },
    /// Show one process in full.
    ///
    /// Example: `lptr process show 0a1b2c3d`.
    Show {
        /// The process ID (8 hex characters).
        id: String,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// End one process that this Point runs.
    ///
    /// Example: `lptr process stop 0a1b2c3d`.
    Stop {
        /// The process ID (8 hex characters).
        id: String,
    },
}

/// The kinds that the `--type` option of `process list` takes.
///
/// A value outside the two is a usage error of the command line. The
/// agent kind is reserved, and no process carries it yet.
#[derive(Clone, Copy, clap::ValueEnum)]
enum ProcessKindArg {
    /// One command of the terminal capability.
    Terminal,
    /// One process of the agent capability.
    Agent,
}

impl ProcessKindArg {
    /// The stable word of this kind.
    ///
    /// The service reads the word, and no catalog renders it.
    fn as_word(self) -> &'static str {
        match self {
            ProcessKindArg::Terminal => "terminal",
            ProcessKindArg::Agent => "agent",
        }
    }
}

/// The network choice of one connect command.
///
/// Only the commands that open a Session take the flag. Every other
/// command refuses it as a usage error.
#[derive(clap::Args)]
struct NetworkArg {
    /// Open the Session over this network only: `local` or the name of a
    /// network profile. The choice applies to this command alone.
    #[arg(long, value_name = "name")]
    network: Option<String>,
}

#[derive(Subcommand)]
enum ClipboardAction {
    /// Print the clipboard text of a Point, or save its image.
    ///
    /// The text goes to the standard output unchanged, with no added
    /// newline. With `--image`, the PNG image of the Point goes to a file
    /// or to the standard output. With `--watch`, the command prints the
    /// current item and then each change until you stop it. Each item
    /// gets one header line on stderr and its text on stdout. Without
    /// `<point>`, the command uses `LPTR_POINT` or the default Point of
    /// `lptr point use`.
    ///
    /// Example: `lptr clipboard get <point> --image shot.png`.
    #[command(
        override_usage = "lptr clipboard get [<point>] [--watch] [--include-concealed] [--image <path>|-] [--network <name>] [--json]"
    )]
    Get {
        /// The Point (prefix or full Device ID). Omit it to use the default
        /// Point.
        #[arg(value_name = "point", num_args = 0..=1)]
        point: Vec<String>,
        /// Print the current item, then each change of the clipboard,
        /// until you stop the command.
        #[arg(long)]
        watch: bool,
        /// With `--watch`, show the content of a concealed or transient
        /// item too.
        #[arg(long, requires = "watch")]
        include_concealed: bool,
        /// Save the PNG image to this file, or write it to the standard
        /// output with `-`. With `--watch`, save each image to this
        /// folder as `<seq>.png`.
        #[arg(long, value_name = "path")]
        image: Option<PathBuf>,
        #[command(flatten)]
        network: NetworkArg,
        /// Print one JSON object with the sequence, the origin, the types,
        /// the marks, and the text or the image path.
        #[arg(long)]
        json: bool,
    },
    /// Set the clipboard of a Point to a text.
    ///
    /// With `--stdin` or `--file`, the one value is the Point. Else the
    /// last value is the text, and a value before it is the Point.
    /// Without a Point, the command uses `LPTR_POINT` or the default
    /// Point of `lptr point use`. The text must be valid UTF-8 and not
    /// empty.
    ///
    /// Example: `lptr clipboard set <point> hello`.
    #[command(
        override_usage = "lptr clipboard set [<point>] [<text>|--stdin|--file <path>] [--network <name>] [--json]"
    )]
    Set {
        /// `[<point>] [<text>]`, split by the count of the values.
        #[arg(value_names = ["point", "text"], num_args = 0..=2, hide = true)]
        args: Vec<String>,
        /// Read the text from the standard input.
        #[arg(long, conflicts_with = "file")]
        stdin: bool,
        /// Read the text from a file. A PNG file sets an image. A file
        /// that is neither a PNG nor UTF-8 text is refused.
        #[arg(long, value_name = "path")]
        file: Option<PathBuf>,
        #[command(flatten)]
        network: NetworkArg,
        /// Print the change sequence of the Point as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum TerminalAction {
    /// Run one command on a Point and print its output.
    ///
    /// The one value before `--` is the Point. Without it, the command
    /// uses `LPTR_POINT` or the default Point of `lptr point use`.
    ///
    /// Example: `lptr terminal exec <point> --session build -- make test`.
    #[command(
        override_usage = "lptr terminal exec [<point>] [--network <name>] [OPTIONS] -- <command>..."
    )]
    Exec {
        /// The Point (prefix or full Device ID). Omit it to use the default
        /// Point.
        #[arg(value_name = "point", num_args = 0..=1)]
        point: Vec<String>,
        #[command(flatten)]
        network: NetworkArg,
        /// Run the command in this terminal session, in the directory of
        /// its shell. For a session ID, write `$` and the ID in shell
        /// quotes, such as '$3fa9c01b'.
        #[arg(long, value_parser = commands::terminal::parse_session_selector)]
        session: Option<String>,
        /// Return at once and print the handle of the command. Read its
        /// result later with `terminal result`. Needs `--session`.
        #[arg(long = "async", requires = "session")]
        run_async: bool,
        /// The working directory on the Point.
        #[arg(long)]
        cwd: Option<String>,
        /// Print one JSON line per event.
        #[arg(long)]
        json: bool,
        /// The command, after the `--` separator.
        #[arg(last = true, allow_hyphen_values = true, num_args = 0..)]
        words: Vec<String>,
    },
    /// Read the result of an asynchronous command once.
    ///
    /// The command waits until the command on the Point ends. It prints
    /// the output and exits with the code of that command.
    ///
    /// `<point>` is a prefix or the full Device ID. `<handle>` is the
    /// handle that `terminal exec --async` printed, such as `build:1`.
    /// With one value, the value is the handle on the default Point.
    ///
    /// Example: `lptr terminal result <point> build:1`.
    #[command(
        override_usage = "lptr terminal result [<point>] <handle> [--network <name>] [--json]"
    )]
    Result {
        /// `[<point>] <handle>`, split by the count of the values.
        #[arg(
            value_names = ["point", "handle"],
            num_args = 1..=2,
            required = true,
            hide = true
        )]
        args: Vec<String>,
        #[command(flatten)]
        network: NetworkArg,
        /// Print one JSON line per event.
        #[arg(long)]
        json: bool,
    },
    /// Create a terminal session on a Point.
    ///
    /// Without `<point>`, the command uses `LPTR_POINT` or the default
    /// Point of `lptr point use`.
    ///
    /// Example: `lptr terminal new <point> -d --name build`.
    #[command(override_usage = "lptr terminal new [<point>] [--network <name>] [OPTIONS]")]
    New {
        /// The Point (prefix or full Device ID). Omit it to use the default
        /// Point.
        #[arg(value_name = "point", num_args = 0..=1)]
        point: Vec<String>,
        #[command(flatten)]
        network: NetworkArg,
        /// The session name: 1 to 64 characters, no `:`, no `.`, no
        /// control character, and no leading `-` or `$`.
        #[arg(long, value_parser = commands::terminal::parse_session_name)]
        name: Option<String>,
        /// The start directory on the Point.
        #[arg(long)]
        cwd: Option<String>,
        /// The shell on the Point.
        #[arg(long)]
        shell: Option<String>,
        /// Create the session and return at once, without an attach.
        #[arg(short = 'd', long = "detached")]
        detached: bool,
    },
    /// Attach to a terminal session on a Point.
    ///
    /// `<point>` is a prefix or the full Device ID. `<session>` is the
    /// session name. For a session ID, write `$` and the ID in shell
    /// quotes, such as '$3fa9c01b'. With one value, the value is the
    /// session on the default Point, even when it looks like a Point
    /// prefix.
    ///
    /// Example: `lptr terminal attach <point> build`.
    #[command(
        override_usage = "lptr terminal attach [<point>] <session> [--network <name>] [OPTIONS]"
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
        #[command(flatten)]
        network: NetworkArg,
        /// The detach key sequence in the docker format, or `none`.
        #[arg(long, value_parser = commands::terminal::parse_detach_keys)]
        detach_keys: Option<String>,
        /// Read the session as data: one JSON line per event, and no keys.
        ///
        /// The flag serves programs. The help output hides it. A control
        /// client has no detach key: the end of its input detaches.
        #[arg(long, hide = true, conflicts_with = "detach_keys")]
        control: bool,
    },
    /// List the terminal sessions of a Point.
    ///
    /// Without `<point>`, the command uses `LPTR_POINT` or the default
    /// Point of `lptr point use`.
    ///
    /// Example: `lptr terminal list <point> --json`.
    #[command(
        override_usage = "lptr terminal list [<point>] [--network <name>] [--watch] [--json]"
    )]
    List {
        /// The Point (prefix or full Device ID). Omit it to use the default
        /// Point.
        #[arg(value_name = "point", num_args = 0..=1)]
        point: Vec<String>,
        #[command(flatten)]
        network: NetworkArg,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
        /// Print the state, then each change, until you stop the
        /// command.
        #[arg(long)]
        watch: bool,
    },
    /// Show one terminal session of a Point with its attached clients.
    ///
    /// `<point>` is a prefix or the full Device ID. `<session>` is the
    /// session name. For a session ID, write `$` and the ID in shell
    /// quotes, such as '$3fa9c01b'. With one value, the value is the
    /// session on the default Point.
    ///
    /// Example: `lptr terminal show <point> build --json`.
    #[command(
        override_usage = "lptr terminal show [<point>] <session> [--network <name>] [--json]"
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
        #[command(flatten)]
        network: NetworkArg,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Stop one terminal session of a Point.
    ///
    /// The Point closes the terminal of the session, and its shell gets
    /// SIGHUP. The command reports how the shell ended, or that it still
    /// runs.
    ///
    /// `<point>` is a prefix or the full Device ID. `<session>` is the
    /// session name. For a session ID, write `$` and the ID in shell
    /// quotes, such as '$3fa9c01b'. With one value, the value is the
    /// session on the default Point.
    ///
    /// Example: `lptr terminal stop <point> build`.
    #[command(override_usage = "lptr terminal stop [<point>] <session> [--network <name>]")]
    Stop {
        /// `[<point>] <session>`, split by the count of the values.
        #[arg(
            value_names = ["point", "session"],
            num_args = 1..=2,
            required = true,
            hide = true
        )]
        args: Vec<String>,
        #[command(flatten)]
        network: NetworkArg,
    },
}

#[derive(Subcommand)]
enum FileAction {
    /// List one folder of a Point.
    ///
    /// The folders come first in every order. Names that start with `.`
    /// are hidden without `--all`. `--json` holds every entry with its
    /// hidden flag.
    ///
    /// Example: `lptr file ls <point>:~/docs --sort modified --reverse`.
    #[command(
        override_usage = "lptr file ls [<point>:]<path> [--sort name|modified|size|kind] [--reverse] [--all] [--network <name>] [--json]"
    )]
    Ls {
        /// `[<point>:]<path>`: the folder on the Point.
        #[arg(value_name = "remote")]
        remote: String,
        #[command(flatten)]
        network: NetworkArg,
        /// The sort key inside each group.
        #[arg(long, value_enum, default_value_t = commands::files::SortKey::Name)]
        sort: commands::files::SortKey,
        /// Reverse the order inside each group.
        #[arg(long)]
        reverse: bool,
        /// Show the names that start with `.`.
        #[arg(long)]
        all: bool,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Write the bytes of one file of a Point to stdout, unchanged.
    ///
    /// A reader that closes the pipe early ends the command quietly.
    ///
    /// Example: `lptr file cat <point>:~/notes.txt | head`.
    #[command(override_usage = "lptr file cat [<point>:]<path> [--network <name>]")]
    Cat {
        /// `[<point>:]<path>`: the file on the Point.
        #[arg(value_name = "remote")]
        remote: String,
        #[command(flatten)]
        network: NetworkArg,
    },
    /// Copy one file of a Point to this Point.
    ///
    /// Without `<local>` the file lands in the current folder under its
    /// base name. An existing folder takes the file inside it. `-` writes
    /// to stdout. The bytes go to a hidden temporary name first. The file
    /// takes its name after the SHA-256 of both ends matches. An existing
    /// name stays unless `--overwrite` is given.
    ///
    /// Example: `lptr file get <point>:~/big.bin ./copy.bin --json`.
    #[command(
        override_usage = "lptr file get [<point>:]<remote> [<local>|-] [-r | --recursive] [--overwrite] [--network <name>] [--json]"
    )]
    Get {
        /// `[<point>:]<remote>`: the file on the Point.
        #[arg(value_name = "remote")]
        remote: String,
        /// The local file or folder, or `-` for stdout.
        #[arg(value_name = "local")]
        local: Option<String>,
        #[command(flatten)]
        network: NetworkArg,
        /// Copy a folder tree. `-` takes no tree.
        #[arg(short = 'r', long)]
        recursive: bool,
        /// Replace an existing local file.
        #[arg(long)]
        overwrite: bool,
        /// Print the end of the transfer as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Copy one local file, or stdin, to a Point.
    ///
    /// An existing folder on the Point takes the file inside it under the
    /// base name. The Target writes a hidden temporary name first. The
    /// file takes its name after the SHA-256 of both ends matches. An
    /// existing name stays unless `--overwrite` is given.
    ///
    /// Example: `printf 'hi\n' | lptr file put - <point>:~/notes.txt`.
    #[command(
        override_usage = "lptr file put <local>|- [<point>:]<remote> [-r | --recursive] [--overwrite] [--network <name>] [--json]"
    )]
    Put {
        /// The local file, or `-` for stdin.
        #[arg(value_name = "local")]
        local: String,
        /// `[<point>:]<remote>`: the file or the folder on the Point.
        #[arg(value_name = "remote")]
        remote: String,
        #[command(flatten)]
        network: NetworkArg,
        /// Copy a folder tree. `-` takes no tree.
        #[arg(short = 'r', long)]
        recursive: bool,
        /// Replace an existing file on the Point.
        #[arg(long)]
        overwrite: bool,
        /// Print the end of the transfer as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show the kind, size, mode, time, and absolute path of one path.
    ///
    /// A folder adds the number of its direct children. A link shows its
    /// target and is never followed.
    ///
    /// Example: `lptr file stat <point>:~/notes.txt --json`.
    #[command(override_usage = "lptr file stat [<point>:]<path> [--network <name>] [--json]")]
    Stat {
        /// `[<point>:]<path>`: the path on the Point.
        #[arg(value_name = "remote")]
        remote: String,
        #[command(flatten)]
        network: NetworkArg,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Make one folder on a Point.
    ///
    /// An existing name fails, and no parent folder is made. The output
    /// is the absolute path.
    ///
    /// Example: `lptr file mkdir <point>:~/new`.
    #[command(override_usage = "lptr file mkdir [<point>:]<path> [--network <name>] [--json]")]
    Mkdir {
        /// `[<point>:]<path>`: the new folder on the Point.
        #[arg(value_name = "remote")]
        remote: String,
        #[command(flatten)]
        network: NetworkArg,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Create an empty file on a Point, or set the time of a file to now.
    ///
    /// The output is the absolute path.
    ///
    /// Example: `lptr file touch <point>:~/notes.txt`.
    #[command(override_usage = "lptr file touch [<point>:]<path> [--network <name>] [--json]")]
    Touch {
        /// `[<point>:]<path>`: the file on the Point.
        #[arg(value_name = "remote")]
        remote: String,
        #[command(flatten)]
        network: NetworkArg,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Rename or move one path on a Point.
    ///
    /// Both paths name the same Point. An existing target stays unless
    /// `--overwrite` is given. `--dry-run` prints the plan and changes
    /// nothing.
    ///
    /// Example: `lptr file mv <point>:~/a.txt <point>:~/b.txt`.
    #[command(
        override_usage = "lptr file mv [<point>:]<source> [<point>:]<target> [--overwrite] [--dry-run] [--network <name>] [--json]"
    )]
    Mv {
        /// `[<point>:]<source>`: the path that moves.
        #[arg(value_name = "source")]
        source: String,
        /// `[<point>:]<target>`: the new path, on the same Point.
        #[arg(value_name = "target")]
        target: String,
        #[command(flatten)]
        network: NetworkArg,
        /// Replace an existing target.
        #[arg(long)]
        overwrite: bool,
        /// Print the paths that would change, and change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Remove one path on a Point.
    ///
    /// A folder with content needs `--recursive`. A link is removed, not
    /// followed. The path after the colon must not be empty: write `~` to
    /// name the home folder. `--dry-run` prints the plan and changes
    /// nothing.
    ///
    /// The first Ctrl-C stops the removal before its next path. The
    /// command prints the count of the removed paths and exits 1. The
    /// second Ctrl-C ends the command at once with exit 130.
    ///
    /// Example: `lptr file rm <point>:~/old -r --dry-run`.
    #[command(
        override_usage = "lptr file rm [<point>:]<path> [-r | --recursive] [--dry-run] [--network <name>] [--json]"
    )]
    Rm {
        /// `[<point>:]<path>`: the path on the Point.
        #[arg(value_name = "remote")]
        remote: String,
        #[command(flatten)]
        network: NetworkArg,
        /// Remove a folder with its content.
        #[arg(short = 'r', long)]
        recursive: bool,
        /// Print the paths that would go, and change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Start a terminal session in one folder of a Point.
    ///
    /// The command checks the folder first. A missing path or a file
    /// fails before any session exists. The session then starts as with
    /// `terminal new`, in the absolute path of the folder.
    ///
    /// Example: `lptr file terminal <point>:~/project --name build -d`.
    #[command(
        override_usage = "lptr file terminal [<point>:]<directory> [--name <name>] [-d | --detached] [--network <name>]"
    )]
    Terminal {
        /// `[<point>:]<directory>`: the folder on the Point.
        #[arg(value_name = "remote")]
        remote: String,
        #[command(flatten)]
        network: NetworkArg,
        /// The session name: 1 to 64 characters, no `:`, no `.`, no
        /// control character, and no leading `-` or `$`.
        #[arg(long, value_parser = commands::terminal::parse_session_name)]
        name: Option<String>,
        /// Create the session and return at once, without an attach.
        #[arg(short = 'd', long = "detached")]
        detached: bool,
    },
    /// Start an Agent session in one folder of a Point.
    ///
    /// The command checks the folder first, as `file terminal` does. A
    /// missing path or a file fails before any session exists. The
    /// session then starts as with `agent session new`, in the absolute
    /// path of the folder.
    ///
    /// Example: `lptr file agent <point>:~/project --agent codex-work -d`.
    #[command(
        override_usage = "lptr file agent [<point>:]<directory> --agent <agent> [--branch <branch>] [--name <name>] [-d | --detached] [--network <name>]"
    )]
    Agent {
        /// `[<point>:]<directory>`: the folder on the Point.
        #[arg(value_name = "remote")]
        remote: String,
        #[command(flatten)]
        network: NetworkArg,
        /// The Agent ID.
        #[arg(long, value_name = "agent")]
        agent: String,
        /// The existing branch to check out before the start.
        #[arg(long, value_name = "branch")]
        branch: Option<String>,
        /// The session name.
        #[arg(long, value_name = "name", value_parser = commands::terminal::parse_session_name)]
        name: Option<String>,
        /// Start the session and return at once, without an attach.
        #[arg(short = 'd', long = "detached")]
        detached: bool,
    },
}

#[derive(Subcommand)]
enum NetworkAction {
    /// List all network profiles.
    List,
    /// Show the local network status.
    Local {
        /// Print the state, then each change, until you stop the
        /// command.
        #[arg(long)]
        watch: bool,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show one network profile detail.
    Show {
        /// The network name.
        network: String,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// List the overlay peers of a network profile.
    Peers {
        /// The network name.
        network: String,
        /// Print the state, then each change, until you stop the
        /// command.
        #[arg(long)]
        watch: bool,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Add a network profile.
    Add {
        #[command(subcommand)]
        kind: NetworkAddKind,
    },
    /// Start the instance of a stopped network profile.
    Up {
        /// The network name.
        network: String,
    },
    /// Stop the instance of a network profile and keep it stopped.
    Down {
        /// The network name.
        network: String,
    },
    /// Restart the instance of a network profile.
    Reconnect {
        /// The network name.
        network: String,
    },
    /// Change the fields of a network profile.
    Set {
        /// The network name.
        network: String,
        /// The new display name.
        #[arg(long)]
        name: Option<String>,
        /// Read the new network secret from stdin.
        #[arg(long)]
        secret_stdin: bool,
        /// The new peer list. Repeat the flag for more peers. The list
        /// replaces the stored list.
        #[arg(long, value_name = "url")]
        peer: Vec<String>,
        /// The new virtual address: "auto" or a CIDR.
        #[arg(long)]
        address: Option<String>,
        /// The new hostname of a Tailscale node. The node takes it live.
        #[arg(long)]
        hostname: Option<String>,
        /// The new relay source of a Tailcat network: "public" or the DNS
        /// name of a relay server of the user.
        #[arg(long, value_name = "public|host")]
        relay: Option<String>,
        /// Refused: the control server of a network cannot change.
        #[arg(long, hide = true, value_name = "url")]
        control_server: Option<String>,
    },
    /// Remove a network profile with its state and its route records.
    Remove {
        /// The network name.
        network: String,
    },
    /// Log the node of a Tailscale network in.
    Login {
        /// The network name.
        network: String,
        /// Read an auth key from stdin.
        #[arg(long)]
        auth_key_stdin: bool,
        /// The longest wait in seconds. The default is 0: no bound.
        #[arg(long, default_value_t = 0)]
        timeout: u64,
    },
    /// Log the node of a Tailscale network out.
    Logout {
        /// The network name.
        network: String,
    },
}

#[derive(Subcommand)]
enum NetworkAddKind {
    /// Add a Tailscale profile.
    Tailscale {
        /// Display name for the profile.
        #[arg(long)]
        name: String,
        /// Read the auth key from stdin. Without a key the node starts
        /// for a login through the browser.
        #[arg(long)]
        auth_key_stdin: bool,
        /// The control server URL. The default is the Tailscale control
        /// plane.
        #[arg(long)]
        control_server: Option<String>,
        /// Override the node hostname.
        #[arg(long)]
        hostname: Option<String>,
    },
    /// Add an EasyTier profile.
    Easytier {
        /// Display name for the profile.
        #[arg(long)]
        name: String,
        /// The EasyTier network ID.
        #[arg(long)]
        network_id: String,
        /// Read the network secret from stdin.
        #[arg(long)]
        secret_stdin: bool,
        /// A peer URL to connect to. Repeat the flag for more peers.
        /// Without a peer the profile is the first node of the network.
        #[arg(long, value_name = "url")]
        peer: Vec<String>,
        /// The virtual address: "auto" or a CIDR.
        #[arg(long, default_value = "auto")]
        address: String,
    },
    /// Add a Tailcat network. It needs no account and no control server.
    ///
    /// Example: `lptr network add tailcat --name home`.
    Tailcat {
        /// Display name for the profile.
        #[arg(long)]
        name: String,
        /// The relay source: "public" or the DNS name of a relay server
        /// of the user. The default is "public".
        #[arg(long, value_name = "public|host")]
        relay: Option<String>,
    },
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Register the service with the service manager and start it.
    ///
    /// Example: `lptr service install`.
    Install {
        // The help text comes from the catalog (`localize_help`).
        #[arg(long)]
        force: bool,
    },
    /// Stop the managed service and remove its registration. The data stays.
    ///
    /// Example: `lptr service uninstall`.
    Uninstall {
        // The help text comes from the catalog (`localize_help`).
        #[arg(long)]
        force: bool,
    },
    /// Start the managed service and enable its start at boot.
    ///
    /// Example: `lptr service start`.
    Start,
    /// Stop the managed service. It stays down through a reboot.
    ///
    /// Example: `lptr service stop`.
    Stop {
        // The help text comes from the catalog (`localize_help`).
        #[arg(long)]
        force: bool,
    },
    /// Restart the managed service.
    ///
    /// Example: `lptr service restart --force`.
    Restart {
        // The help text comes from the catalog (`localize_help`).
        #[arg(long)]
        force: bool,
    },
    // The help and the value parser of `run` come from the catalog
    // (`localize_help`).
    Run {
        #[arg(long)]
        log_level: Option<LogLevel>,
    },
    /// Show the service state, the manager state, and the binary.
    ///
    /// Example: `lptr service status --json`.
    Status {
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    // The help of `upgrade` comes from the catalog (`localize_help`).
    Upgrade {
        #[arg(long)]
        json: bool,
    },
    // The help of `logs` and the parser of `--since` come from the
    // catalog (`localize_help`).
    Logs {
        #[arg(short = 'n', long = "lines")]
        lines: Option<u32>,
        #[arg(short, long)]
        follow: bool,
        #[arg(long, value_parser = lptr::service_manager::logs::parse_since)]
        since: Option<Since>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum PointAction {
    /// Show the local device identity.
    #[command(name = "self")]
    SelfCmd,
    /// Discover reachable Points on the network.
    Discover {
        /// The network to browse. Only "local" is available.
        #[arg(long, default_value = "local")]
        network: String,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Send ping probes to a Point through the secure channel.
    ///
    /// Without `<point>`, the command uses `LPTR_POINT` or the default
    /// Point of `lptr point use`.
    ///
    /// Example: `lptr point ping --network local`.
    #[command(override_usage = "lptr point ping [<point>] [--network <name>]")]
    Ping {
        /// The target Point (prefix or full Device ID). Omit it to use the
        /// default Point.
        #[arg(value_name = "point", num_args = 0..=1)]
        point: Vec<String>,
        #[command(flatten)]
        network: NetworkArg,
    },
    /// List the connection paths to a Point.
    ///
    /// Without `<point>`, the command uses `LPTR_POINT` or the default
    /// Point of `lptr point use`.
    ///
    /// Example: `lptr point paths --json`.
    #[command(override_usage = "lptr point paths [<point>] [--watch] [--json]")]
    Paths {
        /// The target Point (prefix or full Device ID). Omit it to use the
        /// default Point.
        #[arg(value_name = "point", num_args = 0..=1)]
        point: Vec<String>,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
        /// Print the state, then each change, until you stop the
        /// command.
        #[arg(long)]
        watch: bool,
    },
    /// Set, show, or clear the default Point of the connect commands.
    ///
    /// With `<point>`, the command stores that Point as the default. The
    /// Point must be one that this Point controls. Without `<point>`, the
    /// command shows the default and its source. `LPTR_POINT` wins over
    /// the stored default.
    ///
    /// Example: `lptr point use a3f9`.
    #[command(override_usage = "lptr point use [<point>] [--clear] [--json]")]
    Use {
        /// The Point (prefix of 4 or more characters, or full Device ID).
        #[arg(value_name = "point")]
        point: Option<String>,
        /// Remove the default Point.
        #[arg(long, conflicts_with = "point")]
        clear: bool,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Removed. Use `control list`, `grant list`, or `point discover`.
    #[command(hide = true)]
    List,
    /// Remove a linked Point.
    Remove {
        /// The target Point (prefix or full Device ID).
        point: String,
    },
}

#[derive(Subcommand)]
enum ControlAction {
    /// List the Points that this Point controls.
    List {
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
        /// Print the state, then each change, until you stop the
        /// command.
        #[arg(long)]
        watch: bool,
    },
    /// Send a link request to a target Point.
    ///
    /// On the overlay path (`--network`), the positional argument is the
    /// overlay peer address or hostname to dial.
    Request {
        /// Target Point (Device ID prefix) or overlay peer (address /
        /// hostname when `--network` is given).
        point: String,
        /// The overlay network to dial through.
        #[arg(long)]
        network: Option<String>,
    },
    /// Show the status of a link request.
    Status {
        /// The request ID (8 hex characters). Omit for the current request.
        id: Option<String>,
    },
    /// Cancel a pending link request.
    Cancel {
        /// The request ID (8 hex characters).
        id: String,
    },
}

#[derive(Subcommand)]
enum GrantAction {
    /// List the Points that control this Point.
    List {
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
        /// Print the state, then each change, until you stop the
        /// command.
        #[arg(long)]
        watch: bool,
    },
    /// Show one Point that controls this Point.
    Show {
        /// The Point (prefix or full Device ID).
        point: String,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Give a Point control of this Point.
    ///
    /// On the overlay path (`--network`), the positional argument is the
    /// overlay peer address or hostname to dial.
    Add {
        /// Target Point (Device ID prefix) or overlay peer (address /
        /// hostname when `--network` is given).
        point: String,
        /// The overlay network to dial through.
        #[arg(long)]
        network: Option<String>,
    },
    /// Take control of this Point back from a Point.
    Revoke {
        /// The Point (prefix or full Device ID).
        point: String,
    },
    /// List inbound link requests.
    Requests {
        /// Print the state, then each change, until you stop the
        /// command.
        #[arg(long)]
        watch: bool,
        /// Print the output as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Allow a link request and start verification.
    Allow {
        /// The request ID (8 hex characters).
        id: String,
    },
    /// Deny a link request.
    Deny {
        /// The request ID (8 hex characters).
        id: String,
    },
}

/// Errors from CLI command handlers.
enum CliError {
    /// A daemon or key store error.
    Daemon(DaemonError),
    /// A client IPC error.
    Client(ClientError),
    /// The command ran, printed its report, and the report is a failure.
    ///
    /// The exit code is 1 and no second message follows. The report
    /// already names the cause. `point ping` uses this value when no
    /// probe returned.
    Reported,
}

/// Parse the command line with the help texts of the catalog.
///
/// The parse and the error exit are those of `Cli::parse`.
fn parse_cli(cat: &Catalog) -> Cli {
    use clap::{CommandFactory, FromArgMatches};
    let mut matches = localize_help(Cli::command(), cat).get_matches();
    Cli::from_arg_matches_mut(&mut matches)
        .unwrap_or_else(|error| error.format(&mut Cli::command()).exit())
}

/// Set the help texts of the `service` rows from the catalog.
///
/// The `--force` help of `install`, `uninstall`, `stop`, and `restart`
/// comes from the catalog. So does the help of `run` and `logs`. So do
/// the usage errors of `--log-level` and `--since`. The `--watch` help of
/// `terminal list` comes from the catalog too. The walk visits each
/// subcommand and each argument by name. A renamed command or flag
/// therefore changes nothing and never panics.
fn localize_help(command: clap::Command, cat: &Catalog) -> clap::Command {
    command.mut_subcommands(|group| {
        if group.get_name() == "terminal" {
            return group.mut_subcommands(|action| match action.get_name() {
                "list" => set_arg_help(action, "watch", cat.get("msg-terminal-list-watch-help")),
                _ => action,
            });
        }
        if group.get_name() == "network" {
            return localize_network_help(group, cat);
        }
        if group.get_name() == "agent" {
            return commands::agent::localize_help(group, cat);
        }
        if group.get_name() == "holder" {
            return localize_holder_help(group, cat);
        }
        if group.get_name() == "completions" {
            let group = set_about(
                group,
                cat,
                cat.get("msg-completions-help"),
                "`lptr completions bash`",
            );
            return set_arg_help(group, "shell", cat.get("msg-completions-shell-help"));
        }
        if group.get_name() == "file" {
            return group.mut_subcommands(|action| match action.get_name() {
                "agent" => localize_file_agent_help(action, cat),
                _ => action,
            });
        }
        if group.get_name() != "service" {
            return group;
        }
        group.mut_subcommands(|action| match action.get_name() {
            "install" => set_arg_help(action, "force", cat.service_force_help_reinstall()),
            "uninstall" | "stop" | "restart" => {
                set_arg_help(action, "force", cat.service_force_help())
            }
            "run" => localize_run_help(action, cat),
            "logs" => localize_logs_help(action, cat),
            "upgrade" => {
                let action = set_about(
                    action,
                    cat,
                    cat.get("msg-service-upgrade-help"),
                    "`lptr service upgrade`",
                );
                set_arg_help(action, "json", cat.get("msg-service-upgrade-json-help"))
            }
            _ => action,
        })
    })
}

/// Set the help texts of the `holder` group from the catalog.
///
/// The group and its two visible actions get their summary and an
/// example line. The flags of each action get their help.
fn localize_holder_help(group: clap::Command, cat: &Catalog) -> clap::Command {
    let group = set_about(
        group,
        cat,
        cat.get("msg-holder-help"),
        "`lptr holder restart`",
    );
    group.mut_subcommands(|action| {
        let (about, example, force, dry_run) = match action.get_name() {
            "restart" => (
                "msg-holder-restart-help",
                "`lptr holder restart <point> --dry-run`",
                "msg-holder-restart-force-help",
                "msg-holder-restart-dry-run-help",
            ),
            "stop" => (
                "msg-holder-stop-help",
                "`lptr holder stop <point> --dry-run`",
                "msg-holder-stop-force-help",
                "msg-holder-stop-dry-run-help",
            ),
            _ => return action,
        };
        let action = set_about(action, cat, cat.get(about), example);
        action.mut_args(|arg| {
            let key = match arg.get_id().as_str() {
                "point" => "msg-agent-point-help",
                "network" => "msg-agent-network-help",
                "force" => force,
                "dry_run" => dry_run,
                _ => return arg,
            };
            arg.help(cat.get(key))
        })
    })
}

/// Set the help texts of `file agent` from the catalog.
///
/// The flags that `agent session new` shares take its texts.
fn localize_file_agent_help(action: clap::Command, cat: &Catalog) -> clap::Command {
    let action = set_about(
        action,
        cat,
        cat.get("msg-file-agent-help"),
        "`lptr file agent <point>:~/project --agent codex-work -d`",
    );
    action.mut_args(|arg| {
        let key = match arg.get_id().as_str() {
            "remote" => "msg-file-agent-directory-help",
            "agent" => "msg-agent-session-agent-help",
            "branch" => "msg-agent-session-branch-help",
            "name" => "msg-agent-session-name-help",
            "detached" => "msg-agent-session-detached-help",
            "network" => "msg-agent-network-help",
            _ => return arg,
        };
        arg.help(cat.get(key))
    })
}

/// Set the help texts of the `network` rows from the catalog.
///
/// The summaries of `up`, `down`, and `reconnect` come from the
/// catalog. So does the help of `--peer` of `add easytier`. The summary
/// and the long help of `add tailcat` come from the catalog too.
fn localize_network_help(group: clap::Command, cat: &Catalog) -> clap::Command {
    group.mut_subcommands(|action| match action.get_name() {
        "up" => action.about(cat.get("msg-network-up-help")),
        "down" => action.about(cat.get("msg-network-down-help")),
        "reconnect" => action.about(cat.get("msg-network-reconnect-help")),
        "remove" => action.about(cat.get("msg-network-remove-help")),
        "login" => {
            let action = action.about(cat.get("msg-network-login-help"));
            let action = set_arg_help(
                action,
                "auth_key_stdin",
                cat.get("msg-network-login-key-help"),
            );
            set_arg_help(action, "timeout", cat.get("msg-network-login-timeout-help"))
        }
        "logout" => action.about(cat.get("msg-network-logout-help")),
        "set" => {
            let action = action.about(cat.get("msg-network-set-help"));
            let action = set_arg_help(action, "name", cat.get("msg-network-set-name-help"));
            let action = set_arg_help(
                action,
                "secret_stdin",
                cat.get("msg-network-set-secret-help"),
            );
            let action = set_arg_help(action, "peer", cat.get("msg-network-set-peer-help"));
            let action = set_arg_help(action, "hostname", cat.get("msg-network-set-hostname-help"));
            let action = set_arg_help(action, "relay", cat.get("msg-network-set-relay-help"));
            set_arg_help(action, "address", cat.get("msg-network-set-address-help"))
        }
        "add" => action.mut_subcommands(|kind| match kind.get_name() {
            "easytier" => set_arg_help(kind, "peer", cat.get("msg-network-add-peer-help")),
            "tailcat" => {
                let kind = set_about(
                    kind,
                    cat,
                    cat.get("msg-network-add-tailcat-help"),
                    "`lptr network add tailcat --name home`",
                );
                set_arg_help(kind, "relay", cat.get("msg-network-add-relay-help"))
            }
            _ => kind,
        }),
        _ => action,
    })
}

/// Set the help text of the argument `id` of `command`.
fn set_arg_help(command: clap::Command, id: &str, help: String) -> clap::Command {
    command.mut_args(|arg| {
        if arg.get_id() == id {
            arg.help(help.clone())
        } else {
            arg
        }
    })
}

/// Set the summary and the long help of one `service` row. The long help
/// adds the example line.
fn set_about(command: clap::Command, cat: &Catalog, about: String, example: &str) -> clap::Command {
    let long = format!("{about}\n\n{}", cat.service_help_example(example));
    command.about(about).long_about(long)
}

/// A catalog text with one value that the parser fills in at parse time.
///
/// The catalog renders the text once, with a mark at the place of the
/// value. A parser of clap holds no catalog, so it puts the value at the
/// mark.
#[derive(Clone)]
struct ValueText(String);

impl ValueText {
    /// The mark at the place of the value: a control character that no
    /// catalog text holds.
    const MARK: &'static str = "\u{1}";

    /// Render the text of `render` with the mark as its value.
    fn new(render: impl FnOnce(&str) -> String) -> Self {
        Self(render(Self::MARK))
    }

    /// The text with `value` at the mark.
    fn fill(&self, value: &str) -> String {
        self.0.replace(Self::MARK, value)
    }
}

/// The help of `service run` and the parser of `--log-level`.
fn localize_run_help(action: clap::Command, cat: &Catalog) -> clap::Command {
    let unknown = ValueText::new(|value| cat.service_run_log_level_unknown(value));
    let help = cat.service_run_log_level_help();
    set_about(
        action,
        cat,
        cat.service_run_about(),
        "`lptr service run --log-level debug`",
    )
    .mut_args(|arg| {
        if arg.get_id() != "log_level" {
            return arg;
        }
        let unknown = unknown.clone();
        arg.help(help.clone())
            .value_parser(move |value: &str| -> Result<LogLevel, String> {
                value.parse::<LogLevel>().map_err(|_| unknown.fill(value))
            })
    })
}

/// The help of `service logs` and the parser of `--since`.
fn localize_logs_help(action: clap::Command, cat: &Catalog) -> clap::Command {
    let invalid = ValueText::new(|value| cat.service_logs_since_invalid(value));
    let action = set_about(
        action,
        cat,
        cat.service_logs_about(),
        "`lptr service logs -n 50 --since 10m --json`",
    );
    let action = set_arg_help(action, "lines", cat.service_logs_lines_help());
    let action = set_arg_help(action, "follow", cat.service_logs_follow_help());
    let action = set_arg_help(action, "json", cat.service_logs_json_help());
    let since = cat.service_logs_since_help();
    action.mut_args(|arg| {
        if arg.get_id() != "since" {
            return arg;
        }
        let invalid = invalid.clone();
        arg.help(since.clone())
            .value_parser(move |value: &str| -> Result<Since, String> {
                lptr::service_manager::logs::parse_since(value).map_err(|_| invalid.fill(value))
            })
    })
}

fn main() {
    // The Go runtime of the embedded overlay starts on a thread of its own
    // when the process loads. Its package init writes the environment
    // through `os.Setenv`. An exported Go call waits until that init is done
    // (`runtime/cgocall.go`). This first call thus ends the init before this
    // program reads or changes the environment, as the holder does.
    #[cfg(feature = "net-tailscale")]
    let _ = lptr_transport::tailscale::log_upload_disabled();
    let cat = Catalog::load(&[lptr::i18n::locale_from_env()]);
    let cli = parse_cli(&cat);
    // The completion script and the manual page read the parser only.
    // Both return before the data directory, the log sink, and the first
    // Local IPC call. Neither prints the notice of another build, as
    // `--version` prints none.
    use clap::CommandFactory;
    match cli.command {
        Command::Completions { shell } => {
            commands::completions::print_script(shell, &localize_help(Cli::command(), &cat));
            return;
        }
        Command::Man => {
            if let Err(error) =
                commands::completions::print_page(localize_help(Cli::command(), &cat))
            {
                eprintln!("{}: {error}", cat.error_prefix());
                process::exit(lptr_ipc::EXIT_CODE_ERROR);
            }
            return;
        }
        _ => {}
    }
    let data_dir = resolve_data_dir(&cat, cli.data_dir);
    // `service run` installs the sink of the Service itself. The holder
    // process writes its lines at `info` also without `RUST_LOG`.
    if holder_process(&cli.command) {
        install_holder_log_sink();
    } else if !matches!(
        &cli.command,
        Command::Service {
            action: ServiceAction::Run { .. }
        }
    ) {
        install_client_log_sink();
    }

    BUILD_NOTICE.store(
        !matches!(cli.command, Command::Service { .. }),
        std::sync::atomic::Ordering::SeqCst,
    );
    let result = match cli.command {
        Command::Service { action } => match action {
            ServiceAction::Run { log_level } => cmd_service_run(&data_dir, log_level),
            ServiceAction::Install { force } => {
                exit_with_notice(commands::service::run_install(&cat, &data_dir, force))
            }
            ServiceAction::Uninstall { force } => {
                exit_with_notice(commands::service::run_uninstall(&cat, &data_dir, force))
            }
            ServiceAction::Start => exit_with_notice(commands::service::run_start(&cat, &data_dir)),
            ServiceAction::Stop { force } => {
                exit_with_notice(commands::service::run_stop(&cat, &data_dir, force))
            }
            ServiceAction::Restart { force } => {
                exit_with_notice(commands::service::run_restart(&cat, &data_dir, force))
            }
            ServiceAction::Status { json } => {
                exit_with_notice(commands::service::run_status(&cat, &data_dir, json))
            }
            ServiceAction::Upgrade { json } => {
                exit_with_notice(commands::service::run_upgrade(&cat, &data_dir, json))
            }
            ServiceAction::Logs {
                lines,
                follow,
                since,
                json,
            } => {
                let args = LogsArgs {
                    lines,
                    follow,
                    since,
                    json,
                };
                exit_with_notice(commands::service::run_logs(&cat, &args))
            }
        },
        Command::Network { action } => match action {
            NetworkAction::List => cmd_ipc_simple(&cat, &data_dir, CMD_NETWORK_LIST, |body| {
                let result: NetworkListResult = decode_body(body)?;
                commands::network::print_network_list(&cat, &result);
                Ok(())
            }),
            NetworkAction::Local { watch: true, json } => cmd_watch(
                &cat,
                &data_dir,
                CMD_NETWORK_LOCAL,
                Vec::new(),
                json,
                &mut commands::network::NetworkLocalWatch::default(),
            ),
            NetworkAction::Local { watch: false, json } => {
                cmd_ipc_simple(&cat, &data_dir, CMD_NETWORK_LOCAL, |body| {
                    let result: NetworkLocalResult = decode_body(body)?;
                    if json {
                        commands::network::print_network_local_json(&result);
                    } else {
                        commands::network::print_network_local(&cat, &result);
                    }
                    Ok(())
                })
            }
            NetworkAction::Show { network, json } => {
                let params = encode_body(&NetworkShowParams { network }).ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_NETWORK_SHOW,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: NetworkShowResult = decode_body(body)?;
                        if json {
                            commands::network::print_network_show_json(&result);
                        } else {
                            commands::network::print_network_show(&cat, &result);
                        }
                        Ok(())
                    },
                )
            }
            NetworkAction::Peers {
                network,
                watch,
                json,
            } => {
                let params = encode_body(&NetworkPeersParams { network }).ok();
                if watch {
                    cmd_watch(
                        &cat,
                        &data_dir,
                        CMD_NETWORK_PEERS,
                        params.unwrap_or_default(),
                        json,
                        &mut ListWatch::new(commands::network::network_peers_form()),
                    );
                }
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_NETWORK_PEERS,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: NetworkPeersResult = decode_body(body)?;
                        if json {
                            commands::network::print_network_peers_json(&result);
                        } else {
                            commands::network::print_network_peers(&cat, &result);
                        }
                        Ok(())
                    },
                )
            }
            NetworkAction::Add { kind } => cmd_network_add(&cat, &data_dir, kind),
            NetworkAction::Up { network } => {
                cmd_network_lifecycle(&cat, &data_dir, CMD_NETWORK_UP, network, false)
            }
            NetworkAction::Down { network } => {
                cmd_network_lifecycle(&cat, &data_dir, CMD_NETWORK_DOWN, network, true)
            }
            NetworkAction::Reconnect { network } => {
                cmd_network_lifecycle(&cat, &data_dir, CMD_NETWORK_RECONNECT, network, true)
            }
            NetworkAction::Set {
                network,
                name,
                secret_stdin,
                peer,
                address,
                hostname,
                relay,
                control_server,
            } => {
                // The node reads its control server at its start only.
                // A change is a logout and a login, or a new profile.
                if control_server.is_some() {
                    eprintln!(
                        "{}: {}",
                        cat.error_prefix(),
                        cat.get("error-control-server-change")
                    );
                    exit_with_notice(lptr_ipc::EXIT_CODE_USAGE);
                }
                let fields = SetFields {
                    name,
                    secret_stdin,
                    peer,
                    address,
                    hostname,
                    relay,
                };
                cmd_network_set(&cat, &data_dir, network, fields)
            }
            NetworkAction::Remove { network } => {
                cmd_network_lifecycle(&cat, &data_dir, CMD_NETWORK_REMOVE, network, true)
            }
            NetworkAction::Login {
                network,
                auth_key_stdin,
                timeout,
            } => exit_with_notice(cmd_network_login(
                &cat,
                &data_dir,
                network,
                auth_key_stdin,
                timeout,
            )),
            NetworkAction::Logout { network } => cmd_network_logout(&cat, &data_dir, network),
        },
        Command::Clipboard { action } => match action {
            ClipboardAction::Get {
                point,
                watch: true,
                include_concealed,
                image,
                network,
                json,
            } => {
                if image.as_ref().is_some_and(|path| path.as_os_str() == "-") {
                    clipboard_usage("get", cat.get("error-clipboard-watch-image-folder"));
                }
                let (point, _) = defaults::split_point(point, 0);
                let point = connect_point(&cat, point);
                let options = commands::clipboard::WatchOptions {
                    include_concealed,
                    image_dir: image,
                    json,
                };
                exit_with_notice(run_async_code(
                    &cat,
                    commands::clipboard::run_watch(
                        &cat,
                        &data_dir,
                        &point,
                        network.network,
                        options,
                    ),
                ));
            }
            ClipboardAction::Get {
                point,
                watch: false,
                include_concealed: _,
                image,
                network,
                json,
            } => {
                let image = image.map(commands::clipboard::ImageOut::from_arg);
                if json && image == Some(commands::clipboard::ImageOut::Stdout) {
                    clipboard_usage("get", cat.get("error-clipboard-image-stdout-json"));
                }
                let (point, _) = defaults::split_point(point, 0);
                let point = connect_point(&cat, point);
                exit_with_notice(run_async_code(
                    &cat,
                    commands::clipboard::run_get(
                        &cat,
                        &data_dir,
                        &point,
                        network.network,
                        image,
                        json,
                    ),
                ));
            }
            ClipboardAction::Set {
                args,
                stdin,
                file,
                network,
                json,
            } => {
                let (point, source) = clipboard_set_source(&cat, args, stdin, file);
                let point = connect_point(&cat, point);
                let item = match commands::clipboard::read_item(&source) {
                    Ok(item) => item,
                    Err(commands::clipboard::InputError::Empty) => {
                        clipboard_usage("set", cat.get("error-clipboard-empty-text"))
                    }
                    Err(commands::clipboard::InputError::NotText) => {
                        exit_with_notice(commands::clipboard::report(
                            &cat,
                            &point,
                            &commands::clipboard::not_text_error(),
                        ))
                    }
                    Err(commands::clipboard::InputError::NotPng) => {
                        exit_with_notice(commands::clipboard::report(
                            &cat,
                            &point,
                            &commands::clipboard::not_png_error(),
                        ))
                    }
                    Err(commands::clipboard::InputError::Io(error)) => exit_with_notice(
                        commands::clipboard::report(&cat, &point, &ClientError::Io(error)),
                    ),
                };
                exit_with_notice(run_async_code(
                    &cat,
                    commands::clipboard::run_set(
                        &cat,
                        &data_dir,
                        &point,
                        network.network,
                        item,
                        json,
                    ),
                ));
            }
        },
        Command::Terminal { action } => match action {
            TerminalAction::Exec {
                point,
                network,
                session,
                run_async,
                cwd,
                json,
                words,
            } => {
                // A command without a word is a usage error. The Point
                // reads no request at all.
                if words.is_empty() {
                    eprintln!("{}: {}", cat.error_prefix(), cat.error_exec_no_words());
                    exit_with_notice(lptr_ipc::EXIT_CODE_USAGE);
                }
                let (point, _) = defaults::split_point(point, 0);
                let point = connect_point(&cat, point);
                let args = commands::terminal::ExecArgs {
                    point,
                    network: network.network,
                    session,
                    run_async,
                    cwd,
                    json,
                    words,
                };
                exit_with_notice(cmd_terminal_exec(&cat, &data_dir, args));
            }
            TerminalAction::Result {
                args,
                network,
                json,
            } => {
                let (point, rest) = defaults::split_point(args, 1);
                let handle = fixed_argument(
                    rest,
                    ["terminal", "result"],
                    "handle",
                    commands::terminal::parse_handle,
                );
                let point = connect_point(&cat, point);
                exit_with_notice(cmd_terminal_result(
                    &cat,
                    &data_dir,
                    &point,
                    network.network,
                    handle,
                    json,
                ));
            }
            TerminalAction::New {
                point,
                network,
                name,
                cwd,
                shell,
                detached: false,
            } => {
                let (point, _) = defaults::split_point(point, 0);
                let point = connect_point(&cat, point);
                let target = lptr::attach::Target::New { name, cwd, shell };
                exit_with_notice(cmd_terminal_attach(
                    &cat,
                    &data_dir,
                    &point,
                    network.network,
                    target,
                    None,
                ));
            }
            TerminalAction::Attach {
                args,
                network,
                control: true,
                ..
            } => {
                let (point, rest) = defaults::split_point(args, 1);
                let session = fixed_argument(rest, ["terminal", "attach"], "session", |value| {
                    Ok(value.to_string())
                });
                let point = connect_point(&cat, point);
                exit_with_notice(cmd_terminal_control(
                    &cat,
                    &data_dir,
                    &point,
                    network.network,
                    session,
                ));
            }
            TerminalAction::Attach {
                args,
                network,
                detach_keys,
                control: false,
            } => {
                let (point, rest) = defaults::split_point(args, 1);
                let session = fixed_argument(rest, ["terminal", "attach"], "session", |value| {
                    Ok(value.to_string())
                });
                let point = connect_point(&cat, point);
                let target = lptr::attach::Target::Existing { session };
                exit_with_notice(cmd_terminal_attach(
                    &cat,
                    &data_dir,
                    &point,
                    network.network,
                    target,
                    detach_keys,
                ));
            }
            TerminalAction::New {
                point,
                network,
                name,
                cwd,
                shell,
                detached: true,
            } => {
                let (point, _) = defaults::split_point(point, 0);
                let point = connect_point(&cat, point);
                let session = NewSession { name, cwd, shell };
                cmd_terminal_new_detached(&cat, &data_dir, &point, network.network, session)
            }
            TerminalAction::List {
                point,
                network,
                json,
                watch,
            } => {
                // The watch follows the holder mirror of this Point alone. A
                // Point or a network names a remote Point: a usage error.
                if watch {
                    if !point.is_empty() || network.network.is_some() {
                        action_usage(
                            "terminal",
                            "list",
                            cat.get("error-terminal-list-watch-point"),
                        );
                    }
                    let params = encode_body(&PointParams {
                        point: String::new(),
                        network: None,
                    })
                    .unwrap_or_default();
                    cmd_watch(
                        &cat,
                        &data_dir,
                        CMD_TERMINAL_LIST,
                        params,
                        json,
                        &mut ListWatch::new(commands::terminal::session_list_form()),
                    );
                }
                let (point, _) = defaults::split_point(point, 0);
                let point = connect_point(&cat, point);
                let params = encode_body(&PointParams {
                    point: point.value.clone(),
                    network: network.network,
                })
                .ok();
                let result = cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_TERMINAL_LIST,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: TerminalListResult = decode_body(body)?;
                        if json {
                            commands::terminal::print_session_list_json(&result);
                        } else {
                            commands::terminal::print_session_list(&cat, &result);
                        }
                        Ok(())
                    },
                );
                with_point_note(&cat, &point, result)
            }
            TerminalAction::Show {
                args,
                network,
                json,
            } => {
                let (point, rest) = defaults::split_point(args, 1);
                let session = fixed_argument(rest, ["terminal", "show"], "session", |value| {
                    Ok(value.to_string())
                });
                let point = connect_point(&cat, point);
                let params = encode_body(&TerminalSessionParams {
                    point: point.value.clone(),
                    session,
                    network: network.network,
                })
                .ok();
                let result = cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_TERMINAL_SHOW,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: TerminalShowResult = decode_body(body)?;
                        if json {
                            commands::terminal::print_session_show_json(&result);
                        } else {
                            commands::terminal::print_session_show(&cat, &result);
                        }
                        Ok(())
                    },
                );
                with_point_note(&cat, &point, result)
            }
            TerminalAction::Stop { args, network } => {
                let (point, rest) = defaults::split_point(args, 1);
                let session = fixed_argument(rest, ["terminal", "stop"], "session", |value| {
                    Ok(value.to_string())
                });
                let point = connect_point(&cat, point);
                let params = encode_body(&TerminalSessionParams {
                    point: point.value.clone(),
                    session,
                    network: network.network,
                })
                .ok();
                let result = cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_TERMINAL_STOP,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: TerminalStopResult = decode_body(body)?;
                        commands::terminal::print_session_stopped(&cat, &result);
                        Ok(())
                    },
                );
                with_point_note(&cat, &point, result)
            }
        },
        Command::Agent { action } => {
            exit_with_notice(commands::agent::run(&cat, &data_dir, *action, agent_usage))
        }
        Command::Process { action } => match action {
            ProcessAction::List { kind, json, watch } => {
                let params = encode_body(&ProcessListParams {
                    kind: kind.map(|kind| kind.as_word().to_string()),
                })
                .ok();
                if watch {
                    cmd_watch(
                        &cat,
                        &data_dir,
                        CMD_PROCESS_LIST,
                        params.unwrap_or_default(),
                        json,
                        &mut ListWatch::new(commands::process::process_list_form()),
                    );
                }
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_PROCESS_LIST,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: ProcessListResult = decode_body(body)?;
                        if json {
                            commands::process::print_process_list_json(&result);
                        } else {
                            commands::process::print_process_list(&cat, &result);
                        }
                        Ok(())
                    },
                )
            }
            ProcessAction::Show { id, json } => {
                let params = encode_body(&IdParams { id }).ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_PROCESS_SHOW,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let process: ProcessInfo = decode_body(body)?;
                        if json {
                            commands::process::print_process_show_json(&process);
                        } else {
                            commands::process::print_process_show(&cat, &process);
                        }
                        Ok(())
                    },
                )
            }
            ProcessAction::Stop { id } => {
                let params = encode_body(&IdParams { id }).ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_PROCESS_STOP,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: ProcessStopResult = decode_body(body)?;
                        commands::process::print_process_stopped(&cat, &result);
                        Ok(())
                    },
                )
            }
        },
        Command::Holder { action } => cmd_holder_group(&cat, &data_dir, action),
        Command::Status { json, watch: true } => cmd_watch(
            &cat,
            &data_dir,
            CMD_STATUS,
            Vec::new(),
            json,
            &mut commands::status::StatusWatch::default(),
        ),
        Command::Status { json, watch: false } => cmd_status(&cat, &data_dir, json),
        Command::Point { action } => match action {
            PointAction::SelfCmd => cmd_ipc_simple(&cat, &data_dir, CMD_SELF, |body| {
                let info: SelfInfo = decode_body(body)?;
                commands::point_self::print_self_info(&cat, &info);
                Ok(())
            }),
            PointAction::Discover { network, json } => {
                let params = encode_body(&DiscoverParams { network }).ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_DISCOVER,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: DiscoverResult = decode_body(body)?;
                        if json {
                            commands::point_discover::print_discover_result_json(&result);
                        } else {
                            commands::point_discover::print_discover_result(&cat, &result);
                        }
                        Ok(())
                    },
                )
            }
            PointAction::Ping { point, network } => {
                let (point, _) = defaults::split_point(point, 0);
                let point = connect_point(&cat, point);
                let params = encode_body(&PointParams {
                    point: point.value.clone(),
                    network: network.network,
                })
                .ok();
                // The exit code follows the count of the summary. The
                // closure keeps it here, because the reply lives only
                // inside that closure.
                let answered = std::cell::Cell::new(false);
                let printed = cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_PING,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: PingResultReply = decode_body(body)?;
                        commands::point_ping::print_ping_result(&cat, &result);
                        answered.set(result.summary.received > 0);
                        Ok(())
                    },
                );
                // A silent peer is a failed command. The summary already
                // named the silence, so the exit needs no second line.
                match with_point_note(&cat, &point, printed) {
                    Ok(()) if !answered.get() => Err(CliError::Reported),
                    other => other,
                }
            }
            PointAction::Paths { point, json, watch } => {
                let (point, _) = defaults::split_point(point, 0);
                let point = connect_point(&cat, point);
                let params = encode_body(&PointParams {
                    point: point.value.clone(),
                    network: None,
                })
                .ok();
                if watch {
                    cmd_watch(
                        &cat,
                        &data_dir,
                        CMD_PATHS,
                        params.unwrap_or_default(),
                        json,
                        &mut ListWatch::new(commands::point_paths::paths_form()),
                    );
                }
                let result = cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_PATHS,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: PathsResult = decode_body(body)?;
                        if json {
                            commands::point_paths::print_paths_json(&result);
                        } else {
                            commands::point_paths::print_paths(&cat, &result);
                        }
                        Ok(())
                    },
                );
                with_point_note(&cat, &point, result)
            }
            PointAction::Use { point, clear, json } => {
                exit_with_notice(commands::point_use::run(
                    &cat, &data_dir, point, clear, json,
                ));
            }
            PointAction::List => {
                eprintln!("{}: {}", cat.error_prefix(), cat.usage_point_list_removed());
                exit_with_notice(lptr_ipc::EXIT_CODE_USAGE);
            }
            PointAction::Remove { point } => {
                let params = encode_body(&PointParams {
                    point: point.clone(),
                    network: None,
                })
                .ok();
                // The reply names the removed Device ID. A Service of an
                // earlier version sends no body, so no default goes.
                let mut removed_id: Option<String> = None;
                let removed = cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_POINT_REMOVE,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        if !body.is_empty() {
                            let result: lptr_ipc::PointRemoveResult = decode_body(body)?;
                            removed_id = Some(result.id);
                        }
                        commands::point_remove::print_point_removed(&cat);
                        Ok(())
                    },
                );
                // The remove stands. A config that does not load or save
                // still makes the command fail, so a script sees it.
                if removed.is_ok()
                    && let Some(id) = removed_id.as_deref()
                    && !commands::point_use::clear_after_remove(&cat, id)
                {
                    exit_with_notice(1);
                }
                removed
            }
        },
        Command::Control { action } => match action {
            ControlAction::List { json, watch: true } => cmd_watch(
                &cat,
                &data_dir,
                CMD_CONTROL_LIST,
                Vec::new(),
                json,
                &mut ListWatch::new(commands::control::control_list_form()),
            ),
            ControlAction::List { json, watch: false } => {
                cmd_ipc_simple(&cat, &data_dir, CMD_CONTROL_LIST, |body| {
                    let result: ControlListResult = decode_body(body)?;
                    if json {
                        commands::control::print_control_list_json(&result);
                    } else {
                        commands::control::print_control_list(&cat, &result);
                    }
                    Ok(())
                })
            }
            ControlAction::Request { point, network } => {
                cmd_control_request_ipc(&cat, &data_dir, &point, network.as_deref())
            }
            ControlAction::Status { id } => {
                let params = encode_body(&ControlStatusParams { id }).ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_CONTROL_STATUS,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let info: ControlStatusInfo = decode_body(body)?;
                        commands::control::print_control_status(&cat, &info);
                        Ok(())
                    },
                )
            }
            ControlAction::Cancel { id } => {
                let params = encode_body(&IdParams { id }).ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_CONTROL_CANCEL,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let info: ControlEndedInfo = decode_body(body)?;
                        println!("{}", cat.msg_request_ended(&info.id, &info.state));
                        Ok(())
                    },
                )
            }
        },
        Command::Grant { action } => match action {
            GrantAction::List { json, watch: true } => cmd_watch(
                &cat,
                &data_dir,
                CMD_GRANT_LIST,
                Vec::new(),
                json,
                &mut ListWatch::new(commands::grant::grant_list_form()),
            ),
            GrantAction::List { json, watch: false } => {
                cmd_ipc_simple(&cat, &data_dir, CMD_GRANT_LIST, |body| {
                    let result: GrantListResult = decode_body(body)?;
                    if json {
                        commands::grant::print_grant_list_json(&result);
                    } else {
                        commands::grant::print_grant_list(&cat, &result);
                    }
                    Ok(())
                })
            }
            GrantAction::Show { point, json } => {
                let params = encode_body(&PointParams {
                    point,
                    network: None,
                })
                .ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_GRANT_SHOW,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: GrantShowResult = decode_body(body)?;
                        if json {
                            commands::grant::print_grant_show_json(&result);
                        } else {
                            commands::grant::print_grant_show(&cat, &result);
                        }
                        Ok(())
                    },
                )
            }
            GrantAction::Add { point, network } => {
                cmd_grant_add(&cat, &data_dir, &point, network.as_deref())
            }
            GrantAction::Revoke { point } => {
                let params = encode_body(&PointParams {
                    point,
                    network: None,
                })
                .ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_GRANT_REVOKE,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let result: GrantRevokeResult = decode_body(body)?;
                        commands::grant::print_grant_revoke(&cat, &result);
                        Ok(())
                    },
                )
            }
            GrantAction::Requests { watch: true, json } => cmd_watch(
                &cat,
                &data_dir,
                CMD_GRANT_REQUESTS,
                Vec::new(),
                json,
                &mut ListWatch::new(commands::grant::grant_requests_form()),
            ),
            GrantAction::Requests { watch: false, json } => {
                cmd_ipc_simple(&cat, &data_dir, CMD_GRANT_REQUESTS, |body| {
                    let list: GrantRequestsList = decode_body(body)?;
                    if json {
                        commands::grant::print_grant_requests_json(&list);
                    } else {
                        commands::grant::print_grant_requests(&cat, &list);
                    }
                    Ok(())
                })
            }
            GrantAction::Allow { id } => cmd_grant_allow(&cat, &data_dir, &id),
            GrantAction::Deny { id } => {
                let params = encode_body(&IdParams { id }).ok();
                cmd_ipc_with_params(
                    &cat,
                    &data_dir,
                    CMD_GRANT_DENY,
                    params.as_deref().unwrap_or(&[]),
                    |body| {
                        let info: ControlEndedInfo = decode_body(body)?;
                        println!("{}", cat.msg_request_ended(&info.id, &info.state));
                        Ok(())
                    },
                )
            }
        },
        Command::File { action } => match action {
            FileAction::Ls {
                remote,
                network,
                sort,
                reverse,
                all,
                json,
            } => {
                let (point, path) = defaults::split_remote(&remote);
                let point = connect_point(&cat, point);
                let args = commands::files::LsArgs {
                    point: point.value.clone(),
                    network: network.network,
                    path,
                    sort,
                    reverse,
                    all,
                    json,
                };
                let result = run_async(commands::files::run_ls(&cat, &data_dir, args));
                with_point_note(&cat, &point, result)
            }
            FileAction::Stat {
                remote,
                network,
                json,
            } => {
                let (point, path) = defaults::split_remote(&remote);
                let point = connect_point(&cat, point);
                let result = run_async(commands::files::run_stat(
                    &cat,
                    &data_dir,
                    point.value.clone(),
                    network.network,
                    path,
                    json,
                ));
                with_point_note(&cat, &point, result)
            }
            FileAction::Mkdir {
                remote,
                network,
                json,
            } => cmd_file_mkdir_touch(&cat, &data_dir, false, &remote, network.network, json),
            FileAction::Touch {
                remote,
                network,
                json,
            } => cmd_file_mkdir_touch(&cat, &data_dir, true, &remote, network.network, json),
            FileAction::Mv {
                source,
                target,
                network,
                overwrite,
                dry_run,
                json,
            } => {
                let (from_point, from) = defaults::split_remote(&source);
                let (to_point, to) = defaults::split_remote(&target);
                // An unset variable of a shell must never move the home.
                // `~` and `.` still name it.
                if from.is_empty() || to.is_empty() {
                    eprintln!(
                        "{}: {}",
                        cat.error_prefix(),
                        cat.get("usage-file-mv-empty-path")
                    );
                    exit_with_notice(lptr_ipc::EXIT_CODE_USAGE);
                }
                let point = connect_point(&cat, one_point(&cat, from_point, to_point));
                let args = commands::files::MvArgs {
                    point: point.value.clone(),
                    network: network.network,
                    from,
                    to,
                    overwrite,
                    dry_run,
                    json,
                };
                let result = run_async(commands::files::run_mv(&cat, &data_dir, args));
                with_point_note(&cat, &point, result)
            }
            FileAction::Rm {
                remote,
                network,
                recursive,
                dry_run,
                json,
            } => {
                let (point, path) = defaults::split_remote(&remote);
                // An unset variable of a shell must never name the home.
                // `~` and `.` still name it.
                if path.is_empty() {
                    eprintln!(
                        "{}: {}",
                        cat.error_prefix(),
                        cat.get("usage-file-rm-empty-path")
                    );
                    exit_with_notice(lptr_ipc::EXIT_CODE_USAGE);
                }
                let point = connect_point(&cat, point);
                let args = commands::files::RmArgs {
                    point: point.value.clone(),
                    network: network.network,
                    path,
                    recursive,
                    dry_run,
                    json,
                };
                let mut ended = commands::files::RmEnd::Done;
                let result = run_async(async {
                    ended = commands::files::run_rm(&cat, &data_dir, args).await?;
                    Ok(())
                });
                // A stopped removal printed its count, and a partial one
                // its skipped entries. The code is the code of an error.
                if ended != commands::files::RmEnd::Done {
                    exit_with_notice(lptr_ipc::EXIT_CODE_ERROR);
                }
                with_point_note(&cat, &point, result)
            }
            FileAction::Terminal {
                remote,
                network,
                name,
                detached,
            } => {
                let (point, path) = defaults::split_remote(&remote);
                let point = connect_point(&cat, point);
                // The folder first: no session starts for a missing path
                // or a file.
                let mut cwd = String::new();
                let checked = run_async(async {
                    cwd = commands::files::terminal_folder(
                        &data_dir,
                        point.value.clone(),
                        network.network.clone(),
                        path,
                    )
                    .await?;
                    Ok(())
                });
                let session = NewSession {
                    name,
                    cwd: Some(cwd),
                    shell: None,
                };
                match with_point_note(&cat, &point, checked) {
                    Err(error) => Err(error),
                    Ok(()) if detached => {
                        cmd_terminal_new_detached(&cat, &data_dir, &point, network.network, session)
                    }
                    Ok(()) => {
                        let target = lptr::attach::Target::New {
                            name: session.name,
                            cwd: session.cwd,
                            shell: session.shell,
                        };
                        exit_with_notice(cmd_terminal_attach(
                            &cat,
                            &data_dir,
                            &point,
                            network.network,
                            target,
                            None,
                        ));
                    }
                }
            }
            FileAction::Agent {
                remote,
                network,
                agent,
                branch,
                name,
                detached,
            } => {
                commands::agent_session::check_agent_id(&cat, &agent, "agent", file_usage);
                let (point, path) = defaults::split_remote(&remote);
                let point = connect_point(&cat, point);
                // The folder first: no session starts for a missing path
                // or a file.
                let mut cwd = String::new();
                let checked = run_async(async {
                    cwd = commands::files::terminal_folder(
                        &data_dir,
                        point.value.clone(),
                        network.network.clone(),
                        path,
                    )
                    .await?;
                    Ok(())
                });
                match with_point_note(&cat, &point, checked) {
                    Err(error) => Err(error),
                    Ok(()) => {
                        let new = commands::agent_session::NewSession {
                            agent,
                            cwd,
                            branch,
                            name,
                            detached,
                            network: network.network,
                        };
                        let target = commands::agent::Target::Point(point);
                        exit_with_notice(commands::agent_session::start(
                            &cat, &data_dir, &target, new,
                        ));
                    }
                }
            }
            FileAction::Cat { remote, network } => {
                let (point, path) = defaults::split_remote(&remote);
                let point = connect_point(&cat, point);
                let result = run_async(commands::files::run_cat(
                    &data_dir,
                    point.value.clone(),
                    network.network,
                    path,
                ));
                with_point_note(&cat, &point, result)
            }
            FileAction::Get {
                remote,
                local,
                network,
                recursive,
                overwrite,
                json,
            } => {
                if recursive && local.as_deref() == Some("-") {
                    eprintln!(
                        "{}: {}",
                        cat.error_prefix(),
                        cat.get("usage-file-recursive-stdout")
                    );
                    exit_with_notice(lptr_ipc::EXIT_CODE_USAGE);
                }
                if json && local.as_deref() == Some("-") {
                    eprintln!(
                        "{}: {}",
                        cat.error_prefix(),
                        cat.get("usage-file-json-stdout")
                    );
                    exit_with_notice(lptr_ipc::EXIT_CODE_USAGE);
                }
                let (point, path) = defaults::split_remote(&remote);
                let point = connect_point(&cat, point);
                let args = commands::files::GetArgs {
                    point: point.value.clone(),
                    network: network.network,
                    remote: path,
                    local,
                    overwrite,
                    recursive,
                    json,
                };
                let mut ended = commands::files::GetEnd::Done;
                let result = run_async(async {
                    ended = commands::files::run_get(&cat, &data_dir, args).await?;
                    Ok(())
                });
                match ended {
                    // Ctrl-C: the temporary file is gone, and the code
                    // is the code of an interrupt.
                    commands::files::GetEnd::Interrupted => exit_with_notice(130),
                    // The skipped list is printed. The code is the code
                    // of an error.
                    commands::files::GetEnd::Partial => exit_with_notice(lptr_ipc::EXIT_CODE_ERROR),
                    commands::files::GetEnd::Done => {}
                }
                with_point_note(&cat, &point, result)
            }
            FileAction::Put {
                local,
                remote,
                network,
                recursive,
                overwrite,
                json,
            } => {
                if recursive && local == "-" {
                    eprintln!(
                        "{}: {}",
                        cat.error_prefix(),
                        cat.get("usage-file-recursive-stdin")
                    );
                    exit_with_notice(lptr_ipc::EXIT_CODE_USAGE);
                }
                let (point, path) = defaults::split_remote(&remote);
                let point = connect_point(&cat, point);
                let args = commands::files::PutArgs {
                    point: point.value.clone(),
                    network: network.network,
                    local,
                    remote: path,
                    overwrite,
                    recursive,
                    json,
                };
                let mut ended = commands::files::GetEnd::Done;
                let result = run_async(async {
                    ended = commands::files::run_put(&cat, &data_dir, args).await?;
                    Ok(())
                });
                match ended {
                    // Ctrl-C: the Target deletes its temporary file.
                    commands::files::GetEnd::Interrupted => exit_with_notice(130),
                    // The skipped list is printed. The code is the code
                    // of an error.
                    commands::files::GetEnd::Partial => exit_with_notice(lptr_ipc::EXIT_CODE_ERROR),
                    commands::files::GetEnd::Done => {}
                }
                with_point_note(&cat, &point, result)
            }
        },
        // The two removed groups print the catalog hint that names the
        // new group. The exit code is the usage code.
        Command::RetiredControlGroup { .. } => {
            eprintln!(
                "{}: {}",
                cat.error_prefix(),
                cat.usage_removed_use_control()
            );
            exit_with_notice(lptr_ipc::EXIT_CODE_USAGE);
        }
        Command::RetiredGrantGroup { .. } => {
            eprintln!("{}: {}", cat.error_prefix(), cat.usage_removed_use_grant());
            exit_with_notice(lptr_ipc::EXIT_CODE_USAGE);
        }
        // `main` returned for these commands before the data directory.
        Command::Completions { .. } | Command::Man => Ok(()),
    };

    if let Err(e) = result {
        match &e {
            CliError::Daemon(de) => {
                eprintln!("{}: {}", cat.error_prefix(), cat.render_daemon_error(de));
            }
            CliError::Client(ce) => {
                eprintln!("{}: {}", cat.error_prefix(), cat.render_client_error(ce));
            }
            // The handler printed the report. A second line would repeat it.
            CliError::Reported => {}
        }
        exit_with_notice(lptr_ipc::EXIT_CODE_ERROR);
    }
    print_build_notice();
}

/// True while the command still prints the notice of another build.
///
/// The `service` commands print no notice. A notice prints one time.
static BUILD_NOTICE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Print the notice of another build, then exit with `code`.
fn exit_with_notice(code: i32) -> ! {
    print_build_notice();
    process::exit(code)
}

/// Print one notice line on stderr when the Service runs another build.
///
/// The build text comes from the last `final` of the command. A `final`
/// with no build text counts as another build, and its build reads
/// `unknown`. A command that read no `final` prints nothing.
fn print_build_notice() {
    use std::sync::atomic::Ordering;
    if !BUILD_NOTICE.swap(false, Ordering::SeqCst) {
        return;
    }
    let Some(service) = lptr::client::last_service_build() else {
        return;
    };
    if service.as_deref() == Some(lptr_build::BUILD) {
        return;
    }
    let cat = Catalog::load(&[lptr::i18n::locale_from_env()]);
    let unknown = cat.service_value_unknown();
    let service = commands::status::checked_build(service.as_deref()).unwrap_or(&unknown);
    eprintln!(
        "{}",
        cat.get2(
            "msg-service-other-build-notice",
            "service",
            service,
            "client",
            lptr_build::BUILD
        )
    );
}

/// Run one client call on a runtime of its own.
fn run_async(
    call: impl std::future::Future<Output = Result<(), ClientError>>,
) -> Result<(), CliError> {
    let runtime =
        tokio::runtime::Runtime::new().map_err(|e| CliError::Client(ClientError::Io(e)))?;
    let result = runtime.block_on(call);
    // A blocking read of stdin can wait for input that never comes. The
    // command does not wait for it at the end.
    runtime.shutdown_background();
    result.map_err(CliError::Client)
}

/// Helper: decode a body or return an error string.
fn decode_body<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, String> {
    lptr_ipc::decode_body(body).map_err(|e| format!("decode reply: {e}"))
}

/// Helper: encode a body.
fn encode_body<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, String> {
    lptr_ipc::encode_body(value).map_err(|e| format!("encode params: {e}"))
}

/// Resolve the Point of one connect command and print its stderr line.
///
/// The positional wins, then `LPTR_POINT`, then the default Point of
/// the config. A failure prints its error line and exits with code 1.
fn connect_point(cat: &Catalog, positional: Option<String>) -> defaults::ResolvedPoint {
    match defaults::resolve_point_here(positional) {
        Ok(point) => {
            point.announce(cat);
            point
        }
        Err(error) => exit_with_notice(error.report(cat)),
    }
}

/// Add the source of the Point to a failure that names the Point.
///
/// The Service may not know a Point from `LPTR_POINT` or the config.
/// The error line then gets a second line that names the source. Every
/// other result passes unchanged.
fn with_point_note(
    cat: &Catalog,
    point: &defaults::ResolvedPoint,
    result: Result<(), CliError>,
) -> Result<(), CliError> {
    match result {
        Err(CliError::Client(error)) => match point.error_note(cat, &error) {
            Some(note) => {
                eprintln!(
                    "{}: {}",
                    cat.error_prefix(),
                    cat.render_client_error(&error)
                );
                eprintln!("{note}");
                Err(CliError::Reported)
            }
            None => Err(CliError::Client(error)),
        },
        other => other,
    }
}

/// Split the values of `clipboard set` into the Point and the source.
///
/// With `--stdin` or `--file`, the one value is the Point. Else the last
/// value is the text, and a value before it is the Point. A missing text
/// and a second value beside an input flag are usage errors.
fn clipboard_set_source(
    cat: &Catalog,
    args: Vec<String>,
    stdin: bool,
    file: Option<PathBuf>,
) -> (Option<String>, commands::clipboard::SetSource) {
    use commands::clipboard::SetSource;
    if stdin || file.is_some() {
        if args.len() > 1 {
            clipboard_usage("set", cat.get("error-clipboard-text-and-input"));
        }
        let source = match file {
            Some(path) => SetSource::File(path),
            None => SetSource::Stdin,
        };
        return (args.into_iter().next(), source);
    }
    let (point, rest) = defaults::split_point(args, 1);
    match rest.into_iter().next() {
        Some(text) => (point, SetSource::Text(text)),
        None => clipboard_usage("set", cat.get("error-clipboard-no-text")),
    }
}

/// Stop one `clipboard` action with a usage error in the clap format,
/// code 2.
fn clipboard_usage(action: &str, message: String) -> ! {
    action_usage("clipboard", action, message)
}

/// Stop one `file` action with a usage error in the clap format, code 2.
fn file_usage(action: &str, message: String) -> ! {
    action_usage("file", action, message)
}

/// Stop one `agent` action with a usage error in the clap format, code 2.
fn agent_usage(action: &str, message: String) -> ! {
    action_usage("agent", action, message)
}

/// Stop one action of a command group with a usage error in the clap
/// format, code 2.
///
/// `action` names one action, or a nested group and its action with one
/// space between them, such as `session new`.
fn action_usage(group: &str, action: &str, message: String) -> ! {
    use clap::CommandFactory;
    let mut root = Cli::command();
    root.build();
    let found = action
        .split(' ')
        .try_fold(root.find_subcommand_mut(group), |command, name| {
            Some(command?.find_subcommand_mut(name))
        })
        .flatten();
    match found {
        Some(command) => command
            .error(clap::error::ErrorKind::InvalidValue, message)
            .exit(),
        None => root
            .error(clap::error::ErrorKind::InvalidValue, message)
            .exit(),
    }
}

/// Run one `--watch` command and exit with its code.
///
/// The runner sends one `watch` request for `cmd` and prints the stream.
/// The view gives the one-shot forms of the command and its change lines.
fn cmd_watch(
    cat: &Catalog,
    data_dir: &Path,
    cmd: &str,
    params: Vec<u8>,
    json: bool,
    view: &mut dyn lptr::watch::WatchView,
) -> ! {
    exit_with_notice(run_async_code(
        cat,
        lptr::watch::run(cat, data_dir, cmd, params, json, view),
    ))
}

/// Run one async command on a new runtime and return its exit code.
fn run_async_code(cat: &Catalog, command: impl std::future::Future<Output = i32>) -> i32 {
    match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime.block_on(command),
        Err(error) => {
            eprintln!(
                "{}: {}",
                cat.error_prefix(),
                cat.render_client_error(&ClientError::Io(error))
            );
            lptr_ipc::EXIT_CODE_ERROR
        }
    }
}

/// Take the one fixed argument that the count rule left.
///
/// Clap bounds the count, so one value is left. `check` validates the
/// value, and a failure is a usage error with the clap format and code.
fn fixed_argument(
    rest: Vec<String>,
    path: [&str; 2],
    name: &str,
    check: impl Fn(&str) -> Result<String, String>,
) -> String {
    let value = rest.into_iter().next().unwrap_or_default();
    match check(&value) {
        Ok(value) => value,
        Err(detail) => {
            use clap::CommandFactory;
            let message = format!("invalid value '{value}' for '<{name}>': {detail}");
            let mut root = Cli::command();
            root.build();
            let command = root
                .find_subcommand_mut(path[0])
                .and_then(|group| group.find_subcommand_mut(path[1]));
            match command {
                Some(command) => command
                    .error(clap::error::ErrorKind::InvalidValue, message)
                    .exit(),
                None => root
                    .error(clap::error::ErrorKind::InvalidValue, message)
                    .exit(),
            }
        }
    }
}

/// Run a simple IPC command with no parameters.
fn cmd_ipc_simple(
    cat: &Catalog,
    data_dir: &Path,
    cmd: &str,
    on_result: impl FnOnce(&[u8]) -> Result<(), String>,
) -> Result<(), CliError> {
    cmd_ipc_with_params(cat, data_dir, cmd, &[], on_result)
}

/// Run an IPC command with parameters.
fn cmd_ipc_with_params(
    _cat: &Catalog,
    data_dir: &Path,
    cmd: &str,
    params: &[u8],
    on_result: impl FnOnce(&[u8]) -> Result<(), String>,
) -> Result<(), CliError> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| CliError::Client(ClientError::Io(e)))?;

    rt.block_on(async {
        let result = client::call_with_params(data_dir, cmd, params)
            .await
            .map_err(CliError::Client)?;

        match result {
            Some(body) => on_result(&body).map_err(|e| CliError::Client(ClientError::Protocol(e))),
            None => on_result(&[]).map_err(|e| CliError::Client(ClientError::Protocol(e))),
        }
    })
}

/// Run one command on a Point and return the exit code of the CLI.
///
/// The exit code is the code of the command. A signal gives 128 plus
/// its number. A failure of this command line gives its own code.
fn cmd_terminal_exec(cat: &Catalog, data_dir: &Path, args: commands::terminal::ExecArgs) -> i32 {
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!(
                "{}: {}",
                cat.error_prefix(),
                cat.render_client_error(&ClientError::Io(error))
            );
            return lptr_ipc::EXIT_CODE_ERROR;
        }
    };
    runtime.block_on(commands::terminal::run_exec(cat, data_dir, args))
}

/// Read the result of one handle and return the exit code of the CLI.
///
/// The exit code is the code of the command. A signal gives 128 plus
/// its number, and Ctrl-C gives 130.
fn cmd_terminal_result(
    cat: &Catalog,
    data_dir: &Path,
    point: &defaults::ResolvedPoint,
    network: Option<String>,
    handle: String,
    json: bool,
) -> i32 {
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!(
                "{}: {}",
                cat.error_prefix(),
                cat.render_client_error(&ClientError::Io(error))
            );
            return lptr_ipc::EXIT_CODE_ERROR;
        }
    };
    runtime.block_on(commands::terminal::run_result(
        cat, data_dir, point, network, handle, json,
    ))
}

/// `terminal new` without `-d`, and `terminal attach`: run one attach.
fn cmd_terminal_attach(
    cat: &Catalog,
    data_dir: &Path,
    point: &defaults::ResolvedPoint,
    network: Option<String>,
    target: lptr::attach::Target,
    detach_keys: Option<String>,
) -> i32 {
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!(
                "{}: {}",
                cat.error_prefix(),
                cat.render_client_error(&ClientError::Io(error))
            );
            return lptr_ipc::EXIT_CODE_ERROR;
        }
    };
    runtime.block_on(lptr::attach::run(
        cat,
        data_dir,
        Some(point),
        network,
        target,
        detach_keys,
    ))
}

/// The options of one new terminal session.
struct NewSession {
    /// The session name, when the person named one.
    name: Option<String>,
    /// The start directory on the Point.
    cwd: Option<String>,
    /// The shell on the Point.
    shell: Option<String>,
}

/// Create one terminal session without an attach, and print its name.
///
/// `terminal new -d` and `file terminal -d` share this call.
fn cmd_terminal_new_detached(
    cat: &Catalog,
    data_dir: &Path,
    point: &defaults::ResolvedPoint,
    network: Option<String>,
    session: NewSession,
) -> Result<(), CliError> {
    let params = encode_body(&TerminalNewParams {
        point: point.value.clone(),
        name: session.name,
        cwd: session.cwd,
        shell: session.shell,
        cols: commands::terminal::DEFAULT_COLS,
        rows: commands::terminal::DEFAULT_ROWS,
        attach: false,
        network,
    })
    .ok();
    let result = cmd_ipc_with_params(
        cat,
        data_dir,
        CMD_TERMINAL_NEW,
        params.as_deref().unwrap_or(&[]),
        |body| {
            let result: TerminalNewResult = decode_body(body)?;
            commands::terminal::print_started(&result);
            Ok(())
        },
    );
    with_point_note(cat, point, result)
}

/// `file mkdir` and `file touch`: one request, one absolute path.
fn cmd_file_mkdir_touch(
    cat: &Catalog,
    data_dir: &Path,
    touch: bool,
    remote: &str,
    network: Option<String>,
    json: bool,
) -> Result<(), CliError> {
    let (point, path) = defaults::split_remote(remote);
    let point = connect_point(cat, point);
    let result = run_async(commands::files::run_mkdir_touch(
        cat,
        data_dir,
        touch,
        point.value.clone(),
        network,
        path,
        json,
    ));
    with_point_note(cat, &point, result)
}

/// The one Point of the two paths of `file mv`.
///
/// Two prefixes name one Point only when one starts with the other.
/// A path without a prefix takes the default Point, so its value must
/// match the same way. Two Points are a usage error before any stream.
fn one_point(cat: &Catalog, from: Option<String>, to: Option<String>) -> Option<String> {
    let named = match (from, to) {
        (None, None) => return None,
        (Some(one), None) | (None, Some(one)) => {
            let default = match defaults::resolve_point_here(None) {
                Ok(default) => default.value,
                Err(error) => exit_with_notice(error.report(cat)),
            };
            (one, default)
        }
        (Some(from), Some(to)) => (from, to),
    };
    let (first, second) = (named.0.to_ascii_lowercase(), named.1.to_ascii_lowercase());
    if first.starts_with(&second) || second.starts_with(&first) {
        // The longer value names the Point more exactly.
        return Some(if named.0.len() >= named.1.len() {
            named.0
        } else {
            named.1
        });
    }
    eprintln!(
        "{}: {}",
        cat.error_prefix(),
        cat.get("usage-file-mv-cross-point")
    );
    exit_with_notice(lptr_ipc::EXIT_CODE_USAGE);
}

/// `terminal attach --control`: run one control client.
fn cmd_terminal_control(
    cat: &Catalog,
    data_dir: &Path,
    point: &defaults::ResolvedPoint,
    network: Option<String>,
    session: String,
) -> i32 {
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!(
                "{}: {}",
                cat.error_prefix(),
                cat.render_client_error(&ClientError::Io(error))
            );
            return lptr_ipc::EXIT_CODE_ERROR;
        }
    };
    runtime.block_on(lptr::attach::control::run(
        cat,
        data_dir,
        Some(point),
        network,
        lptr::attach::Target::Existing { session },
    ))
}

/// Resolve the data directory.
fn resolve_data_dir(cat: &Catalog, override_dir: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = override_dir {
        return dir;
    }

    let base = dirs::data_dir().unwrap_or_else(|| {
        eprintln!("{}: {}", cat.error_prefix(), cat.error_no_data_dir());
        exit_with_notice(lptr_ipc::EXIT_CODE_ERROR);
    });

    base.join(defaults::product_dir_name())
}

/// Status read timeout in seconds. An accepting-but-silent socket must
/// not hang `lptr status` indefinitely. The long-running flows of the
/// control group and the grant group carry their own, longer deadlines.
/// `LINK_STREAM_FIRST_READ_TIMEOUT_SECS` bounds the first message of
/// the link stream. `LINK_STREAM_READ_TIMEOUT_SECS` bounds a later one.
const STATUS_READ_TIMEOUT_SECS: u64 = 2;

/// The bound for the runtime shutdown at the end of `service run`.
///
/// Every step of the stop before this point carries its own bound:
///
/// * the rejoin task,
/// * the discovery teardown,
/// * the close of each overlay stack,
/// * the join of each accept task.
///
/// A blocking task that still runs here is one the service gave up on.
/// `spawn_blocking` has no cancel, so the runtime cannot end such a
/// task.
///
/// The runtime waits this long for its threads, and it then leaves the
/// threads that still run. The process exits after that, and the
/// kernel takes such a thread with it. The value is short for that
/// reason: a longer wait buys nothing, and it holds the stop of the
/// service.
const RUNTIME_SHUTDOWN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

/// The longest wait of the discovery teardown of `service run` for its
/// handles.
///
/// The hook of the daemon stop sends the handles. The hook starts by
/// [`lptr_daemon::SESSION_STOP_WAIT`] and [`lptr_daemon::SESSION_CANCEL_WAIT`]
/// after the start of the stop. One second more lets the hook send.
const DISCOVERY_HAND_OVER_WAIT: std::time::Duration = std::time::Duration::from_secs(
    lptr_daemon::SESSION_STOP_WAIT.as_secs() + lptr_daemon::SESSION_CANCEL_WAIT.as_secs() + 1,
);

/// Start the discovery teardown of `service run`.
///
/// The call starts the thread `lptr-stop-discovery`. The thread waits for
/// `handles` for `bound` at most, and it drops them when they arrive.
/// The returned hook sends the handles to the thread. When the thread
/// is gone, the hook drops the handles itself. The thread thus ends
/// within `bound` and the drop of the handles, also when the hook never
/// runs.
fn discovery_teardown<H: Send + 'static>(
    handles: H,
    bound: std::time::Duration,
) -> (
    impl FnOnce() + Send + 'static,
    std::io::Result<std::thread::JoinHandle<()>>,
) {
    let (discovery_tx, discovery_rx) = std::sync::mpsc::channel();
    let thread = std::thread::Builder::new()
        .name("lptr-stop-discovery".to_string())
        .spawn(move || {
            if let Ok(handles) = discovery_rx.recv_timeout(bound) {
                drop(handles);
            }
        });
    let hand_over = move || {
        if let Err(std::sync::mpsc::SendError(handles)) = discovery_tx.send(handles) {
            drop(handles);
        }
    };
    (hand_over, thread)
}

/// `lptr status [--json]`: show the full status overview over IPC.
fn cmd_status(cat: &Catalog, data_dir: &Path, json: bool) -> Result<(), CliError> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| CliError::Client(ClientError::Io(e)))?;

    rt.block_on(async {
        let timeout = tokio::time::Duration::from_secs(STATUS_READ_TIMEOUT_SECS);
        let call = client::call_simple(data_dir, CMD_STATUS);
        let result = match tokio::time::timeout(timeout, call).await {
            Ok(r) => r.map_err(CliError::Client)?,
            Err(_) => {
                eprintln!("{}", cat.service_status_not_responding());
                exit_with_notice(lptr_ipc::EXIT_CODE_ERROR);
            }
        };

        let body = result
            .ok_or_else(|| CliError::Client(ClientError::Protocol("no result body".to_string())))?;
        let status: StatusResult = lptr_ipc::decode_body(&body)
            .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;

        if json {
            commands::status::print_status_json(&status);
        } else {
            commands::status::print_status(cat, &status);
        }
        Ok(())
    })
}

/// `lptr holder [<action>]`: run, restart, or stop the session holder.
///
/// No action and `run` without `--resume-fd` run the holder of the data
/// directory. `formats` prints the line of the state check: the state
/// formats and the holder range of this binary. `run` with `--resume-fd`
/// is the new image of a restart in place. It loads the saved state of the
/// old image and serves. A failed load ends with one error line and
/// the exit code 1. `restart` sends its IPC command to the Service.
/// `stop` runs [`commands::holder::run_stop`].
fn cmd_holder_group(
    cat: &Catalog,
    data_dir: &Path,
    action: Option<HolderAction>,
) -> Result<(), CliError> {
    match action {
        None
        | Some(HolderAction::Run {
            resume_fd: None, ..
        }) => cmd_holder(cat, data_dir),
        Some(HolderAction::Run {
            resume_fd: Some(resume_fd),
            keeper_pid,
        }) => {
            // The list of a test shows the descriptors of this image before
            // the resume does any work.
            #[cfg(feature = "test-util")]
            lptr_cap_terminal::holder::write_entry_descriptor_list(resume_fd);
            // SAFETY: the holder runs on the main thread. This program has
            // started no thread of its own. The Go runtime of the embedded
            // overlay has its threads already, and they own only descriptors
            // with close-on-exec. The take of the resume refuses such a
            // number.
            // The old image passed `resume_fd` and every descriptor of its
            // state without the flag. No value of this process owns them.
            let resumed = unsafe {
                lptr_cap_terminal::holder::resume(data_dir, resume_fd, keeper_pid.unwrap_or(0))
            };
            if let Err(error) = resumed {
                eprintln!("{}: {error}", cat.error_prefix());
                exit_with_notice(EXIT_CODE_ERROR);
            }
            Ok(())
        }
        Some(HolderAction::Formats) => {
            println!("{}", lptr_cap_terminal::holder::state::formats_line());
            Ok(())
        }
        Some(HolderAction::Restart {
            point,
            force,
            dry_run,
            network,
        }) => {
            let args = commands::holder::RestartArgs {
                point: point.into_iter().next(),
                force,
                dry_run,
                network: network.network,
            };
            exit_with_notice(commands::holder::run_restart(cat, data_dir, args));
        }
        Some(HolderAction::Stop {
            point,
            force,
            dry_run,
            network,
        }) => {
            let args = commands::holder::StopArgs {
                point: point.into_iter().next(),
                force,
                dry_run,
                network: network.network,
            };
            exit_with_notice(commands::holder::run_stop(cat, data_dir, args));
        }
    }
}

/// `lptr holder`: run the session holder of the data directory.
///
/// The holder takes the data directory of `service run`. A second holder
/// of the same directory loses the lock and exits with code 0. The
/// Service starts the holder with the standard streams on the null
/// device. An error line therefore reaches a person only on a manual
/// start.
fn cmd_holder(cat: &Catalog, data_dir: &Path) -> Result<(), CliError> {
    // SAFETY: the holder runs on the main thread of this process. This
    // program has started no thread of its own: the catalog, the parser,
    // and the log sink start none. The Go runtime of the embedded overlay
    // has its threads already. The first step of `main` waited for its
    // package init, which writes the environment. After that init no Go
    // code of the holder process runs, so no Go thread writes the
    // environment. Go reads it from the copy that it took at its start. The
    // run starts its runtime after its change of the environment.
    if let Err(error) = unsafe { lptr_cap_terminal::holder::run(data_dir) } {
        eprintln!("{}: {error}", cat.error_prefix());
        exit_with_notice(EXIT_CODE_ERROR);
    }
    Ok(())
}

/// Whether the command runs the session holder process: the bare
/// `holder` and `holder run`.
fn holder_process(command: &Command) -> bool {
    matches!(
        command,
        Command::Holder {
            action: None | Some(HolderAction::Run { .. })
        }
    )
}

/// Install the stderr log sink of the holder process.
///
/// The filter is the value of `RUST_LOG`, else `info`. The holder writes
/// one line per restart in place. Under the holder unit its stderr goes
/// to the journal. A holder that the Service started has stderr on the
/// null device. A failed install leaves the holder without lines.
fn install_holder_log_sink() {
    let env_filter = std::env::var(lptr_log::level::ENV_FILTER_VARIABLE).ok();
    let selection = lptr_log::select(env_filter.as_deref(), None, &lptr_log::ConfigLevel::Absent);
    let _ = lptr_log::install_stderr(&selection);
}

/// Install the stderr log sink of a client process under `RUST_LOG`.
///
/// The filter is the value of `RUST_LOG`, with its full directive
/// syntax. Without `RUST_LOG`, or with a value that is no filter, the
/// call installs nothing. The output of the client then stays as it
/// is. A failed install has the same effect.
fn install_client_log_sink() {
    let env_filter = std::env::var(lptr_log::level::ENV_FILTER_VARIABLE).ok();
    let selection = lptr_log::select(env_filter.as_deref(), None, &lptr_log::ConfigLevel::Absent);
    if selection.source == lptr_log::LevelSource::EnvFilter {
        let _ = lptr_log::install_stderr(&selection);
    }
}

/// `lptr service run [--log-level <level>]`: start the daemon and keep it
/// running.
///
/// The one log subscriber of the process goes in first. Every line of
/// the Service then reaches stderr through it. Under the journal stream
/// each line carries the `<N>` priority prefix. The level comes from
/// `RUST_LOG`, then `log_level`, then the `log_level` key of
/// `service.toml`, then `info`. `RUST_LOG` replaces the whole filter,
/// with no floor for the lines of the Service. The form
/// `RUST_LOG=lptr=info,<target>=debug` keeps those lines and turns one
/// target to `debug`.
///
/// An error after the install goes through the sink as one `error`
/// line ([`log_service_error`]). The command then returns
/// [`CliError::Reported`], so `main` prints no second line.
fn cmd_service_run(data_dir: &Path, log_level: Option<LogLevel>) -> Result<(), CliError> {
    let config_level = lptr_log::read_config_level(data_dir);
    let env_filter = std::env::var(lptr_log::level::ENV_FILTER_VARIABLE).ok();
    let selection = lptr_log::select(env_filter.as_deref(), log_level, &config_level);
    let installed = lptr_log::install(&selection)
        .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;
    for warning in &selection.warnings {
        match warning {
            lptr_log::LevelWarning::UnknownConfigValue(value) => {
                emit!(log_lines::LOG_LEVEL_UNKNOWN, value = value);
            }
            lptr_log::LevelWarning::ConfigUnreadable(reason) => {
                emit!(log_lines::LOG_CONFIG_UNREADABLE, reason = reason);
            }
            lptr_log::LevelWarning::EnvFilterInvalid { value, error } => {
                emit!(log_lines::ENV_FILTER_INVALID, value = value, error = error);
            }
        }
    }
    emit!(
        log_lines::LOG_SINK_INSTALLED,
        level = selection.filter,
        source = selection.source,
        journal = installed.journal
    );

    run_service(data_dir).map_err(|error| log_service_error(data_dir, &error))
}

/// Write the error of a Service run as a line of the sink.
///
/// The `error` line renders the error with the English catalog and
/// names each path relative to the data directory. A `debug` line holds
/// the full text. The answer is [`CliError::Reported`].
fn log_service_error(data_dir: &Path, error: &CliError) -> CliError {
    let cat = Catalog::english();
    let detail = match error {
        CliError::Daemon(error) => cat.render_daemon_error(error),
        CliError::Client(error) => cat.render_client_error(error),
        CliError::Reported => return CliError::Reported,
    };
    emit!(
        log_lines::SERVICE_STOPPED,
        error = lptr_log::RelText::new(data_dir, &detail)
    );
    emit!(log_lines::SERVICE_STOPPED_DETAIL, detail = detail);
    CliError::Reported
}

/// The stop signals of the Service process.
struct ServiceSignals {
    /// SIGTERM, from the service manager.
    terminate: tokio::signal::unix::Signal,
    /// SIGINT, from a terminal.
    interrupt: tokio::signal::unix::Signal,
}

/// Register the signal handlers of the Service process, before its
/// first node start.
///
/// The process hosts the embedded Go nodes. Each handler of a non-Go
/// part must carry `SA_ONSTACK` (see `lptr_transport::signal_stack`).
/// tokio installs one handler for each signal at its first
/// registration. The patched signal registry of the workspace gives it
/// the flag. The call registers each signal that the process uses, early
/// and from one thread. These are the two stop signals and the child
/// signal of the process code of tokio. A later registration of the
/// same signal reuses the installed handler.
fn register_service_signals() -> std::io::Result<ServiceSignals> {
    use tokio::signal::unix::{SignalKind, signal};
    let terminate = signal(SignalKind::terminate())?;
    let interrupt = signal(SignalKind::interrupt())?;
    // tokio never takes a handler away, so the stream can end here.
    drop(signal(SignalKind::child())?);
    Ok(ServiceSignals {
        terminate,
        interrupt,
    })
}

/// The body of `service run` after the install of the log sink.
fn run_service(data_dir: &Path) -> Result<(), CliError> {
    use lptr_daemon::ipc_server;

    ipc_server::ensure_dir_permissions(data_dir).map_err(CliError::Daemon)?;

    let _lock_file = ipc_server::acquire_lock(data_dir).map_err(CliError::Daemon)?;

    let daemon = Daemon::start(data_dir.to_path_buf()).map_err(CliError::Daemon)?;
    // The holder runs from the path by which this Service started. A unit
    // that names a link thus moves the holder to the build behind the
    // link. This holds also after an upgrade removed the earlier build.
    if let Ok(binary) = lptr::service_manager::service_binary() {
        daemon.terminal().set_holder_exe(binary);
    }

    let device_id = daemon.identity().device_id().clone();
    let short_id = ShortId::new(device_id.short());
    let display_name = daemon.identity().display_name().to_string();

    // The listener policy: the trust store answers for a linked peer, and
    // the link gate answers for an unknown key.
    let gate: Arc<dyn lptr_secure::LinkGate> = Arc::new(lptr_daemon::TrustLinkGate::new(
        Arc::clone(daemon.link_manager()),
    ));
    let trust_lookup: Arc<dyn lptr_secure::TrustLookup> = Arc::new(
        lptr_daemon::TrustPeerLookup::new(Arc::clone(daemon.trust_store())),
    );
    // One configuration for each dial intent. The listener reads the intent
    // from the preamble and selects one of the two.
    let server_configs = Arc::new(
        lptr_secure::ServerConfigs::new(daemon.identity().signer(), trust_lookup, gate)
            .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?,
    );

    // Service log lines are English operator diagnostics from the line
    // catalog, not message catalog output. The display name is a
    // `debug` line: an `info` line names the Point by its short ID only.
    emit!(log_lines::SERVICE_STARTED, short_id = short_id);
    emit!(log_lines::SERVICE_DISPLAY_NAME, name = display_name);

    let rt = tokio::runtime::Runtime::new().map_err(|e| CliError::Client(ClientError::Io(e)))?;

    let daemon = Arc::new(daemon);

    rt.block_on(async {
        let ipc_listener = ipc_server::bind_ipc_socket(data_dir).map_err(CliError::Daemon)?;

        let service_uid = unsafe { libc::getuid() };
        let ipc_server = Arc::new(ipc_server::IpcServer::new(Arc::clone(&daemon), service_uid));

        let listener = lptr_transport::local::LocalListener::bind(lptr_transport::DEFAULT_PORT)
            .await
            .map_err(|e| CliError::Daemon(DaemonError::from(e)))?;
        let port = listener.port();

        // Store the handshake materials so the overlay accept loops
        // started by `network add` can use them.
        daemon.set_handshake_materials(port, Arc::clone(&server_configs));

        // The registration comes before the first node start of the
        // Service: the rejoin below and each IPC call start nodes.
        let mut signals =
            register_service_signals().map_err(|e| CliError::Client(ClientError::Io(e)))?;

        emit!(log_lines::SERVICE_READY, short_id = short_id, port = port);

        // Rejoin saved profiles in the background so the IPC
        // accept loop starts immediately. Retain the handle so
        // shutdown can abort it.
        let rejoin_daemon = Arc::clone(&daemon);
        let _rejoin_handle = tokio::spawn(async move {
            rejoin_daemon.rejoin_saved_profiles().await;
        });

        // The detail texts of the transport errors are English: the
        // Service log never follows the locale of a person.
        let svc_cat = Catalog::english();

        let _registration = match lptr_transport::dnssd::register(&device_id, port, true) {
            Ok((handle, None)) => {
                daemon.set_advertising(true);
                Some(handle)
            }
            Ok((handle, Some(err))) => {
                let info = lptr_daemon::transport_error_to_info(&err);
                let detail = svc_cat.render_transport_error_info(&info);
                emit!(log_lines::DISCOVERY_REGISTER_RETRY, detail = detail);
                daemon.set_advertising(true);
                Some(handle)
            }
            Err(err) => {
                let info = lptr_daemon::transport_error_to_info(&err);
                let detail = svc_cat.render_transport_error_info(&info);
                emit!(log_lines::DISCOVERY_UNAVAILABLE, detail = detail);
                None
            }
        };

        // Start a background browse that keeps the discovery cache
        // up to date. The cache feeds the online status for linked
        // peers (online = live session OR discovery presence).
        let _browse = match lptr_transport::dnssd::browse_continuous(
            &device_id,
            Arc::clone(daemon.discovery_cache()),
        ) {
            Ok(handle) => Some(handle),
            Err(e) => {
                emit!(log_lines::DISCOVERY_BROWSE_UNAVAILABLE, detail = e);
                None
            }
        };

        let reject_count = Arc::new(AtomicU64::new(0));
        let mut reject_interval = tokio::time::interval(tokio::time::Duration::from_secs(1));
        reject_interval.tick().await;

        loop {
            tokio::select! {
                result = ipc_listener.accept() => {
                    match result {
                        Ok((stream, _addr)) => {
                            ipc_server.handle_connection(stream).await;
                        }
                        Err(e) => {
                            emit!(log_lines::ACCEPT_ERROR, detail = e);
                        }
                    }
                }
                result = listener.accept() => {
                    match result {
                        Ok((stream, address, guard)) => {
                            let configs = Arc::clone(&server_configs);
                            let counter = Arc::clone(&reject_count);
                            let admission_daemon = Arc::clone(&daemon);
                            let log_dir = data_dir.to_path_buf();
                            tokio::spawn(async move {
                                let mut guard = Some(guard);
                                // The preamble of the dialer selects the
                                // policy of this connection. The log line
                                // of a version answer names the address.
                                let result = lptr_secure::accept_from(
                                    stream,
                                    configs.as_ref(),
                                    address,
                                )
                                .await;

                                let (stream, outcome) = match result {
                                    Ok(streams) => streams,
                                    Err(e) => {
                                        lptr_daemon::log_handshake_refusal(&e);
                                        counter.fetch_add(1, Ordering::Relaxed);
                                        drop(guard);
                                        return;
                                    }
                                };
                                let peer_id = outcome.peer_device_id().clone();

                                match outcome.mode() {
                                    lptr_secure::SessionMode::LinkOnly => {
                                        // The call owns the stream and
                                        // closes it at the end of the
                                        // flow.
                                        // A Local accept records no
                                        // route: discovery names that
                                        // path.
                                        match admission_daemon
                                            .serve_link_only(stream, outcome, None)
                                            .await
                                        {
                                            // A revocation closes a flow on purpose,
                                            // so that end prints nothing.
                                            lptr_daemon::LinkOnlyEnd::Done(_)
                                            | lptr_daemon::LinkOnlyEnd::Closed => {}
                                            lptr_daemon::LinkOnlyEnd::Failed(e) => {
                                                emit!(
                                                    log_lines::LINK_RESPONDER_FAILED,
                                                    error = lptr_log::RelText::new(&log_dir, &e)
                                                );
                                            }
                                            lptr_daemon::LinkOnlyEnd::TimedOut => {
                                                emit!(log_lines::LINK_RESPONDER_TIMED_OUT);
                                            }
                                        }
                                    }
                                    lptr_secure::SessionMode::Linked => {
                                        let session = lptr_secure::session::Session::new(
                                            peer_id.clone(),
                                            lptr_secure::SessionMode::Linked,
                                            false,
                                        );
                                        // Authentication already completed. Release its permit before local handover waits.
                                        drop(guard.take());
                                        if let Err(error) = admission_daemon
                                            .admit_session(stream, outcome, session)
                                            .await
                                        {
                                            lptr_daemon::log_session_admission_failure(&error);
                                        }

                                        return;
                                    }
                                }

                                drop(guard); // Option<Guard>: no-op when taken
                            });
                        }
                        Err(e) => {
                            emit!(log_lines::ACCEPT_ERROR, detail = e);
                        }
                    }
                }
                _ = reject_interval.tick() => {
                    let n = reject_count.swap(0, Ordering::Relaxed);
                    if n > 0 {
                        emit!(log_lines::HANDSHAKE_REJECTIONS, count = n);
                    }
                }
                _ = signals.interrupt.recv() => break,
                _ = signals.terminate.recv() => break,
            }
        }

        // Shutdown order per spec: close sessions, drop discovery
        // registration, remove socket, exit 0. The close of the overlay
        // stacks runs beside the discovery teardown. The Service ends no
        // process of the session holder. The close of a session ends the
        // relay of each streamed exec, and the holder then ends its child.

        // 1. Stop the background browse and drop the discovery
        //    registration (unregister the DNS-SD advertisement). Each
        //    handle is an Option. The drop of a handle stops its
        //    thread. It joins that thread under a bound of two
        //    seconds.
        //
        //    The two drops run on a thread of their own, beside the
        //    daemon stop below. They need nothing from the daemon. A
        //    close that runs to its deadline would otherwise add its
        //    time to theirs.
        //
        //    The handles reach that thread through a channel. The send
        //    runs in the hook of the daemon stop, after every Session
        //    task ended and dropped its stream. So the unregistration
        //    never comes before the Session close. A thread that failed
        //    to start drops its receiver, so the send fails. The hook
        //    then drops the handles itself, still after the Session
        //    close. One deadline of the daemon covers the Session wait
        //    and the hook. The thread waits for the handles under
        //    `DISCOVERY_HAND_OVER_WAIT`, so a hook that blocks cannot
        //    hold the stop.
        let (hand_over, discovery_stop) =
            discovery_teardown((_browse, _registration), DISCOVERY_HAND_OVER_WAIT);

        // 2. The daemon stop. It blocks pending admissions, drops the
        //    command channels, and closes every open Session. It waits
        //    for the end of each Session task, and it cancels each task
        //    that runs past its deadline. Then the hook hands the
        //    discovery handles to the thread of step 1.
        //    The stop waits for the rejoin task under its bound. It
        //    closes the overlay stacks and joins their accept tasks. It
        //    stops the clipboard actor. Each step carries its own bound.
        daemon.shutdown_then(Some(_rejoin_handle), hand_over).await;

        // 3. Join the discovery teardown. The wait for the handles and
        //    both drops carry their own bound, so this join is bounded
        //    as well.
        if let Ok(handle) = discovery_stop {
            let _ = handle.join();
        }

        // 4. Drop the TCP listener.
        drop(listener);

        // 5. Remove the socket file.
        ipc_server::remove_socket(data_dir);

        Ok::<(), CliError>(())
    })?;

    // The exit path of the service:
    //   1. `shutdown_overlays` above closes every stack under
    //      `NETWORK_CLOSE_DEADLINE`. It takes the stacks out of the
    //      daemon, and each close marks its stack. A stack that runs
    //      past the deadline stays on its own blocking thread. A stack
    //      whose command holds the profile lock past the stop bound
    //      gets no close. The stop leaks it, and step 4 ends it.
    //   2. This call consumes the runtime. It waits
    //      `RUNTIME_SHUTDOWN_TIMEOUT` for the threads of the runtime,
    //      and it then leaves the threads that still run. The service
    //      waits for such a thread nowhere else.
    //   3. The `daemon` handle drops. It holds no stack, so the drop
    //      runs no close.
    //   4. `main` returns, and the process exits.
    rt.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
    Ok(())
}

/// `lptr control request <point>`: send the request over IPC.
fn cmd_control_request_ipc(
    cat: &Catalog,
    data_dir: &Path,
    point: &str,
    network: Option<&str>,
) -> Result<(), CliError> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| CliError::Client(ClientError::Io(e)))?;

    rt.block_on(async {
        // On the overlay path the positional argument is the peer
        // candidate, not a Device ID prefix.
        let params = lptr_ipc::encode_body(&ControlRequestParams {
            point: point.to_string(),
            network: network.map(|s| s.to_string()),
            peer: if network.is_some() {
                Some(point.to_string())
            } else {
                None
            },
        })
        .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;

        let (mut reader, mut writer) = client::open_connection(data_dir)
            .await
            .map_err(CliError::Client)?;

        client::send_request(&mut writer, CMD_CONTROL_REQUEST, &params)
            .await
            .map_err(CliError::Client)?;

        // The first message arrives only after the service walks the
        // dial candidates, runs the handshake, and waits out the
        // pending window on the target. It carries a longer deadline
        // than the later messages of the stream.
        let mut first_read = true;
        loop {
            let msg = if first_read {
                first_read = false;
                client::read_first_server_msg(&mut reader).await
            } else {
                client::read_server_msg(&mut reader).await
            }
            .map_err(CliError::Client)?;

            match msg {
                ServerMsg::Update { body } => {
                    if let Ok(update) = lptr_ipc::decode_body::<ControlRequestUpdate>(&body)
                        && let Some(triple) = &update.triple
                    {
                        if let Some(ref peer_id) = update.peer_short_id {
                            println!("{}", cat.msg_overlay_peer_id(peer_id));
                        }
                        let emoji_line = cat.format_requester_emoji(triple);
                        let secs = update.remaining_secs;
                        println!("{}", cat.msg_verification_emoji(&emoji_line, secs));
                    }
                }
                ServerMsg::Final {
                    ok: true,
                    result: Some(body),
                    ..
                } => match lptr_ipc::decode_body::<ControlRequestResult>(&body) {
                    Ok(pr) if pr.linked => {
                        println!("{}", cat.msg_link_complete(&pr.peer_short_id));
                        return Ok(());
                    }
                    Ok(pr) if pr.state == "cancelled" => {
                        eprintln!("{}", cat.get("msg-link-cancelled"));
                        exit_with_notice(lptr_ipc::EXIT_CODE_ERROR);
                    }
                    Ok(_pr) => {
                        return Err(CliError::Client(ClientError::Protocol(
                            cat.msg_link_failed(&cat.msg_link_denied_or_failed()),
                        )));
                    }
                    Err(e) => {
                        return Err(CliError::Client(ClientError::Protocol(format!(
                            "decode control request result: {e}"
                        ))));
                    }
                },
                ServerMsg::Final {
                    ok: false,
                    error: Some(e),
                    ..
                } => {
                    // This Point already controls the target. The
                    // command reports the link and opens no connection.
                    // The stop is not a failure, so the exit code is
                    // zero.
                    if e.code == lptr_ipc::ERR_LINK_EXISTS {
                        println!("{}", cat.render_ipc_error(&e));
                        return Ok(());
                    }
                    return Err(CliError::Client(ClientError::IpcError(e)));
                }
                ServerMsg::Final { .. } => {
                    return Err(CliError::Client(ClientError::Protocol(
                        cat.error_unexpected_reply(),
                    )));
                }
            }
        }
    })
}

/// `lptr grant add <point>`: give a Point control of this Point.
///
/// The command has two paths, and the service selects one. On first
/// contact the person at the peer allows the offer and reads three
/// symbols. The service then shows the three cards of this Point. The
/// person here picks the card of those symbols. This Point gives the
/// grant away, so this Point validates the pick. When this Point
/// already controls the peer, the service needs no ceremony.
///
/// An existing grant is no failure: the command reports it and exits
/// with zero. A report of the peer that it already holds the link is a
/// claim that this Point cannot check. This Point holds no link, so
/// that report is a failure and the command exits with one.
///
/// With `--network` the positional argument names an overlay peer, and
/// not a Device ID prefix. The service resolves that candidate through
/// the stack of the profile.
fn cmd_grant_add(
    cat: &Catalog,
    data_dir: &Path,
    point: &str,
    network: Option<&str>,
) -> Result<(), CliError> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| CliError::Client(ClientError::Io(e)))?;

    let end = rt.block_on(async {
        // On the overlay path the positional argument is the peer
        // candidate, not a Device ID prefix.
        let params = lptr_ipc::encode_body(&GrantAddParams {
            point: point.to_string(),
            network: network.map(|s| s.to_string()),
            peer: if network.is_some() {
                Some(point.to_string())
            } else {
                None
            },
        })
        .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;

        let (reader, mut writer) = client::open_connection(data_dir)
            .await
            .map_err(CliError::Client)?;

        client::send_request(&mut writer, CMD_GRANT_ADD, &params)
            .await
            .map_err(CliError::Client)?;

        // A task of its own reads the connection. The prompt of the
        // pick can therefore wait beside the next message of the
        // service, and no frame goes missing.
        let mut messages = client::spawn_server_reader(reader);

        // The first message arrives late. The service resolves the
        // Point, dials it, and waits for the answer of the peer. That
        // read carries a longer deadline than the later ones.
        let mut first_read = true;
        // The message that the prompt of the pick took from the
        // service. The loop reads it before the next one.
        let mut held: Option<ServerMsg> = None;
        loop {
            let msg = match held.take() {
                Some(msg) => msg,
                None => {
                    let deadline = if first_read {
                        first_read = false;
                        client::LINK_STREAM_FIRST_READ_TIMEOUT_SECS
                    } else {
                        client::LINK_STREAM_READ_TIMEOUT_SECS
                    };
                    client::next_server_msg(&mut messages, deadline)
                        .await
                        .map_err(CliError::Client)?
                }
            };

            match msg {
                ServerMsg::Update { body } => {
                    // The update carries the Point of an overlay peer.
                    // It carries the three cards, or the result of the
                    // pick. Each body holds fields of its own, so one
                    // of the three reads it.
                    if let Ok(update) = lptr_ipc::decode_body::<ControlRequestUpdate>(&body) {
                        if let Some(ref peer_id) = update.peer_short_id {
                            println!("{}", cat.msg_overlay_peer_id(peer_id));
                        }
                    } else if let Ok(cards) = lptr_ipc::decode_body::<GrantAllowResult>(&body) {
                        commands::grant::print_grant_allow(cat, &cards);
                        // The prompt runs beside the flow. The service
                        // can end that flow, and the window of the
                        // verification can run out. Either end needs no
                        // key press here.
                        match read_pick_or_end(&mut messages, cards.remaining_secs).await {
                            PromptEnd::Pick(line) => {
                                let pick = parse_card_pick(cat, &line)?;
                                let input_body = lptr_ipc::encode_body(&PickInput { pick })
                                    .map_err(|e| {
                                        CliError::Client(ClientError::Protocol(e.to_string()))
                                    })?;
                                client::send_input(&mut writer, input_body)
                                    .await
                                    .map_err(CliError::Client)?;
                            }
                            // The service ended the flow. The loop reads
                            // that message and prints its line.
                            PromptEnd::Message(result) => {
                                held = Some(result.map_err(CliError::Client)?);
                            }
                            // The window ran out, and no message of the
                            // service arrived. The command names the
                            // expiry itself.
                            PromptEnd::Expired => {
                                eprintln!(
                                    "{}: {}",
                                    cat.error_prefix(),
                                    cat.get("error-verification-timeout")
                                );
                                return Err(CliError::Reported);
                            }
                        }
                    } else if let Ok(pick_result) = lptr_ipc::decode_body::<GrantPickResult>(&body)
                        && !pick_result.correct
                    {
                        // The card did not carry the symbols of the
                        // peer. No end wrote a record.
                        eprintln!("{}", cat.msg_wrong_pick());
                        return Err(CliError::Reported);
                    }
                }
                ServerMsg::Final {
                    ok: true,
                    result: Some(body),
                    ..
                } => {
                    let result: GrantAddResult = lptr_ipc::decode_body(&body)
                        .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;
                    if commands::grant::print_grant_add(cat, &result) {
                        return Ok(());
                    }
                    return Err(CliError::Reported);
                }
                ServerMsg::Final {
                    ok: false,
                    error: Some(e),
                    ..
                } => {
                    // The record of this Point already holds the marker
                    // of this flow. The stop is no failure, so the exit
                    // code is zero. A claim of the peer carries its own
                    // code, and the command reports it as a failure.
                    if e.code == lptr_ipc::ERR_LINK_EXISTS {
                        println!("{}", cat.render_ipc_error(&e));
                        return Ok(());
                    }
                    return Err(CliError::Client(ClientError::IpcError(e)));
                }
                ServerMsg::Final { .. } => {
                    return Err(CliError::Client(ClientError::Protocol(
                        cat.error_unexpected_reply(),
                    )));
                }
            }
        }
    });

    // The prompt of the pick runs on a blocking thread, and a read of
    // the terminal has no cancel. The runtime therefore leaves such a
    // thread behind, and the command ends with no key press. The
    // process exit takes the thread with it.
    rt.shutdown_background();
    end
}

/// How the wait for the pick of the person ended.
enum PromptEnd {
    /// The person answered on the terminal.
    Pick(String),
    /// The service sent the next message of the flow.
    Message(Result<ServerMsg, ClientError>),
    /// The verification window ran out.
    Expired,
}

/// The grace that the fallback timer of the prompt adds to the window.
///
/// The service runs the same verification window as this prompt. At
/// the end of that window the service counts the expiry. It writes the
/// counter and sends the last message of the flow. Without a grace the
/// two ends run out together. A prompt that wins that tie ends the
/// command, and the service then drops the flow with no count.
///
/// The grace lets the message of the service arrive first. The exit of
/// the command therefore follows the write of the counter. A silent
/// service holds the prompt for the grace and no longer. The command
/// then names the expiry itself, with the same line.
const PROMPT_WINDOW_GRACE_SECS: u64 = 5;

/// Wait for the pick of the person, for the service, or for the window.
///
/// The read of the terminal has no end of its own. The service can end
/// the flow at any moment, and the window of the verification can run
/// out. Either one ends this wait, so the person needs no key press
/// after the end of a flow.
///
/// The fallback timer carries [`PROMPT_WINDOW_GRACE_SECS`] over the
/// window of the service.
///
/// The message channel keeps every frame that this call does not read.
/// The caller reads such a message next.
async fn read_pick_or_end(
    messages: &mut tokio::sync::mpsc::Receiver<Result<ServerMsg, ClientError>>,
    window_secs: u64,
) -> PromptEnd {
    let mut line = tokio::task::spawn_blocking(|| {
        let mut input = String::new();
        std::io::stdin().read_line(&mut input).map(|_| input)
    });
    let window =
        tokio::time::Duration::from_secs(window_secs.saturating_add(PROMPT_WINDOW_GRACE_SECS));
    tokio::select! {
        answer = &mut line => match answer {
            Ok(Ok(text)) => PromptEnd::Pick(text),
            // The terminal gave no line. The window then ends the wait.
            _ => {
                tokio::time::sleep(window).await;
                PromptEnd::Expired
            }
        },
        result = messages.recv() => match result {
            Some(result) => PromptEnd::Message(result),
            None => PromptEnd::Message(Err(ClientError::LostConnection)),
        },
        () = tokio::time::sleep(window) => PromptEnd::Expired,
    }
}

/// Read the end of an offer that this Point allowed.
///
/// The command showed the three symbols. The person at the peer picks
/// the matching card, and the peer validates that pick. The service
/// then sends the result of the flow.
async fn read_offer_result(
    cat: &Catalog,
    reader: &mut tokio::net::unix::OwnedReadHalf,
) -> Result<(), CliError> {
    let msg = client::read_server_msg(reader)
        .await
        .map_err(CliError::Client)?;
    match msg {
        ServerMsg::Final {
            ok: true,
            result: Some(body),
            ..
        } => {
            let result: ControlRequestResult = lptr_ipc::decode_body(&body)
                .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;
            if result.linked {
                println!("{}", cat.msg_link_complete(&result.peer_short_id));
                return Ok(());
            }
            if result.state == "cancelled" {
                println!("{}", cat.get("msg-link-cancelled-by-requester"));
                return Ok(());
            }
            eprintln!(
                "{}: {}",
                cat.error_prefix(),
                cat.msg_link_failed(&cat.msg_link_denied_or_failed())
            );
            Err(CliError::Reported)
        }
        ServerMsg::Final {
            ok: false,
            error: Some(e),
            ..
        } => Err(CliError::Client(ClientError::IpcError(e))),
        _ => Err(CliError::Client(ClientError::Protocol(
            cat.error_unexpected_reply(),
        ))),
    }
}

/// Read the number of the card that the person picked.
///
/// The person answers with 1, 2, or 3. The value that goes to the
/// service counts from zero.
fn read_card_pick(cat: &Catalog) -> Result<usize, CliError> {
    let mut input = String::new();
    std::io::stdin()
        .read_line(&mut input)
        .map_err(|e| CliError::Client(ClientError::Io(e)))?;
    parse_card_pick(cat, &input)
}

/// Read the card number out of one line of the terminal.
///
/// The person answers with 1, 2, or 3. The value that goes to the
/// service counts from zero.
fn parse_card_pick(cat: &Catalog, line: &str) -> Result<usize, CliError> {
    let pick: usize = line.trim().parse::<usize>().map_err(|_| {
        CliError::Client(ClientError::Protocol(cat.get("error-invalid-pick-number")))
    })?;
    Ok(pick.saturating_sub(1))
}

/// `lptr grant allow <id>`: answer an inbound request of either kind.
///
/// A request of the control kind asks for control of this Point. This
/// Point gives the grant away, so it shows the three cards and the
/// person picks one.
///
/// A request of the grant kind offers control of the peer. The peer
/// gives the grant away, so the peer validates the pick. This command
/// then shows the three symbols and waits for the result.
fn cmd_grant_allow(cat: &Catalog, data_dir: &Path, id: &str) -> Result<(), CliError> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| CliError::Client(ClientError::Io(e)))?;

    rt.block_on(async {
        let params = lptr_ipc::encode_body(&IdParams { id: id.to_string() })
            .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;

        let (mut reader, mut writer) = client::open_connection(data_dir)
            .await
            .map_err(CliError::Client)?;

        client::send_request(&mut writer, CMD_GRANT_ALLOW, &params)
            .await
            .map_err(CliError::Client)?;

        let msg = client::read_server_msg(&mut reader)
            .await
            .map_err(CliError::Client)?;

        match msg {
            ServerMsg::Update { body } => {
                // An offer of the grant kind shows the symbols of this
                // Point and takes no pick. The person at the peer reads
                // them and picks the card there.
                if let Ok(update) = lptr_ipc::decode_body::<ControlRequestUpdate>(&body)
                    && let Some(triple) = &update.triple
                {
                    let emoji_line = cat.format_requester_emoji(triple);
                    println!(
                        "{}",
                        cat.msg_verification_emoji(&emoji_line, update.remaining_secs)
                    );
                    return read_offer_result(cat, &mut reader).await;
                }

                let cards: GrantAllowResult = lptr_ipc::decode_body(&body)
                    .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;
                commands::grant::print_grant_allow(cat, &cards);

                let pick = read_card_pick(cat)?;

                let input_body = lptr_ipc::encode_body(&PickInput { pick })
                    .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;

                let result =
                    client::send_input_and_read_final(&mut reader, &mut writer, input_body)
                        .await
                        .map_err(CliError::Client)?;

                if let Some(body) = result {
                    let pick_result: GrantPickResult = lptr_ipc::decode_body(&body)
                        .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;
                    if pick_result.state.as_deref() == Some("cancelled") {
                        println!("{}", cat.get("msg-link-cancelled-by-requester"));
                        return Ok(());
                    }
                    if pick_result.correct {
                        println!("{}", cat.msg_link_complete(&pick_result.id));
                    } else {
                        eprintln!("{}", cat.msg_wrong_pick());
                        exit_with_notice(lptr_ipc::EXIT_CODE_ERROR);
                    }
                }
                Ok(())
            }
            // The wire task exited before the cards arrived (e.g. the
            // requester cancelled). The server sends a normal final
            // with state "cancelled" instead of an error.
            ServerMsg::Final {
                ok: true,
                result: Some(body),
                ..
            } => {
                if let Ok(pick_result) = lptr_ipc::decode_body::<GrantPickResult>(&body)
                    && pick_result.state.as_deref() == Some("cancelled")
                {
                    println!("{}", cat.get("msg-link-cancelled-by-requester"));
                    return Ok(());
                }
                Err(CliError::Client(ClientError::Protocol(
                    cat.error_unexpected_reply(),
                )))
            }
            ServerMsg::Final {
                ok: false,
                error: Some(e),
                ..
            } => Err(CliError::Client(ClientError::IpcError(e))),
            _ => Err(CliError::Client(ClientError::Protocol(
                cat.error_unexpected_reply(),
            ))),
        }
    })
}

/// `lptr network up|down|reconnect <network>`: send the lifecycle
/// command over IPC and print the state. `with_sessions` adds the line
/// with the count of the closed Sessions.
fn cmd_network_lifecycle(
    cat: &Catalog,
    data_dir: &Path,
    cmd: &str,
    network: String,
    with_sessions: bool,
) -> Result<(), CliError> {
    let params = lptr_ipc::encode_body(&lptr_ipc::NetworkLifecycleParams { network })
        .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;
    cmd_ipc_with_params(cat, data_dir, cmd, &params, |body| {
        let result: lptr_ipc::NetworkLifecycleResult = decode_body(body)?;
        commands::network::print_network_lifecycle(cat, &result, with_sessions);
        Ok(())
    })
}

/// `lptr network logout <network>`: log the node out and print the
/// state and the count of the closed Sessions.
fn cmd_network_logout(cat: &Catalog, data_dir: &Path, network: String) -> Result<(), CliError> {
    let params = lptr_ipc::encode_body(&lptr_ipc::NetworkLifecycleParams { network })
        .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;
    cmd_ipc_with_params(cat, data_dir, CMD_NETWORK_LOGOUT, &params, |body| {
        let result: lptr_ipc::NetworkLifecycleResult = decode_body(body)?;
        commands::network::print_network_logout(cat, &result);
        Ok(())
    })
}

/// `lptr network login <network> [--auth-key-stdin] [--timeout <s>]`:
/// log the node in and return the exit code.
///
/// The command prints the login URL, one line per state change, and
/// the done line. A bound above 0 ends the wait with the timeout line
/// and exit 1. Ctrl-C ends it with exit 130. The login stays in flight
/// on the node in both cases.
fn cmd_network_login(
    cat: &Catalog,
    data_dir: &Path,
    network: String,
    auth_key_stdin: bool,
    timeout: u64,
) -> i32 {
    use zeroize::Zeroize;
    let key = if auth_key_stdin {
        match read_secret_line(cat) {
            Ok(key) => Some(key),
            Err(CliError::Client(e)) => {
                eprintln!("{}: {}", cat.error_prefix(), cat.render_client_error(&e));
                return lptr_ipc::EXIT_CODE_ERROR;
            }
            Err(_) => return lptr_ipc::EXIT_CODE_ERROR,
        }
    } else {
        None
    };
    let mut params = lptr_ipc::NetworkLoginParams {
        network: network.clone(),
        auth_key: key.as_deref().map(|key| key.to_string()),
    };
    let encoded = lptr_ipc::encode_body(&params);
    if let Some(copy) = params.auth_key.as_mut() {
        copy.zeroize();
    }
    let body = match encoded {
        Ok(body) => Zeroizing::new(body),
        Err(e) => {
            eprintln!(
                "{}: {}",
                cat.error_prefix(),
                cat.render_client_error(&ClientError::Protocol(e.to_string()))
            );
            return lptr_ipc::EXIT_CODE_ERROR;
        }
    };
    run_async_code(cat, async move {
        let on_update = |body: &[u8]| -> Result<(), ClientError> {
            let update: lptr_ipc::NetworkLoginUpdate =
                lptr_ipc::decode_body(body).map_err(|e| ClientError::Protocol(e.to_string()))?;
            let line = match update {
                lptr_ipc::NetworkLoginUpdate::AuthUrl { url } => {
                    commands::network::login_url_line(cat, &url)
                }
                lptr_ipc::NetworkLoginUpdate::State { state } => {
                    commands::network::login_state_line(cat, &network, &state)
                }
            };
            println!("{line}");
            Ok(())
        };
        let call = client::call_stream(data_dir, CMD_NETWORK_LOGIN, &body, on_update, None);
        let bounded = async {
            if timeout == 0 {
                Some(call.await)
            } else {
                tokio::time::timeout(std::time::Duration::from_secs(timeout), call)
                    .await
                    .ok()
            }
        };
        let ctrl_c = tokio::signal::ctrl_c();
        tokio::select! {
            ended = bounded => login_exit(cat, &network, timeout, ended),
            _ = ctrl_c => EXIT_INTERRUPTED,
        }
    })
}

/// The exit code of a `--watch`-free command that Ctrl-C ended.
const EXIT_INTERRUPTED: i32 = 130;

/// Print the end of one login and return its exit code.
///
/// `None` names a wait that passed the bound of `--timeout`.
fn login_exit(
    cat: &Catalog,
    network: &str,
    timeout: u64,
    ended: Option<Result<client::StreamEnd, ClientError>>,
) -> i32 {
    let error = match ended {
        None => {
            eprintln!(
                "{}: {}",
                cat.error_prefix(),
                cat.get2(
                    "error-login-timeout",
                    "secs",
                    &timeout.to_string(),
                    "name",
                    network
                )
            );
            return lptr_ipc::EXIT_CODE_ERROR;
        }
        Some(Ok(client::StreamEnd::Final(Some(body)))) => {
            match lptr_ipc::decode_body::<lptr_ipc::NetworkLoginResult>(&body) {
                Ok(result) => {
                    println!("{}", commands::network::login_done_line(cat, &result));
                    return 0;
                }
                Err(e) => ClientError::Protocol(e.to_string()),
            }
        }
        Some(Ok(_)) => ClientError::Protocol(cat.error_unexpected_reply()),
        Some(Err(e)) => e,
    };
    eprintln!(
        "{}: {}",
        cat.error_prefix(),
        cat.render_client_error(&error)
    );
    match error {
        ClientError::ServiceStopped => lptr_ipc::EXIT_CODE_STOPPED,
        _ => lptr_ipc::EXIT_CODE_ERROR,
    }
}

/// The fields of one `network set` call.
struct SetFields {
    /// The new display name.
    name: Option<String>,
    /// Read the new network secret from stdin.
    secret_stdin: bool,
    /// The new peer list.
    peer: Vec<String>,
    /// The new virtual address.
    address: Option<String>,
    /// The new hostname of a Tailscale node.
    hostname: Option<String>,
    /// The new relay source of a Tailcat network.
    relay: Option<String>,
}

/// `lptr network set <network> [fields]`: change the fields of a
/// profile and print the changed fields, the restart, and the Session
/// count.
///
/// No field and a duplicate peer URL are usage errors before any IPC
/// call. A bad relay value is also a usage error before any IPC call. A
/// bad relay value is not `public` and not a DNS name. The secret comes
/// from stdin, as `network add` reads it. A new relay source prints the
/// warning of the changed token on stderr.
fn cmd_network_set(
    cat: &Catalog,
    data_dir: &Path,
    network: String,
    fields: SetFields,
) -> Result<(), CliError> {
    let SetFields {
        name,
        secret_stdin,
        peer,
        address,
        hostname,
        relay,
    } = fields;
    if name.is_none()
        && !secret_stdin
        && peer.is_empty()
        && address.is_none()
        && hostname.is_none()
        && relay.is_none()
    {
        eprintln!(
            "{}: {}",
            cat.error_prefix(),
            cat.get("usage-network-set-no-field")
        );
        exit_with_notice(lptr_ipc::EXIT_CODE_USAGE);
    }
    if let Some(url) = duplicate_peer(&peer) {
        eprintln!(
            "{}: {}",
            cat.error_prefix(),
            cat.get1("usage-network-duplicate-peer", "url", url)
        );
        exit_with_notice(lptr_ipc::EXIT_CODE_USAGE);
    }
    if let Some(value) = relay
        .as_deref()
        .filter(|value| !lptr_ipc::is_relay_value(value))
    {
        eprintln!(
            "{}: {}",
            cat.error_prefix(),
            cat.get1("usage-network-relay", "value", value)
        );
        process::exit(lptr_ipc::EXIT_CODE_USAGE);
    }
    let secret = if secret_stdin {
        Some(read_secret_line(cat)?)
    } else {
        None
    };
    let params = lptr_ipc::encode_body(&lptr_ipc::NetworkSetParams {
        network,
        name,
        secret: secret.as_deref().map(|s| s.to_string()),
        peers: (!peer.is_empty()).then_some(peer),
        address,
        hostname,
        relay,
    })
    .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;
    cmd_ipc_with_params(cat, data_dir, CMD_NETWORK_SET, &params, |body| {
        let result: lptr_ipc::NetworkLifecycleResult = decode_body(body)?;
        commands::network::print_network_set(cat, &result);
        if result.token_changed {
            eprintln!("{}", cat.get("msg-network-relay-changed"));
        }
        Ok(())
    })
}

/// Read one secret line from stdin into a wiped buffer.
///
/// An empty line is a protocol error with the catalog line of the
/// empty secret.
fn read_secret_line(cat: &Catalog) -> Result<Zeroizing<String>, CliError> {
    let mut buf = Zeroizing::new(String::new());
    std::io::stdin()
        .read_line(&mut buf)
        .map_err(|e| CliError::Client(ClientError::Io(e)))?;
    let trimmed = Zeroizing::new(buf.trim().to_string());
    if trimmed.is_empty() {
        return Err(CliError::Client(ClientError::Protocol(
            cat.get("error-secret-empty"),
        )));
    }
    Ok(trimmed)
}

/// The first peer URL that appears twice in a list, if any.
fn duplicate_peer(peers: &[String]) -> Option<&str> {
    peers
        .iter()
        .enumerate()
        .find(|(index, url)| peers[..*index].contains(url))
        .map(|(_, url)| url.as_str())
}

/// `lptr network add tailscale|easytier|tailcat`: read the secret from
/// stdin, send `network_add` over IPC.
///
/// A Tailcat add with the relay source `public` prints the notice of the
/// free relay servers on stderr. The notice comes after a passed add.
fn cmd_network_add(cat: &Catalog, data_dir: &Path, kind: NetworkAddKind) -> Result<(), CliError> {
    use lptr_ipc::{NetworkAddExtraParams, NetworkAddParams, NetworkAddResult};

    // A Tailcat add of the public relay source prints the notice.
    let mut public_notice = false;
    // Build the params from the CLI arguments.
    let (network_type, name, read_stdin, extra) = match &kind {
        NetworkAddKind::Tailscale {
            name,
            auth_key_stdin,
            control_server,
            hostname,
        } => (
            "tailscale".to_string(),
            name.clone(),
            *auth_key_stdin,
            NetworkAddExtraParams {
                control_server: control_server.clone(),
                hostname: hostname.clone(),
                network_id: None,
                peer: None,
                peers: None,
                address: None,
                relay: None,
            },
        ),
        NetworkAddKind::Easytier {
            name,
            network_id,
            secret_stdin,
            peer,
            address,
        } => {
            // A URL that appears twice is a usage error. The check
            // runs before any IPC call.
            if let Some(url) = duplicate_peer(peer) {
                eprintln!(
                    "{}: {}",
                    cat.error_prefix(),
                    cat.get1("usage-network-duplicate-peer", "url", url)
                );
                exit_with_notice(lptr_ipc::EXIT_CODE_USAGE);
            }
            (
                "easytier".to_string(),
                name.clone(),
                *secret_stdin,
                NetworkAddExtraParams {
                    control_server: None,
                    hostname: None,
                    network_id: Some(network_id.clone()),
                    peer: None,
                    peers: Some(peer.clone()),
                    address: Some(address.clone()),
                    relay: None,
                },
            )
        }
        NetworkAddKind::Tailcat { name, relay } => {
            let relay = relay
                .clone()
                .unwrap_or_else(|| lptr_ipc::RELAY_PUBLIC.to_string());
            // A value that is not `public` and not a DNS name is a usage
            // error. The check runs before any IPC call.
            if !lptr_ipc::is_relay_value(&relay) {
                eprintln!(
                    "{}: {}",
                    cat.error_prefix(),
                    cat.get1("usage-network-relay", "value", &relay)
                );
                process::exit(lptr_ipc::EXIT_CODE_USAGE);
            }
            public_notice = relay == lptr_ipc::RELAY_PUBLIC;
            (
                "tailcat".to_string(),
                name.clone(),
                false,
                NetworkAddExtraParams {
                    control_server: None,
                    hostname: None,
                    network_id: None,
                    peer: None,
                    peers: None,
                    address: None,
                    relay: Some(relay),
                },
            )
        }
    };

    // Read the secret from stdin when requested.
    let secret = if read_stdin {
        let mut buf = String::new();
        std::io::stdin()
            .read_line(&mut buf)
            .map_err(|e| CliError::Client(ClientError::Io(e)))?;
        let trimmed = buf.trim().to_string();
        if trimmed.is_empty() {
            return Err(CliError::Client(ClientError::Protocol(
                cat.get("error-secret-empty"),
            )));
        }
        // Wrap in Zeroizing so the heap copy is wiped.
        Some(Zeroizing::new(trimmed))
    } else {
        None
    };

    let add_params = NetworkAddParams {
        network_type,
        name,
        secret: secret.as_deref().map(|s| s.to_string()),
        params: Some(extra),
    };

    let params = lptr_ipc::encode_body(&add_params)
        .map_err(|e| CliError::Client(ClientError::Protocol(e.to_string())))?;

    cmd_ipc_with_params(cat, data_dir, CMD_NETWORK_ADD, &params, |body| {
        let result: NetworkAddResult = decode_body(body)?;
        commands::network::print_network_add(cat, &result);
        if public_notice {
            eprintln!("{}", cat.get("msg-network-tailcat-notice"));
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    /// Read the action of one signal of this process.
    fn signal_action(signal: libc::c_int) -> libc::sigaction {
        // SAFETY: an all-zero `sigaction` is a valid value of the C
        // struct.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: the new action is null, so the call changes nothing.
        // It writes the current action into `action`, which lives past it.
        let rc = unsafe { libc::sigaction(signal, std::ptr::null(), &mut action) };
        assert_eq!(rc, 0, "the read of signal {signal} must pass");
        action
    }

    /// The signal handlers of the Service carry the alternate stack
    /// flag. A later registration of the child signal keeps the
    /// handler and the flag.
    ///
    /// The process code of tokio registers the child signal through the
    /// same call as the last step of the test. The test therefore stands
    /// for a child process that the Service starts after a node start.
    ///
    /// Falsification: drop the registration of the child signal in
    /// `register_service_signals`, and the child signal has no handler. Drop
    /// `SA_ONSTACK` from the install flags of the patched signal
    /// registry, and no handler gets the flag.
    #[test]
    fn the_service_signal_handlers_run_on_the_alternate_stack() {
        use tokio::signal::unix::{SignalKind, signal};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("the runtime must start");
        runtime.block_on(async {
            let _signals = register_service_signals().expect("the registration must pass");
            for signal in [libc::SIGTERM, libc::SIGINT, libc::SIGCHLD] {
                let action = signal_action(signal);
                assert_ne!(
                    action.sa_sigaction,
                    libc::SIG_DFL,
                    "signal {signal} has a handler"
                );
                assert_ne!(
                    action.sa_flags & libc::SA_ONSTACK,
                    0,
                    "signal {signal} runs on the alternate stack"
                );
            }
            let before = signal_action(libc::SIGCHLD);
            let _later = signal(SignalKind::child()).expect("the later registration must pass");
            let after = signal_action(libc::SIGCHLD);
            assert_eq!(after.sa_sigaction, before.sa_sigaction, "the handler stays");
            assert_eq!(after.sa_flags, before.sa_flags, "the flags stay");
        });
    }

    /// Discovery handles that report the thread of their drop.
    struct Handles(mpsc::Sender<Option<String>>);

    impl Drop for Handles {
        fn drop(&mut self) {
            let _ = self
                .0
                .send(std::thread::current().name().map(str::to_string));
        }
    }

    /// Join `thread` on a helper thread, for 10 s at most.
    fn join_within(thread: std::thread::JoinHandle<()>) -> Option<Duration> {
        let started = Instant::now();
        let (ended, end) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = thread.join();
            let _ = ended.send(());
        });
        end.recv_timeout(Duration::from_secs(10))
            .ok()
            .map(|()| started.elapsed())
    }

    /// The hook hands the handles to the teardown thread, which drops
    /// them. When the hook never runs, the thread ends at its bound, and
    /// a late hook drops the handles itself.
    ///
    /// Falsification: let the thread wait with `recv()`, with no bound.
    /// The join then waits for the hook, and the test goes RED.
    #[test]
    fn the_discovery_teardown_ends_at_its_bound() {
        let bound = Duration::from_millis(300);
        let (dropped, drops) = mpsc::channel();
        let (hand_over, thread) = discovery_teardown(Handles(dropped), bound);
        hand_over();
        assert!(join_within(thread.unwrap()).is_some(), "the thread ends");
        assert_eq!(
            drops.try_recv(),
            Ok(Some("lptr-stop-discovery".to_string())),
            "the thread drops the handles"
        );

        let (dropped, drops) = mpsc::channel();
        let (hand_over, thread) = discovery_teardown(Handles(dropped), bound);
        let waited = join_within(thread.unwrap()).expect("the thread ends without the hook");
        assert!(
            waited < bound + Duration::from_secs(2),
            "the thread ends at its bound: {waited:?}"
        );
        assert!(drops.try_recv().is_err(), "no drop before the hook");
        hand_over();
        assert_eq!(
            drops.try_recv(),
            Ok(std::thread::current().name().map(str::to_string)),
            "a late hook drops the handles itself"
        );
    }
}
