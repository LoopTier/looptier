//! `lptr completions <shell>` and the hidden `lptr man`.
//!
//! Both commands write a text from the command parser at run time: a
//! completion script, or the manual page in the roff form. Neither needs
//! a Service, a data directory, or a network.
//!
//! `clap_complete` writes each subcommand and each argument of the parser,
//! hidden or not. The scripts therefore come from a copy of the parser
//! with no hidden subcommand and no hidden argument. `clap_mangen` skips
//! hidden items by itself, so the page comes from the parser as it is.

use clap::{ArgGroup, Command, ValueEnum};
use clap_complete::Shell;
use std::io::{self, Write};

/// The shells that `lptr completions` writes a script for.
///
/// The parser offers only these names. Another name is a usage error of
/// the parser, with exit code 2.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CompletionShell {
    /// The bash script.
    Bash,
    /// The zsh script.
    Zsh,
    /// The fish script.
    Fish,
}

impl CompletionShell {
    /// The generator of `clap_complete` for this shell.
    fn generator(self) -> Shell {
        match self {
            Self::Bash => Shell::Bash,
            Self::Zsh => Shell::Zsh,
            Self::Fish => Shell::Fish,
        }
    }
}

/// Write the completion script of `shell` for `parser` to stdout.
///
/// The script holds each visible command, subcommand, and option of the
/// parser, and no hidden one. A failed write to stdout is ignored, as at
/// the other lines of `lptr`. A reader that left thus ends the output.
pub fn print_script(shell: CompletionShell, parser: &Command) {
    let mut visible = visible_copy(parser);
    let name = parser.get_name().to_owned();
    let mut script = Vec::new();
    clap_complete::generate(shell.generator(), &mut visible, name, &mut script);
    write_stdout(&script);
}

/// Write the manual page of `parser` in the roff form to stdout.
///
/// The page lists each visible command group. A failed write to stdout
/// is ignored, as at the other lines of `lptr`.
///
/// # Errors
///
/// Returns the error of the page render. The render writes to memory, so
/// it gives none in practice.
pub fn print_page(parser: Command) -> io::Result<()> {
    let mut page = Vec::new();
    clap_mangen::Man::new(parser).render(&mut page)?;
    write_stdout(&page);
    Ok(())
}

/// Write `bytes` to stdout and flush. A failed write is ignored.
fn write_stdout(bytes: &[u8]) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(bytes).and_then(|()| out.flush());
}

/// A copy of `command` with no hidden subcommand and no hidden argument,
/// at each depth.
///
/// `clap` has no call that removes a subcommand, so the copy is a new
/// command. It takes the texts, the settings that change a script, each
/// visible argument, and each visible subcommand. A group keeps its
/// visible members; a group with none goes away.
fn visible_copy(command: &Command) -> Command {
    let mut copy = Command::new(command.get_name().to_owned())
        .visible_aliases(
            command
                .get_visible_aliases()
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        )
        .disable_help_flag(command.is_disable_help_flag_set())
        .disable_help_subcommand(command.is_disable_help_subcommand_set())
        .disable_version_flag(command.is_disable_version_flag_set())
        .subcommand_required(command.is_subcommand_required_set())
        .arg_required_else_help(command.is_arg_required_else_help_set())
        .args_conflicts_with_subcommands(command.is_args_conflicts_with_subcommands_set());
    if let Some(about) = command.get_about() {
        copy = copy.about(about.clone());
    }
    if let Some(about) = command.get_long_about() {
        copy = copy.long_about(about.clone());
    }
    if let Some(version) = command.get_version() {
        copy = copy.version(version.to_owned());
    }
    if let Some(version) = command.get_long_version() {
        copy = copy.long_version(version.to_owned());
    }
    let visible_args: Vec<_> = command
        .get_arguments()
        .filter(|arg| !arg.is_hide_set())
        .collect();
    for arg in &visible_args {
        copy = copy.arg((*arg).clone());
    }
    for group in command.get_groups() {
        let members: Vec<_> = group
            .get_args()
            .filter(|id| visible_args.iter().any(|arg| arg.get_id() == *id))
            .cloned()
            .collect();
        if members.is_empty() {
            continue;
        }
        copy = copy.group(
            ArgGroup::new(group.get_id().clone())
                .args(members)
                .multiple(group.clone().is_multiple())
                .required(group.is_required_set()),
        );
    }
    for subcommand in command.get_subcommands().filter(|sub| !sub.is_hide_set()) {
        copy = copy.subcommand(visible_copy(subcommand));
    }
    copy
}
