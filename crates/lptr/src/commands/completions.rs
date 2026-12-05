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

use clap::{Command, ValueEnum};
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
/// the other lines of `lptr`: a reader that left ends the output.
pub fn print_script(shell: CompletionShell, parser: &Command) {
    let mut visible = parser.clone();
    let name = parser.get_name().to_owned();
    let mut script = Vec::new();
    clap_complete::generate(shell.generator(), &mut visible, name, &mut script);
    write_stdout(&script);
}

/// Write `bytes` to stdout and flush. A failed write is ignored.
fn write_stdout(bytes: &[u8]) {
    let mut out = io::stdout().lock();
    let _ = out.write_all(bytes).and_then(|()| out.flush());
}
