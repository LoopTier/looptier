//! The terminal keys of the config file of a data directory.
//!
//! The file is `<data-dir>/config.toml`. Its `[terminal]` table holds two
//! keys:
//!
//! - `scrollback_lines`: the scrollback cap of a new pane, 0 to 10 000.
//!   The default is 5000.
//! - `detach_keys`: the detach key sequence of an attach, in the docker
//!   key format, or `none`.
//!
//! A missing file and a missing key give the defaults. A value of the
//! wrong type or out of its range fails the load, and the error names
//! the key.

use std::path::{Path, PathBuf};

/// The name of the config file in a data directory.
pub const CONFIG_NAME: &str = "config.toml";

/// The default scrollback cap of a pane, in lines.
pub const DEFAULT_SCROLLBACK_LINES: usize = lptr_grid::DEFAULT_SCROLLBACK_LINES;

/// The largest scrollback cap of a pane, in lines.
pub const MAX_SCROLLBACK_LINES: usize = lptr_grid::MAX_SCROLLBACK_LINES;

/// The key of the scrollback cap.
pub const KEY_SCROLLBACK_LINES: &str = "terminal.scrollback_lines";

/// The key of the detach key sequence.
pub const KEY_DETACH_KEYS: &str = "terminal.detach_keys";

/// The terminal keys of one config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalConfig {
    /// The scrollback cap of a new pane, in lines.
    pub scrollback_lines: usize,
    /// The detach key sequence, when the file names one.
    pub detach_keys: Option<String>,
}

impl Default for TerminalConfig {
    fn default() -> Self {
        Self {
            scrollback_lines: DEFAULT_SCROLLBACK_LINES,
            detach_keys: None,
        }
    }
}

/// Why the config file did not load.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The file exists and cannot be read.
    #[error("the config file {} cannot be read: {source}", path.display())]
    Read {
        /// The path of the file.
        path: PathBuf,
        /// The error of the operating system.
        #[source]
        source: std::io::Error,
    },

    /// The file is no TOML document.
    #[error("the config file {} is no TOML document", path.display())]
    Syntax {
        /// The path of the file.
        path: PathBuf,
    },

    /// A key holds a value of the wrong type or out of its range.
    #[error("the config file {} holds an invalid value for {key}", path.display())]
    Invalid {
        /// The path of the file.
        path: PathBuf,
        /// The full name of the key.
        key: &'static str,
    },
}

impl TerminalConfig {
    /// Load the terminal keys of the config file of a data directory.
    pub fn load(data_dir: &Path) -> Result<Self, ConfigError> {
        let path = data_dir.join(CONFIG_NAME);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(source) => return Err(ConfigError::Read { path, source }),
        };
        Self::parse(&text, &path)
    }

    /// Read the terminal keys of one config text.
    ///
    /// `path` names the file in an error.
    pub fn parse(text: &str, path: &Path) -> Result<Self, ConfigError> {
        let table: toml::Table = text.parse().map_err(|_| ConfigError::Syntax {
            path: path.to_path_buf(),
        })?;
        let invalid = |key| ConfigError::Invalid {
            path: path.to_path_buf(),
            key,
        };
        let mut config = Self::default();
        let Some(terminal) = table.get("terminal") else {
            return Ok(config);
        };
        let terminal = terminal.as_table().ok_or(invalid(KEY_SCROLLBACK_LINES))?;
        if let Some(value) = terminal.get("scrollback_lines") {
            let lines = value
                .as_integer()
                .and_then(|lines| usize::try_from(lines).ok())
                .filter(|lines| *lines <= MAX_SCROLLBACK_LINES)
                .ok_or(invalid(KEY_SCROLLBACK_LINES))?;
            config.scrollback_lines = lines;
        }
        if let Some(value) = terminal.get("detach_keys") {
            let keys = value.as_str().ok_or(invalid(KEY_DETACH_KEYS))?;
            config.detach_keys = Some(keys.to_string());
        }
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The keys, their defaults, and their bounds.
    ///
    /// Falsification: drop the range filter of `scrollback_lines`. The
    /// value 10 001 then loads, and its assertion goes RED.
    #[test]
    fn terminal_keys_and_bounds() {
        let path = Path::new("/data/config.toml");
        assert_eq!(
            TerminalConfig::parse("", path).expect("an empty file loads"),
            TerminalConfig::default()
        );
        assert_eq!(TerminalConfig::default().scrollback_lines, 5000);
        let config = TerminalConfig::parse(
            "listen_port = 47100\n[terminal]\nscrollback_lines = 0\ndetach_keys = \"ctrl-a,q\"\n",
            path,
        )
        .expect("the keys load");
        assert_eq!(config.scrollback_lines, 0);
        assert_eq!(config.detach_keys.as_deref(), Some("ctrl-a,q"));
        let config = TerminalConfig::parse("[terminal]\nscrollback_lines = 10000\n", path)
            .expect("the largest cap loads");
        assert_eq!(config.scrollback_lines, 10_000);

        for (text, key) in [
            (
                "[terminal]\nscrollback_lines = 10001\n",
                KEY_SCROLLBACK_LINES,
            ),
            ("[terminal]\nscrollback_lines = -1\n", KEY_SCROLLBACK_LINES),
            (
                "[terminal]\nscrollback_lines = \"many\"\n",
                KEY_SCROLLBACK_LINES,
            ),
            ("[terminal]\ndetach_keys = 3\n", KEY_DETACH_KEYS),
        ] {
            match TerminalConfig::parse(text, path) {
                Err(ConfigError::Invalid { key: got, .. }) => assert_eq!(got, key, "{text}"),
                other => panic!("{text} must fail on {key}, got {other:?}"),
            }
        }
        assert!(matches!(
            TerminalConfig::parse("[terminal", path),
            Err(ConfigError::Syntax { .. })
        ));

        let dir = tempfile::tempdir().expect("the directory must open");
        assert_eq!(
            TerminalConfig::load(dir.path()).expect("a missing file gives the defaults"),
            TerminalConfig::default()
        );
    }
}
