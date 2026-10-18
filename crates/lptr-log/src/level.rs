//! The log level of one run and its three sources.
//!
//! The level comes from `RUST_LOG` when it is set, else from the
//! `--log-level` flag of `service run`, else from the `log_level` key of
//! `<data-dir>/service.toml`, else it is `info`. `RUST_LOG` keeps the full
//! directive syntax of `tracing_subscriber::EnvFilter`. The flag and the
//! key take `info`, `debug`, or `trace`. An unknown key value gives `info`
//! and one warning, and the Service starts.

use std::fmt;
use std::path::Path;
use std::str::FromStr;
use tracing_subscriber::EnvFilter;

/// The name of the Service configuration file in the data directory.
pub const CONFIG_FILE_NAME: &str = "service.toml";

/// The name of the level key in that file.
pub const CONFIG_LEVEL_KEY: &str = "log_level";

/// The environment variable with the developer filter.
pub const ENV_FILTER_VARIABLE: &str = "RUST_LOG";

/// A level of the flag or the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    /// The default: the operator lines.
    Info,
    /// The lines of each retry and each refusal; full names and paths.
    Debug,
    /// Every line.
    Trace,
}

impl LogLevel {
    /// The names that the flag and the key accept, in order.
    pub const NAMES: [&'static str; 3] = ["info", "debug", "trace"];

    /// The name of this level, as the flag and the key spell it.
    pub fn as_str(self) -> &'static str {
        match self {
            LogLevel::Info => "info",
            LogLevel::Debug => "debug",
            LogLevel::Trace => "trace",
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A level name outside `info`, `debug`, and `trace`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown log level {0:?}; use info, debug, or trace")]
pub struct UnknownLevel(pub String);

impl FromStr for LogLevel {
    type Err = UnknownLevel;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "info" => Ok(LogLevel::Info),
            "debug" => Ok(LogLevel::Debug),
            "trace" => Ok(LogLevel::Trace),
            other => Err(UnknownLevel(other.to_string())),
        }
    }
}

/// The `log_level` key as the configuration file holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigLevel {
    /// No file, or a file without the key.
    Absent,
    /// The key holds a known level.
    Level(LogLevel),
    /// The key holds this unknown value.
    Unknown(String),
    /// The file exists and cannot be read or parsed. The value is the
    /// reason.
    Unreadable(String),
}

/// Read the `log_level` key of `<data_dir>/service.toml`.
///
/// A missing file is [`ConfigLevel::Absent`]. Any other read error, a
/// syntax error, and a key that is not a string are
/// [`ConfigLevel::Unreadable`] with the reason.
pub fn read_config_level(data_dir: &Path) -> ConfigLevel {
    let path = data_dir.join(CONFIG_FILE_NAME);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return ConfigLevel::Absent,
        Err(error) => return ConfigLevel::Unreadable(error.to_string()),
    };
    parse_config_level(&text)
}

/// Read the `log_level` key of one configuration text.
pub fn parse_config_level(text: &str) -> ConfigLevel {
    let table: toml::Table = match text.parse() {
        Ok(table) => table,
        Err(error) => return ConfigLevel::Unreadable(error.to_string()),
    };
    match table.get(CONFIG_LEVEL_KEY) {
        None => ConfigLevel::Absent,
        Some(toml::Value::String(value)) => match value.parse::<LogLevel>() {
            Ok(level) => ConfigLevel::Level(level),
            Err(UnknownLevel(value)) => ConfigLevel::Unknown(value),
        },
        Some(other) => ConfigLevel::Unreadable(format!(
            "{CONFIG_LEVEL_KEY} must be a string, not {}",
            other.type_str()
        )),
    }
}

/// Where the level of a run came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LevelSource {
    /// `RUST_LOG` with its full directive syntax.
    EnvFilter,
    /// `service run --log-level`.
    Flag,
    /// The `log_level` key of `service.toml`.
    Config,
    /// None of the three: `info`.
    Default,
}

impl fmt::Display for LevelSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LevelSource::EnvFilter => ENV_FILTER_VARIABLE,
            LevelSource::Flag => "--log-level",
            LevelSource::Config => CONFIG_FILE_NAME,
            LevelSource::Default => "default",
        })
    }
}

/// One warning that the level selection raised. The Service logs each
/// one after the install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LevelWarning {
    /// The key holds this unknown value; the key is ignored.
    UnknownConfigValue(String),
    /// The file cannot be read or parsed for this reason; the key is
    /// ignored.
    ConfigUnreadable(String),
    /// `RUST_LOG` holds this text, which is no filter; the variable is
    /// ignored.
    EnvFilterInvalid {
        /// The text of the variable.
        value: String,
        /// The parse error.
        error: String,
    },
}

/// The prefix of every target of LoopTier.
///
/// The crates of LoopTier start with it. A catalog line with its own
/// target uses a name such as `lptr::tsnet`. A filter directive matches a
/// target by its prefix, so one directive covers them all.
pub const LOOPTIER_TARGET: &str = "lptr";

/// The filter directives of one level: `off` for every target, then the
/// level for the LoopTier targets.
///
/// A library of the process, for example the vendored EasyTier core,
/// thus writes no line. Its lines are no catalog templates. Only
/// `RUST_LOG` can turn them on.
pub fn looptier_filter(level: LogLevel) -> String {
    format!("off,{LOOPTIER_TARGET}={level}")
}

/// The level of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LevelSelection {
    /// The filter directives for the subscriber. The flag, the key, and
    /// the default give [`looptier_filter`]; `RUST_LOG` gives its own
    /// text.
    pub filter: String,
    /// The source that gave the filter.
    pub source: LevelSource,
    /// The warnings of the sources that lost or failed.
    pub warnings: Vec<LevelWarning>,
}

/// Select the level of one run from the three sources.
///
/// `env_filter` is the value of `RUST_LOG`. An empty value counts as
/// unset. A value that is no filter gives a warning, and the next source
/// applies. `flag` is `--log-level`. `config` is the key of the file. The
/// order is `RUST_LOG`, the flag, the key, then `info`.
///
/// `RUST_LOG` replaces the whole filter, with no floor for the lines of
/// the Service. A value such as `lptr_daemon=debug` thus hides the start
/// and the ready line of the target `lptr`. The form
/// `RUST_LOG=lptr=info,<target>=debug` keeps those lines and turns one
/// target to `debug`.
pub fn select(
    env_filter: Option<&str>,
    flag: Option<LogLevel>,
    config: &ConfigLevel,
) -> LevelSelection {
    let mut warnings = Vec::new();
    match config {
        ConfigLevel::Unknown(value) => {
            warnings.push(LevelWarning::UnknownConfigValue(value.clone()));
        }
        ConfigLevel::Unreadable(reason) => {
            warnings.push(LevelWarning::ConfigUnreadable(reason.clone()));
        }
        ConfigLevel::Absent | ConfigLevel::Level(_) => {}
    }
    if let Some(value) = env_filter.map(str::trim).filter(|value| !value.is_empty()) {
        match EnvFilter::try_new(value) {
            Ok(_) => {
                return LevelSelection {
                    filter: value.to_string(),
                    source: LevelSource::EnvFilter,
                    warnings,
                };
            }
            Err(error) => warnings.push(LevelWarning::EnvFilterInvalid {
                value: value.to_string(),
                error: error.to_string(),
            }),
        }
    }
    let (level, source) = match (flag, config) {
        (Some(level), _) => (level, LevelSource::Flag),
        (None, ConfigLevel::Level(level)) => (*level, LevelSource::Config),
        (None, _) => (LogLevel::Info, LevelSource::Default),
    };
    LevelSelection {
        filter: looptier_filter(level),
        source,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The three sources apply in order: `RUST_LOG`, the flag, the key,
    /// then `info`. An unknown key value is a warning beside the result.
    ///
    /// Falsification: swap the flag and the key in `select`. The row with
    /// both set then names the key and the test goes RED.
    #[test]
    fn sources_apply_in_order() {
        let key = ConfigLevel::Level(LogLevel::Debug);
        /// One row: the three sources, then the filter and the source.
        type Row<'a> = (
            Option<&'a str>,
            Option<LogLevel>,
            &'a ConfigLevel,
            &'a str,
            LevelSource,
        );
        let rows: [Row<'_>; 5] = [
            (
                None,
                None,
                &ConfigLevel::Absent,
                "off,lptr=info",
                LevelSource::Default,
            ),
            (None, None, &key, "off,lptr=debug", LevelSource::Config),
            (
                None,
                Some(LogLevel::Trace),
                &key,
                "off,lptr=trace",
                LevelSource::Flag,
            ),
            (
                Some("warn"),
                Some(LogLevel::Trace),
                &key,
                "warn",
                LevelSource::EnvFilter,
            ),
            (
                Some("lptr_daemon=debug,warn"),
                None,
                &ConfigLevel::Absent,
                "lptr_daemon=debug,warn",
                LevelSource::EnvFilter,
            ),
        ];
        for (env, flag, config, filter, source) in rows {
            let selection = select(env, flag, config);
            assert_eq!(selection.filter, filter, "{env:?} {flag:?} {config:?}");
            assert_eq!(selection.source, source, "{env:?} {flag:?} {config:?}");
            assert!(selection.warnings.is_empty());
        }
    }

    /// An unknown key value gives `info` and one warning with the value.
    /// A flag beside it still wins, and the warning stays.
    #[test]
    fn unknown_key_value_warns_and_gives_info() {
        let config = ConfigLevel::Unknown("loud".to_string());
        let selection = select(None, None, &config);
        assert_eq!(selection.filter, "off,lptr=info");
        assert_eq!(selection.source, LevelSource::Default);
        assert_eq!(
            selection.warnings,
            vec![LevelWarning::UnknownConfigValue("loud".to_string())]
        );

        let selection = select(None, Some(LogLevel::Debug), &config);
        assert_eq!(selection.filter, "off,lptr=debug");
        assert_eq!(selection.source, LevelSource::Flag);
        assert_eq!(selection.warnings.len(), 1);
    }

    /// An empty `RUST_LOG` counts as unset. A `RUST_LOG` that is no
    /// filter gives a warning, and the next source applies.
    #[test]
    fn env_filter_empty_or_invalid_falls_through() {
        let selection = select(Some("  "), Some(LogLevel::Trace), &ConfigLevel::Absent);
        assert_eq!(selection.filter, "off,lptr=trace");
        assert_eq!(selection.source, LevelSource::Flag);
        assert!(selection.warnings.is_empty());

        let selection = select(Some("lptr_daemon=loud"), None, &ConfigLevel::Absent);
        assert_eq!(selection.filter, "off,lptr=info");
        assert_eq!(selection.source, LevelSource::Default);
        assert!(matches!(
            selection.warnings.as_slice(),
            [LevelWarning::EnvFilterInvalid { value, .. }] if value == "lptr_daemon=loud"
        ));
    }

    /// The file read: no file, the key, an unknown value, a key of the
    /// wrong type, and a syntax error.
    #[test]
    fn config_level_reads_the_file() {
        let dir = tempfile::TempDir::new().expect("a data directory");
        assert_eq!(read_config_level(dir.path()), ConfigLevel::Absent);

        let path = dir.path().join(CONFIG_FILE_NAME);
        std::fs::write(&path, "log_level = \"debug\"\n").expect("write");
        assert_eq!(
            read_config_level(dir.path()),
            ConfigLevel::Level(LogLevel::Debug)
        );

        std::fs::write(&path, "other = 1\n").expect("write");
        assert_eq!(read_config_level(dir.path()), ConfigLevel::Absent);

        std::fs::write(&path, "log_level = \"loud\"\n").expect("write");
        assert_eq!(
            read_config_level(dir.path()),
            ConfigLevel::Unknown("loud".to_string())
        );

        std::fs::write(&path, "log_level = 7\n").expect("write");
        assert!(matches!(
            read_config_level(dir.path()),
            ConfigLevel::Unreadable(reason) if reason.contains("must be a string")
        ));

        std::fs::write(&path, "log_level = \n").expect("write");
        assert!(matches!(
            read_config_level(dir.path()),
            ConfigLevel::Unreadable(_)
        ));
    }

    /// The level names parse in both directions.
    #[test]
    fn level_names_round_trip() {
        for name in LogLevel::NAMES {
            let level: LogLevel = name.parse().expect("a known name");
            assert_eq!(level.as_str(), name);
            assert_eq!(level.to_string(), name);
        }
        assert_eq!(
            "INFO".parse::<LogLevel>(),
            Err(UnknownLevel("INFO".to_string()))
        );
    }
}
