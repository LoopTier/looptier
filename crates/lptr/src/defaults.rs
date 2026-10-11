//! The default Point of the command line.
//!
//! A connect command takes its Point from the first source that has a
//! value: the positional argument, the `LPTR_POINT` variable, then the
//! `[default_point]` table of the CLI config file. `lptr point use`
//! writes that table.
//!
//! The CLI config file is `config.toml` in the CLI config directory.
//! The directory is `LPTR_CONFIG_DIR` when that variable is set and not
//! empty. Else it is the platform config directory plus the product
//! directory name. The Service never reads the file.
//!
//! The count rule decides an omitted Point by the count of positional
//! arguments. It reads no trust store and no name list, so a session
//! name that looks like a Device ID prefix stays a session name.

use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::client::ClientError;
use crate::i18n::Catalog;
use crate::output::eprint_line;
use crate::text::visible_one_line;

/// The variable that moves the CLI config directory.
pub const CONFIG_DIR_VAR: &str = "LPTR_CONFIG_DIR";

/// The variable that names the Point of one shell.
pub const POINT_VAR: &str = "LPTR_POINT";

/// The name of the CLI config file in the config directory.
pub const CONFIG_FILE: &str = "config.toml";

/// The table of the default Point in the config file.
pub const DEFAULT_POINT_TABLE: &str = "default_point";

/// The word of the config source in the output of `point use`.
///
/// The word is stable. Scripts read it in the `--json` form.
pub const SOURCE_CONFIG: &str = "config";

/// The mode of the config directory that the CLI creates.
const CONFIG_DIR_MODE: u32 = 0o700;

/// The mode of the config file that the CLI writes.
const CONFIG_FILE_MODE: u32 = 0o600;

/// The length of the short form of a Device ID.
const SHORT_ID_LEN: usize = lptr_identity::device_id::SHORT_LEN;

/// The product directory name under a platform base directory.
///
/// The data directory of the Service and the CLI config directory use
/// the same name: `LoopTier` on macOS, `looptier` elsewhere.
pub fn product_dir_name() -> &'static str {
    if cfg!(target_os = "macos") {
        "LoopTier"
    } else {
        "looptier"
    }
}

/// Why the default Point or the CLI config is not available.
#[derive(Debug, thiserror::Error)]
pub enum DefaultsError {
    /// The platform gives no config directory, and the variable is unset.
    #[error("cannot determine the config directory")]
    NoConfigDir,

    /// The config file exists and cannot be read.
    #[error("the config file {} cannot be read: {source}", path.display())]
    Read {
        /// The path of the file.
        path: PathBuf,
        /// The error of the operating system.
        #[source]
        source: io::Error,
    },

    /// The config file is no TOML document.
    #[error("the config file {} is no TOML document", path.display())]
    Syntax {
        /// The path of the file.
        path: PathBuf,
    },

    /// A key of the default Point holds a value of the wrong type.
    #[error("the config file {} holds an invalid value for {key}", path.display())]
    Invalid {
        /// The path of the file.
        path: PathBuf,
        /// The full name of the key.
        key: &'static str,
    },

    /// The config file cannot be written.
    #[error("the config file {} cannot be written: {source}", path.display())]
    Write {
        /// The path of the file.
        path: PathBuf,
        /// The error of the operating system.
        #[source]
        source: io::Error,
    },

    /// No source names a Point.
    #[error("no Point is given and no default Point is set")]
    NoDefaultPoint,
}

impl DefaultsError {
    /// Render the error as one catalog line, without the error prefix.
    pub fn render(&self, cat: &Catalog) -> String {
        match self {
            DefaultsError::NoConfigDir => cat.get("error-no-config-dir"),
            DefaultsError::Read { path, source } => cat.get2(
                "error-config-read",
                "path",
                &path.display().to_string(),
                "detail",
                &source.to_string(),
            ),
            DefaultsError::Syntax { path } => {
                cat.get1("error-config-syntax", "path", &path.display().to_string())
            }
            DefaultsError::Invalid { path, key } => cat.get2(
                "error-config-invalid",
                "path",
                &path.display().to_string(),
                "key",
                key,
            ),
            DefaultsError::Write { path, source } => cat.get2(
                "error-config-write",
                "path",
                &path.display().to_string(),
                "detail",
                &source.to_string(),
            ),
            DefaultsError::NoDefaultPoint => cat.get("error-no-default-point"),
        }
    }

    /// Print the error line on stderr and return the exit code 1.
    pub fn report(&self, cat: &Catalog) -> i32 {
        eprint_line(format_args!("{}: {}", cat.error_prefix(), self.render(cat)));
        lptr_ipc::EXIT_CODE_ERROR
    }
}

/// Pick the CLI config directory.
///
/// `variable` is the value of [`CONFIG_DIR_VAR`]. `base` is the platform
/// config directory. An empty variable counts as unset.
pub fn config_dir_from(
    variable: Option<std::ffi::OsString>,
    base: Option<PathBuf>,
) -> Result<PathBuf, DefaultsError> {
    match variable {
        Some(dir) if !dir.is_empty() => Ok(PathBuf::from(dir)),
        _ => base
            .map(|base| base.join(product_dir_name()))
            .ok_or(DefaultsError::NoConfigDir),
    }
}

/// The CLI config directory of this process.
pub fn config_dir() -> Result<PathBuf, DefaultsError> {
    config_dir_from(std::env::var_os(CONFIG_DIR_VAR), dirs::config_dir())
}

/// The value of [`POINT_VAR`] in this process, when set and not empty.
pub fn point_from_env() -> Option<String> {
    point_from_env_value(std::env::var_os(POINT_VAR))
}

/// The Point that a value of [`POINT_VAR`] names.
///
/// An empty value counts as unset. A value that is no Unicode text
/// reads as its lossy text. Such a value never matches a Point, so the
/// command fails and names it. It never reads as unset, because the
/// default of the config file would then apply in its place.
fn point_from_env_value(value: Option<OsString>) -> Option<String> {
    value
        .filter(|value| !value.is_empty())
        .map(|value| value.to_string_lossy().into_owned())
}

/// The default Point of the config file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultPoint {
    /// The full Device ID.
    pub id: String,
    /// The display name at `point use` time.
    pub name: String,
    /// The time of `point use`, in RFC 3339 form and UTC.
    pub set_at: String,
}

impl DefaultPoint {
    /// The short form of the stored Device ID.
    pub fn short_id(&self) -> &str {
        short_of(&self.id)
    }
}

/// Return the short form of a Device ID text.
///
/// A text shorter than the short form stays whole.
fn short_of(id: &str) -> &str {
    id.char_indices()
        .nth(SHORT_ID_LEN)
        .map_or(id, |(end, _)| &id[..end])
}

/// The CLI config file: its path and its tables.
///
/// The CLI changes the default Point table only. Every other table of
/// the file stays as it was. On macOS the config directory is the data
/// directory by default, so the `[terminal]` table can share the file.
#[derive(Debug, Clone)]
pub struct CliConfig {
    /// The path of the file.
    path: PathBuf,
    /// The tables of the file.
    table: toml::Table,
    /// The default Point that the table holds.
    default_point: Option<DefaultPoint>,
}

impl CliConfig {
    /// Load the config file of a config directory.
    ///
    /// A missing file gives an empty config. A file that does not parse,
    /// or a default Point table of the wrong shape, fails the load.
    pub fn load(dir: &Path) -> Result<Self, DefaultsError> {
        let path = dir.join(CONFIG_FILE);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
            Err(source) => return Err(DefaultsError::Read { path, source }),
        };
        Self::parse(&text, path)
    }

    /// Read one config text. `path` names the file in an error.
    pub fn parse(text: &str, path: PathBuf) -> Result<Self, DefaultsError> {
        let table: toml::Table = text
            .parse()
            .map_err(|_| DefaultsError::Syntax { path: path.clone() })?;
        let default_point = read_default_point(&table, &path)?;
        Ok(Self {
            path,
            table,
            default_point,
        })
    }

    /// The path of the config file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The default Point, when the file holds one.
    pub fn default_point(&self) -> Option<&DefaultPoint> {
        self.default_point.as_ref()
    }

    /// Set the default Point. [`CliConfig::save`] writes the change.
    pub fn set_default_point(&mut self, point: DefaultPoint) {
        let mut entry = toml::Table::new();
        entry.insert("id".to_string(), toml::Value::String(point.id.clone()));
        entry.insert("name".to_string(), toml::Value::String(point.name.clone()));
        entry.insert(
            "set_at".to_string(),
            toml::Value::String(point.set_at.clone()),
        );
        self.table
            .insert(DEFAULT_POINT_TABLE.to_string(), toml::Value::Table(entry));
        self.default_point = Some(point);
    }

    /// Remove the default Point and return the Point that it held.
    ///
    /// [`CliConfig::save`] writes the change.
    pub fn clear_default_point(&mut self) -> Option<DefaultPoint> {
        self.table.remove(DEFAULT_POINT_TABLE);
        self.default_point.take()
    }

    /// Write the config file through a temporary file and a rename.
    ///
    /// The call creates a missing directory with mode 0700. The file
    /// gets mode 0600. A reader never sees a half-written file.
    pub fn save(&self) -> Result<(), DefaultsError> {
        let write_error = |source| DefaultsError::Write {
            path: self.path.clone(),
            source,
        };
        let text = toml::to_string(&self.table)
            .map_err(|error| write_error(io::Error::other(error.to_string())))?;
        let dir = self
            .path
            .parent()
            .ok_or_else(|| write_error(io::Error::other("the config path has no directory")))?;
        if !dir.is_dir() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(CONFIG_DIR_MODE)
                .create(dir)
                .map_err(write_error)?;
        }
        let temporary = dir.join(format!(".{CONFIG_FILE}.{}.tmp", std::process::id()));
        let written = write_new_file(&temporary, text.as_bytes())
            .and_then(|()| fs::rename(&temporary, &self.path));
        if let Err(error) = written {
            let _ = fs::remove_file(&temporary);
            return Err(write_error(error));
        }
        Ok(())
    }
}

/// Write a new file with mode 0600 and flush it to the disk.
///
/// A file of the same name that exists fails the call.
fn write_new_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(CONFIG_FILE_MODE)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Read the default Point table of a parsed config file.
///
/// A missing table gives no default. A table needs the three keys as
/// strings, and a key of another shape names itself in the error.
fn read_default_point(
    table: &toml::Table,
    path: &Path,
) -> Result<Option<DefaultPoint>, DefaultsError> {
    let invalid = |key| DefaultsError::Invalid {
        path: path.to_path_buf(),
        key,
    };
    let Some(value) = table.get(DEFAULT_POINT_TABLE) else {
        return Ok(None);
    };
    let entry = value.as_table().ok_or(invalid(DEFAULT_POINT_TABLE))?;
    let text = |name: &str, key: &'static str| {
        entry
            .get(name)
            .and_then(toml::Value::as_str)
            .map(str::to_string)
            .ok_or(invalid(key))
    };
    let id = text("id", "default_point.id")?;
    if id.is_empty() {
        return Err(invalid("default_point.id"));
    }
    Ok(Some(DefaultPoint {
        id,
        name: text("name", "default_point.name")?,
        set_at: text("set_at", "default_point.set_at")?,
    }))
}

/// Where the Point of one command came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PointSource {
    /// The command line named the Point.
    Positional,
    /// The [`POINT_VAR`] variable named the Point.
    Env,
    /// The default Point of the config file named the Point.
    Config {
        /// The stored display name.
        name: String,
        /// The path of the config file.
        path: PathBuf,
    },
}

/// The Point of one connect command and its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPoint {
    /// The value that the Service resolves: a prefix or a full ID.
    pub value: String,
    /// The source of the value.
    pub source: PointSource,
}

impl ResolvedPoint {
    /// A Point that the command line named.
    pub fn positional(value: String) -> Self {
        Self {
            value,
            source: PointSource::Positional,
        }
    }

    /// The stderr line that names the resolved Point.
    ///
    /// A Point of the command line gives no line. A Point of the config
    /// gives its name and short ID. A Point of the variable gives the
    /// value and the variable, because no name is stored.
    pub fn notice(&self, cat: &Catalog) -> Option<String> {
        match &self.source {
            PointSource::Positional => None,
            PointSource::Env => Some(cat.get1(
                "msg-point-from-env",
                "value",
                &visible_one_line(&self.value),
            )),
            PointSource::Config { name, .. } => Some(cat.get2(
                "msg-point-from-config",
                "name",
                &visible_one_line(name),
                "short",
                short_of(&self.value),
            )),
        }
    }

    /// Print the stderr line of [`ResolvedPoint::notice`], if any.
    ///
    /// A connect command calls this before it acts. Stdout stays as the
    /// command defines it.
    pub fn announce(&self, cat: &Catalog) {
        if let Some(line) = self.notice(cat) {
            eprint_line(line);
        }
    }

    /// The line that names the source of a Point that did not resolve.
    ///
    /// The Service answers an unknown or a malformed Point with one of
    /// a few codes. For a Point of the variable or the config, the line
    /// names that source. Every other error and source gives no line.
    pub fn error_note(&self, cat: &Catalog, error: &ClientError) -> Option<String> {
        let ClientError::IpcError(error) = error else {
            return None;
        };
        if !is_point_error(&error.code) {
            return None;
        }
        match &self.source {
            PointSource::Positional => None,
            PointSource::Env => Some(cat.get1(
                "error-point-source-env",
                "value",
                &visible_one_line(&self.value),
            )),
            PointSource::Config { path, .. } => Some(cat.get1(
                "error-point-source-config",
                "path",
                &path.display().to_string(),
            )),
        }
    }

    /// Print the line of [`ResolvedPoint::error_note`], if any.
    pub fn print_error_note(&self, cat: &Catalog, error: &ClientError) {
        if let Some(line) = self.error_note(cat, error) {
            eprint_line(line);
        }
    }
}

/// Whether a Service error code says that the Point did not resolve.
fn is_point_error(code: &str) -> bool {
    [
        lptr_ipc::ERR_NO_LINK,
        lptr_ipc::ERR_PREFIX_EMPTY,
        lptr_ipc::ERR_PREFIX_TOO_LONG,
        lptr_ipc::ERR_PREFIX_TOO_SHORT,
        lptr_ipc::ERR_PREFIX_NOT_BASE32,
        lptr_ipc::ERR_TARGET_NOT_FOUND,
    ]
    .contains(&code)
}

/// Pick the Point of one connect command from its three sources.
///
/// The order is the positional, then `env`, then the default Point of
/// the config. `load_config` runs only when the first two give nothing.
/// An empty `env` counts as unset.
pub fn resolve_point(
    positional: Option<String>,
    env: Option<String>,
    load_config: impl FnOnce() -> Result<CliConfig, DefaultsError>,
) -> Result<ResolvedPoint, DefaultsError> {
    if let Some(value) = positional {
        return Ok(ResolvedPoint::positional(value));
    }
    if let Some(value) = env.filter(|value| !value.is_empty()) {
        return Ok(ResolvedPoint {
            value,
            source: PointSource::Env,
        });
    }
    let config = load_config()?;
    let point = config
        .default_point()
        .ok_or(DefaultsError::NoDefaultPoint)?;
    Ok(ResolvedPoint {
        value: point.id.clone(),
        source: PointSource::Config {
            name: point.name.clone(),
            path: config.path().to_path_buf(),
        },
    })
}

/// Pick the Point of one connect command in this process.
///
/// The call reads [`POINT_VAR`] and the config file of [`config_dir`].
pub fn resolve_point_here(positional: Option<String>) -> Result<ResolvedPoint, DefaultsError> {
    resolve_point(positional, point_from_env(), || {
        CliConfig::load(&config_dir()?)
    })
}

/// Split the positional arguments of a connect command by their count.
///
/// The form of the command is `[<point>]` followed by `trailing` fixed
/// arguments. More values than `trailing` make the first one the Point.
/// Else the Point is omitted, and every value is a fixed argument. The
/// call reads no value, so a value that looks like a Point stays what
/// its place says.
pub fn split_point(mut positionals: Vec<String>, trailing: usize) -> (Option<String>, Vec<String>) {
    if positionals.len() > trailing {
        let point = positionals.remove(0);
        (Some(point), positionals)
    } else {
        (None, positionals)
    }
}

/// Split one remote argument of a Files command by the colon rule.
///
/// The text before the first `:` names the Point when it is a valid
/// Device ID prefix. Such a prefix has 4 to 52 base32 characters. The rest is the path on
/// that Point, and it can be empty. Every other argument is a path on
/// the default Point, whole. A path whose first part looks like a prefix
/// takes `./` or `/` in front, as with scp. The rule reads no trust
/// store, so it never asks which Points exist.
///
/// The Point that the split gives goes to [`resolve_point_here`] as the
/// positional value.
pub fn split_remote(argument: &str) -> (Option<String>, String) {
    if let Some((prefix, path)) = argument.split_once(':') {
        let length = prefix.len();
        let base32 = prefix
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'A'..=b'Z' | b'2'..=b'7'));
        if base32
            && (lptr_identity::device_id::MIN_PREFIX_LEN..=lptr_identity::device_id::FULL_LEN)
                .contains(&length)
        {
            return (Some(prefix.to_string()), path.to_string());
        }
    }
    (None, argument.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A valid prefix before the first colon names the Point. Every
    /// other argument is a path on the default Point.
    ///
    /// Falsification: take the text before any colon as the Point. The
    /// `./abcd:x` case then names the Point `./abcd`, and the test goes
    /// RED.
    #[test]
    fn split_remote_reads_the_colon_rule() {
        let split = |text: &str| split_remote(text);
        assert_eq!(split("abcd:"), (Some("abcd".to_string()), String::new()));
        assert_eq!(
            split("abcd:~/x"),
            (Some("abcd".to_string()), "~/x".to_string())
        );
        assert_eq!(
            split("ABCD:x:y"),
            (Some("ABCD".to_string()), "x:y".to_string())
        );
        assert_eq!(split("abcd"), (None, "abcd".to_string()));
        assert_eq!(split("./abcd:x"), (None, "./abcd:x".to_string()));
        assert_eq!(split("/abcd:x"), (None, "/abcd:x".to_string()));
        assert_eq!(split("abc:x"), (None, "abc:x".to_string()));
        assert_eq!(split("abc1:x"), (None, "abc1:x".to_string()));
        assert_eq!(
            split(&format!("{FULL_ID}:x")),
            (Some(FULL_ID.to_string()), "x".to_string())
        );
        assert_eq!(
            split(&format!("{FULL_ID}a:x")),
            (None, format!("{FULL_ID}a:x"))
        );
        assert_eq!(split(""), (None, String::new()));
    }

    /// A full Device ID for the cases.
    const FULL_ID: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrst";

    /// A config of one default Point in a temporary directory.
    fn stored(dir: &Path) -> CliConfig {
        let mut config = CliConfig::load(dir).expect("an empty directory must load");
        config.set_default_point(DefaultPoint {
            id: FULL_ID.to_string(),
            name: "office".to_string(),
            set_at: "2026-10-02T08:00:00Z".to_string(),
        });
        config
    }

    /// The variable wins over the platform base, and empty means unset.
    ///
    /// Falsification: drop the empty check in `config_dir_from`. The
    /// second assertion then goes RED.
    #[test]
    fn config_dir_takes_the_variable_then_the_base() {
        let base = Some(PathBuf::from("/base"));
        assert_eq!(
            config_dir_from(Some("/moved".into()), base.clone()).expect("a directory"),
            PathBuf::from("/moved")
        );
        assert_eq!(
            config_dir_from(Some("".into()), base.clone()).expect("a directory"),
            PathBuf::from("/base").join(product_dir_name())
        );
        assert_eq!(
            config_dir_from(None, base).expect("a directory"),
            PathBuf::from("/base").join(product_dir_name())
        );
        assert!(matches!(
            config_dir_from(None, None),
            Err(DefaultsError::NoConfigDir)
        ));
    }

    /// The product name is the same for the data and the config directory.
    #[test]
    fn product_dir_name_follows_the_platform() {
        let expected = if cfg!(target_os = "macos") {
            "LoopTier"
        } else {
            "looptier"
        };
        assert_eq!(product_dir_name(), expected);
    }

    /// A write and a read give the same default Point and the modes.
    ///
    /// The directory is new, so the call creates it with mode 0700. The
    /// file gets mode 0600. A table of another key survives the write.
    ///
    /// Falsification: drop the mode of `write_new_file`. The file mode
    /// assertion then goes RED.
    #[test]
    fn round_trip_keeps_the_point_the_modes_and_other_tables() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().expect("a temporary directory");
        let dir = tmp.path().join("config");
        fs::create_dir(&dir).expect("the directory");
        fs::write(
            dir.join(CONFIG_FILE),
            "[terminal]\ndetach_keys = \"ctrl-a\"\n",
        )
        .expect("the seed file");
        let config = stored(&dir);
        config.save().expect("the save must pass");

        let back = CliConfig::load(&dir).expect("the load must pass");
        let point = back.default_point().expect("a default Point");
        assert_eq!(point.id, FULL_ID);
        assert_eq!(point.name, "office");
        assert_eq!(point.set_at, "2026-10-02T08:00:00Z");
        assert_eq!(point.short_id(), "abcdefghijkl");
        let text = fs::read_to_string(dir.join(CONFIG_FILE)).expect("the file");
        assert!(text.contains("[terminal]"), "the other table stays: {text}");
        assert!(text.contains("[default_point]"), "the table: {text}");
        let mode = fs::metadata(dir.join(CONFIG_FILE))
            .expect("the file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "the file mode");

        let fresh = tmp.path().join("new");
        let config = stored(&fresh);
        config.save().expect("the save must create the directory");
        let mode = fs::metadata(&fresh)
            .expect("the directory")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "the directory mode");
        let leftovers: Vec<_> = fs::read_dir(&fresh)
            .expect("the directory")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from(CONFIG_FILE)]);
    }

    /// A clear removes the table and keeps the other tables.
    #[test]
    fn clear_removes_only_the_default_point() {
        let tmp = tempfile::TempDir::new().expect("a temporary directory");
        let mut config = stored(tmp.path());
        config.save().expect("the save");
        let removed = config.clear_default_point().expect("a removed Point");
        assert_eq!(removed.id, FULL_ID);
        assert!(config.clear_default_point().is_none(), "nothing is left");
        config.save().expect("the save");
        let back = CliConfig::load(tmp.path()).expect("the load");
        assert!(back.default_point().is_none());
    }

    /// A missing file means no default, and a broken file fails.
    ///
    /// A text that is no TOML gives the syntax error with the path. A
    /// table of the wrong shape names its key.
    #[test]
    fn missing_file_is_empty_and_a_broken_file_fails() {
        let tmp = tempfile::TempDir::new().expect("a temporary directory");
        let config = CliConfig::load(tmp.path()).expect("a missing file loads");
        assert!(config.default_point().is_none());

        let path = tmp.path().join(CONFIG_FILE);
        match CliConfig::parse("[default_point", path.clone()) {
            Err(DefaultsError::Syntax { path: named }) => assert_eq!(named, path),
            other => panic!("expected the syntax error, got {other:?}"),
        }
        match CliConfig::parse("default_point = 3", path.clone()) {
            Err(DefaultsError::Invalid { key, .. }) => assert_eq!(key, "default_point"),
            other => panic!("expected the invalid key, got {other:?}"),
        }
        match CliConfig::parse("[default_point]\nid = 7\n", path.clone()) {
            Err(DefaultsError::Invalid { key, .. }) => assert_eq!(key, "default_point.id"),
            other => panic!("expected the invalid key, got {other:?}"),
        }
        let cat = Catalog::english();
        let line = DefaultsError::Syntax { path: path.clone() }.render(&cat);
        assert!(line.contains(&path.display().to_string()), "{line}");
    }

    /// The order is the positional, the variable, then the config.
    ///
    /// The config loads only when the first two give nothing. An empty
    /// variable counts as unset. With no source the call fails.
    ///
    /// Falsification: check the config before the variable in
    /// `resolve_point`. The variable assertion then goes RED.
    #[test]
    fn resolve_order_positional_env_config() {
        let tmp = tempfile::TempDir::new().expect("a temporary directory");
        let config = stored(tmp.path());

        let never = || -> Result<CliConfig, DefaultsError> { panic!("the config must not load") };
        let point =
            resolve_point(Some("aaaa".into()), Some("bbbb".into()), never).expect("the positional");
        assert_eq!(point, ResolvedPoint::positional("aaaa".into()));

        let point = resolve_point(None, Some("bbbb".into()), never).expect("the variable");
        assert_eq!(point.value, "bbbb");
        assert_eq!(point.source, PointSource::Env);

        let point =
            resolve_point(None, Some(String::new()), || Ok(config.clone())).expect("the config");
        assert_eq!(point.value, FULL_ID);
        assert_eq!(
            point.source,
            PointSource::Config {
                name: "office".into(),
                path: tmp.path().join(CONFIG_FILE),
            }
        );

        let empty = CliConfig::load(tmp.path().join("none").as_path()).expect("empty");
        assert!(matches!(
            resolve_point(None, None, || Ok(empty)),
            Err(DefaultsError::NoDefaultPoint)
        ));
        assert!(matches!(
            resolve_point(None, None, || Err(DefaultsError::NoConfigDir)),
            Err(DefaultsError::NoConfigDir)
        ));
    }

    /// The stderr line names the source; a positional gives no line.
    ///
    /// Falsification: return a line for the positional source in
    /// `ResolvedPoint::notice`. The first assertion then goes RED.
    #[test]
    fn notice_line_per_source() {
        let cat = Catalog::english();
        assert_eq!(ResolvedPoint::positional("abcd".into()).notice(&cat), None);
        let env = ResolvedPoint {
            value: "zzzz".into(),
            source: PointSource::Env,
        };
        assert_eq!(
            env.notice(&cat).as_deref(),
            Some("Point: zzzz (LPTR_POINT)")
        );
        let config = ResolvedPoint {
            value: FULL_ID.into(),
            source: PointSource::Config {
                name: "office\u{1b}[31m".into(),
                path: PathBuf::from("/c/config.toml"),
            },
        };
        assert_eq!(
            config.notice(&cat).as_deref(),
            Some("Point: office\\x1b[31m (abcdefghijkl)")
        );
    }

    /// The variable names a Point when it is set and not empty. A value
    /// that is no Unicode text reads as its lossy text, not as unset.
    ///
    /// Falsification: read the variable with `std::env::var` again, so a
    /// non-Unicode value gives nothing. The last assertion goes RED.
    #[test]
    fn point_variable_reads_every_set_value() {
        use std::os::unix::ffi::OsStringExt;
        assert_eq!(point_from_env_value(None), None);
        assert_eq!(point_from_env_value(Some(OsString::new())), None);
        assert_eq!(
            point_from_env_value(Some(OsString::from("abcd"))).as_deref(),
            Some("abcd")
        );
        let raw = OsString::from_vec(vec![b'a', b'b', 0xff]);
        assert_eq!(
            point_from_env_value(Some(raw)).as_deref(),
            Some("ab\u{fffd}"),
            "a non-Unicode value reads as its lossy text"
        );
    }

    /// A Point error names the source; other errors and sources do not.
    #[test]
    fn error_note_names_the_source_of_a_point_error() {
        let cat = Catalog::english();
        let no_link = ClientError::IpcError(lptr_ipc::IpcError::simple(
            lptr_ipc::ERR_NO_LINK,
            "error-no-link",
        ));
        let other = ClientError::IpcError(lptr_ipc::IpcError::simple(
            lptr_ipc::ERR_SPAWN_FAILED,
            "error-spawn-failed",
        ));
        let env = ResolvedPoint {
            value: "zzzz".into(),
            source: PointSource::Env,
        };
        let note = env.error_note(&cat, &no_link).expect("a note");
        assert!(
            note.contains("LPTR_POINT") && note.contains("zzzz"),
            "{note}"
        );
        assert_eq!(env.error_note(&cat, &other), None);
        assert_eq!(env.error_note(&cat, &ClientError::NoService), None);

        let config = ResolvedPoint {
            value: FULL_ID.into(),
            source: PointSource::Config {
                name: "office".into(),
                path: PathBuf::from("/c/config.toml"),
            },
        };
        let note = config.error_note(&cat, &no_link).expect("a note");
        assert!(
            note.contains("/c/config.toml") && note.contains("lptr point use"),
            "{note}"
        );
        assert_eq!(
            ResolvedPoint::positional("abcd".into()).error_note(&cat, &no_link),
            None
        );
    }

    /// The count rule splits by the count alone.
    ///
    /// For the form `[<point>] <x>`, two values give the Point and `x`.
    /// One value gives `x` alone, even when it looks like a prefix. For
    /// the form `[<point>]`, one value is the Point.
    ///
    /// Falsification: make the first value the Point whenever it is a
    /// valid prefix. The one-value assertion then goes RED.
    #[test]
    fn split_point_by_count() {
        let two = vec!["abcd".to_string(), "build".to_string()];
        assert_eq!(
            split_point(two, 1),
            (Some("abcd".to_string()), vec!["build".to_string()])
        );
        let one = vec!["abcd".to_string()];
        assert_eq!(split_point(one.clone(), 1), (None, one.clone()));
        assert_eq!(split_point(one, 0), (Some("abcd".to_string()), Vec::new()));
        assert_eq!(split_point(Vec::new(), 0), (None, Vec::new()));
    }
}
