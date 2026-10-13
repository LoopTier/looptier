//! The unit file of systemd and the plist of launchd as pure text
//! builders, the folder rules of each, and the write of either file.

use super::{IoOperation, ManagerError};
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The file name of the LaunchAgent plist.
pub const PLIST_NAME: &str = "dev.looptier.lptr.plist";

/// The label of the LaunchAgent.
pub const LAUNCHD_LABEL: &str = "dev.looptier.lptr";

/// The systemd user unit for the Service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitFile {
    /// The absolute path of the binary that the unit starts.
    pub binary: PathBuf,
    /// The data directory, when it is not the platform default.
    pub data_dir: Option<PathBuf>,
}

impl UnitFile {
    /// The unit text.
    ///
    /// The `Environment=` line appears only with a data directory. The
    /// unit sets no `KillMode=`, no `TimeoutStopSec=`, no `After=`, and
    /// no `Wants=`. The Service retries the network in its own loops.
    ///
    /// Each path is one unit word. A `%` is doubled in both words (a
    /// specifier). A `$` is doubled in the `ExecStart=` word (a
    /// variable). A word with a space or a quote is quoted whole.
    pub fn text(&self) -> String {
        let mut text = String::new();
        text.push_str("[Unit]\n");
        text.push_str("Description=LoopTier Service\n");
        text.push_str("StartLimitIntervalSec=0\n");
        text.push('\n');
        text.push_str("[Service]\n");
        text.push_str("Type=exec\n");
        text.push_str(&format!(
            "ExecStart={} service run\n",
            exec_start_word(&self.binary.to_string_lossy())
        ));
        if let Some(data_dir) = &self.data_dir {
            text.push_str(&format!(
                "Environment={}\n",
                environment_word("LPTR_DATA_DIR", &data_dir.to_string_lossy())
            ));
        }
        text.push_str("Restart=on-failure\n");
        text.push_str("RestartSec=1\n");
        text.push_str("RestartSteps=5\n");
        text.push_str("RestartMaxDelaySec=60\n");
        text.push('\n');
        text.push_str("[Install]\n");
        text.push_str("WantedBy=default.target\n");
        text
    }
}

/// The binary path as the first word of `ExecStart=`.
///
/// systemd expands `%` specifiers and `$` variables in that line, so
/// both characters are doubled. A path with a space or a quote is
/// quoted whole.
fn exec_start_word(path: &str) -> String {
    quote_unit_word(&path.replace('%', "%%").replace('$', "$$"))
}

/// One `NAME=value` assignment as a word of `Environment=`.
///
/// systemd expands `%` specifiers in that line and no variables, so
/// only `%` is doubled. The whole assignment is quoted when the value
/// holds a space or a quote: `Environment="LPTR_DATA_DIR=/a b"`.
fn environment_word(name: &str, value: &str) -> String {
    quote_unit_word(&format!("{name}={}", value.replace('%', "%%")))
}

/// Quote one word of a unit line when it holds a space or a quote.
///
/// systemd splits `ExecStart=` and `Environment=` on whitespace. A
/// word without such a character stays as it is, so the common text
/// matches the specification line for line.
fn quote_unit_word(word: &str) -> String {
    if word
        .chars()
        .any(|c| c.is_whitespace() || c == '"' || c == '\'' || c == '\\')
    {
        let escaped = word.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        word.to_string()
    }
}

/// The folder of the user units: `$XDG_CONFIG_HOME/systemd/user/`, else
/// `~/.config/systemd/user/`.
pub fn unit_dir() -> Option<PathBuf> {
    unit_dir_from(
        std::env::var_os("XDG_CONFIG_HOME"),
        std::env::var_os("HOME"),
    )
}

/// The unit folder from the two variables.
///
/// systemd reads `XDG_CONFIG_HOME` only as an absolute path. A relative
/// or empty value is ignored, and `HOME/.config` is used.
fn unit_dir_from(config_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let base = match config_home.map(PathBuf::from) {
        Some(dir) if dir.is_absolute() => dir,
        _ => PathBuf::from(home?).join(".config"),
    };
    Some(base.join("systemd").join("user"))
}

/// The LaunchAgent plist for the Service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plist {
    /// The absolute path of the binary that the agent starts.
    pub binary: PathBuf,
    /// The data directory, when it is not the platform default.
    pub data_dir: Option<PathBuf>,
}

impl Plist {
    /// The plist text.
    ///
    /// The `EnvironmentVariables` dictionary appears only with a data
    /// directory. The plist sets no `StandardOutPath` and no
    /// `StandardErrorPath`.
    pub fn text(&self) -> String {
        let mut text = String::new();
        text.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
        text.push_str(
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
             \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
        );
        text.push_str("<plist version=\"1.0\">\n<dict>\n");
        text.push_str("  <key>Label</key>\n");
        text.push_str(&format!("  <string>{LAUNCHD_LABEL}</string>\n"));
        text.push_str("  <key>ProgramArguments</key>\n  <array>\n");
        text.push_str(&format!(
            "    <string>{}</string>\n",
            xml_escape(&self.binary.to_string_lossy())
        ));
        text.push_str("    <string>service</string>\n    <string>run</string>\n  </array>\n");
        text.push_str("  <key>RunAtLoad</key>\n  <true/>\n");
        text.push_str("  <key>KeepAlive</key>\n  <dict>\n");
        text.push_str("    <key>SuccessfulExit</key>\n    <false/>\n  </dict>\n");
        text.push_str("  <key>ProcessType</key>\n  <string>Interactive</string>\n");
        text.push_str("  <key>AbandonProcessGroup</key>\n  <true/>\n");
        if let Some(data_dir) = &self.data_dir {
            text.push_str("  <key>EnvironmentVariables</key>\n  <dict>\n");
            text.push_str("    <key>LPTR_DATA_DIR</key>\n");
            text.push_str(&format!(
                "    <string>{}</string>\n",
                xml_escape(&data_dir.to_string_lossy())
            ));
            text.push_str("  </dict>\n");
        }
        text.push_str("</dict>\n</plist>\n");
        text
    }
}

/// Escape the three characters that XML text cannot hold.
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The LaunchAgents folder of the user: `~/Library/LaunchAgents/`.
pub fn launch_agents_dir() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(Path::new(&home).join("Library").join("LaunchAgents"))
}

/// Write the unit file or the plist with mode 0644 under the home of the
/// user.
///
/// The text goes to a temporary file in the same folder, private at
/// first. The mode is set, then the rename replaces the file in one
/// step. The manager never reads a half-written file.
pub fn write_manager_file(path: &Path, text: &str) -> Result<(), ManagerError> {
    let io_error = |source| ManagerError::Io {
        operation: IoOperation::WriteFile(path.to_path_buf()),
        source,
    };
    let dir = path
        .parent()
        .ok_or_else(|| io_error(std::io::Error::other("the file path has no folder")))?;
    let name = path
        .file_name()
        .ok_or_else(|| io_error(std::io::Error::other("the file path has no name")))?;
    fs::create_dir_all(dir).map_err(|source| ManagerError::Io {
        operation: IoOperation::CreateFolder(dir.to_path_buf()),
        source,
    })?;
    let temp = temp_file_path(dir, &name.to_string_lossy());
    // A killed install can leave a temporary file of a recycled pid.
    // The open below creates a new file only, so remove such a file.
    match fs::remove_file(&temp) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(ManagerError::Io {
                operation: IoOperation::RemoveFile(temp),
                source,
            });
        }
    }
    let result =
        write_temp_file(&temp, text).and_then(|()| fs::rename(&temp, path).map_err(io_error));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// The temporary file of one write of `name` in `dir`. The name carries
/// the pid, so two installs at one time never share it.
fn temp_file_path(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!(".{name}.{}.tmp", std::process::id()))
}

/// Write `text` to the temporary file and set mode 0644.
fn write_temp_file(temp: &Path, text: &str) -> Result<(), ManagerError> {
    let io_error = |source| ManagerError::Io {
        operation: IoOperation::WriteFile(temp.to_path_buf()),
        source,
    };
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(temp)
        .map_err(io_error)?;
    file.write_all(text.as_bytes()).map_err(io_error)?;
    file.sync_all().map_err(io_error)?;
    file.set_permissions(fs::Permissions::from_mode(0o644))
        .map_err(io_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A temporary file that a killed install left under the pid of this
    /// process does not block the write. The file gets the new text with
    /// mode 0644, and no temporary file stays.
    ///
    /// Falsification: drop the removal of the leftover file in
    /// `write_manager_file`. The open with `create_new` then fails and
    /// the first assertion goes RED.
    #[test]
    fn a_leftover_temporary_file_is_replaced() {
        let dir = tempfile::TempDir::new().expect("a unit folder");
        let path = dir.path().join("lptr.service");
        let temp = temp_file_path(dir.path(), "lptr.service");
        fs::write(&temp, "stale").expect("a leftover temporary file");

        let result = write_manager_file(&path, "[Unit]\n");
        assert!(result.is_ok(), "the write passes: {result:?}");
        assert_eq!(fs::read_to_string(&path).ok().as_deref(), Some("[Unit]\n"));
        let mode = fs::metadata(&path).map(|meta| meta.permissions().mode() & 0o777);
        assert_eq!(mode.ok(), Some(0o644));
        assert!(!temp.exists(), "no temporary file stays");
    }

    /// The unit text equals the specification block line for line. The
    /// `Environment=` line appears only with a data directory, and no
    /// `After=`, `Wants=`, or `KillMode=` line exists.
    ///
    /// Falsification: add `After=network.target` to `text()`. The
    /// equality assertion goes RED.
    #[test]
    fn unit_text_matches_the_spec() {
        let plain = UnitFile {
            binary: PathBuf::from("/usr/local/bin/lptr"),
            data_dir: None,
        };
        let expected = "[Unit]\n\
            Description=LoopTier Service\n\
            StartLimitIntervalSec=0\n\
            \n\
            [Service]\n\
            Type=exec\n\
            ExecStart=/usr/local/bin/lptr service run\n\
            Restart=on-failure\n\
            RestartSec=1\n\
            RestartSteps=5\n\
            RestartMaxDelaySec=60\n\
            \n\
            [Install]\n\
            WantedBy=default.target\n";
        assert_eq!(plain.text(), expected);

        let custom = UnitFile {
            binary: PathBuf::from("/usr/local/bin/lptr"),
            data_dir: Some(PathBuf::from("/srv/lptr-data")),
        };
        let text = custom.text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[6], "ExecStart=/usr/local/bin/lptr service run");
        assert_eq!(lines[7], "Environment=LPTR_DATA_DIR=/srv/lptr-data");
        assert_eq!(text.lines().count(), expected.lines().count() + 1);
        for text in [plain.text(), text.clone()] {
            for key in ["After=", "Wants=", "KillMode=", "TimeoutStopSec="] {
                assert!(!text.contains(key), "the unit must not carry {key}");
            }
        }
    }

    /// A path with a space is quoted whole in both lines; a plain path
    /// is not quoted. The `Environment=` word quotes the whole
    /// assignment, as `systemd.service(5)` requires.
    ///
    /// Falsification: quote only the value of the assignment. The
    /// `Environment=` assertion goes RED.
    #[test]
    fn a_path_with_a_space_is_quoted() {
        assert_eq!(quote_unit_word("/opt/lptr"), "/opt/lptr");
        assert_eq!(
            quote_unit_word("/home/a b/lptr"),
            "\"/home/a b/lptr\"".to_string()
        );
        let unit = UnitFile {
            binary: PathBuf::from("/home/a b/lptr"),
            data_dir: Some(PathBuf::from("/home/a b/data")),
        };
        let text = unit.text();
        assert!(
            text.contains("ExecStart=\"/home/a b/lptr\" service run\n"),
            "the binary word is quoted: {text}"
        );
        assert!(
            text.contains("Environment=\"LPTR_DATA_DIR=/home/a b/data\"\n"),
            "the whole assignment is quoted: {text}"
        );
    }

    /// `%` is doubled in both words. `$` is doubled in the `ExecStart=`
    /// word only. A quote inside a word is escaped inside the quotes.
    ///
    /// Falsification: drop the `$` doubling of `exec_start_word`. The
    /// first assertion goes RED.
    #[test]
    fn unit_words_escape_specifiers_and_variables() {
        assert_eq!(
            exec_start_word("/opt/100%/$HOME/lptr"),
            "/opt/100%%/$$HOME/lptr"
        );
        assert_eq!(
            environment_word("LPTR_DATA_DIR", "/srv/100%/$d"),
            "LPTR_DATA_DIR=/srv/100%%/$d"
        );
        assert_eq!(
            exec_start_word("/opt/a \"b\"/lptr"),
            "\"/opt/a \\\"b\\\"/lptr\""
        );
    }

    /// `XDG_CONFIG_HOME` counts only as an absolute path; a relative or
    /// an empty value gives `HOME/.config`.
    #[test]
    fn a_relative_config_home_is_ignored() {
        let home = Some(OsString::from("/home/u"));
        assert_eq!(
            unit_dir_from(Some(OsString::from("/etc/x")), home.clone()),
            Some(PathBuf::from("/etc/x/systemd/user"))
        );
        for value in ["cfg", "./cfg", ""] {
            assert_eq!(
                unit_dir_from(Some(OsString::from(value)), home.clone()),
                Some(PathBuf::from("/home/u/.config/systemd/user")),
                "{value:?} is ignored"
            );
        }
        assert_eq!(unit_dir_from(Some(OsString::from("cfg")), None), None);
    }

    /// The plist text equals the specification block. The
    /// `EnvironmentVariables` dictionary appears only with a data
    /// directory; no `StandardErrorPath` exists.
    ///
    /// Falsification: drop the `AbandonProcessGroup` lines. The
    /// equality assertion goes RED.
    #[test]
    fn plist_text_matches_the_spec() {
        let plain = Plist {
            binary: PathBuf::from("/usr/local/bin/lptr"),
            data_dir: None,
        };
        let expected = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
            <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
            <plist version=\"1.0\">\n\
            <dict>\n\
            \x20 <key>Label</key>\n\
            \x20 <string>dev.looptier.lptr</string>\n\
            \x20 <key>ProgramArguments</key>\n\
            \x20 <array>\n\
            \x20   <string>/usr/local/bin/lptr</string>\n\
            \x20   <string>service</string>\n\
            \x20   <string>run</string>\n\
            \x20 </array>\n\
            \x20 <key>RunAtLoad</key>\n\
            \x20 <true/>\n\
            \x20 <key>KeepAlive</key>\n\
            \x20 <dict>\n\
            \x20   <key>SuccessfulExit</key>\n\
            \x20   <false/>\n\
            \x20 </dict>\n\
            \x20 <key>ProcessType</key>\n\
            \x20 <string>Interactive</string>\n\
            \x20 <key>AbandonProcessGroup</key>\n\
            \x20 <true/>\n\
            </dict>\n\
            </plist>\n";
        assert_eq!(plain.text(), expected);

        let custom = Plist {
            binary: PathBuf::from("/usr/local/bin/lptr"),
            data_dir: Some(PathBuf::from("/Users/a/data")),
        };
        let text = custom.text();
        assert!(text.contains(
            "  <key>EnvironmentVariables</key>\n  <dict>\n    <key>LPTR_DATA_DIR</key>\n    <string>/Users/a/data</string>\n  </dict>\n"
        ));
        assert!(!plain.text().contains("EnvironmentVariables"));
        for text in [plain.text(), text] {
            assert!(!text.contains("StandardErrorPath"));
            assert!(!text.contains("StandardOutPath"));
        }
    }
}
