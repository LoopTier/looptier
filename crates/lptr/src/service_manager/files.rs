//! The unit file of systemd and the plist of launchd as pure text
//! builders, the folder rules of each, and the write of either file.

use super::{HolderUnitsDetail, IoOperation, ManagerError};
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
    /// The `Environment=` line of the data directory appears only with a
    /// data directory. The line `Environment=LPTR_HOLDER_ACTIVATION=socket`
    /// always appears. The unit sets no `KillMode=`, no `TimeoutStopSec=`, no `After=`, and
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
        // The Service reaches the holder through the socket unit, and it
        // never starts a holder itself.
        text.push_str(&format!(
            "Environment={}\n",
            environment_word(HOLDER_ACTIVATION_VAR, HOLDER_ACTIVATION_SOCKET)
        ));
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

/// The variable that tells the Service how the holder starts.
pub use lptr_cap_terminal::holder::activation::SERVICE_ACTIVATION_VAR as HOLDER_ACTIVATION_VAR;

/// The value of [`HOLDER_ACTIVATION_VAR`] under the socket unit.
pub use lptr_cap_terminal::holder::activation::SERVICE_ACTIVATION_SOCKET as HOLDER_ACTIVATION_SOCKET;

/// The longest socket path that `sun_path` holds: 108 bytes with the
/// closing zero (unix(7)).
pub const MAX_SOCKET_PATH_BYTES: usize = 107;

/// The socket unit of the session holder: `lptr-holder.socket`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolderSocketUnit {
    /// The absolute data directory. The unit names it always, also the
    /// default one.
    pub data_dir: PathBuf,
}

impl HolderSocketUnit {
    /// The unit text.
    ///
    /// systemd binds `<data dir>/holder.sock` with the mode 0600, and it
    /// makes a missing folder with the mode 0700. The socket starts at
    /// boot through `sockets.target`, with linger.
    ///
    /// systemd expands `%` specifiers in `ListenStream=`, so `%` is
    /// doubled. It takes the rest of the value as the path, with no quote
    /// removal (`config_parse_socket_listen` and `sockaddr_un_set_path` of
    /// systemd v257). A space thus stays as it is, and no quote is added.
    ///
    /// A socket path over [`MAX_SOCKET_PATH_BYTES`] fails with the detail
    /// `socket_path`.
    pub fn text(&self) -> Result<String, ManagerError> {
        let path = self
            .data_dir
            .join(lptr_cap_terminal::holder::socket::SOCKET_NAME);
        if path.as_os_str().len() > MAX_SOCKET_PATH_BYTES {
            return Err(ManagerError::HolderUnits {
                detail: HolderUnitsDetail::SocketPath(path),
            });
        }
        let mut text = String::new();
        text.push_str("[Unit]\n");
        text.push_str("Description=LoopTier session holder socket\n");
        text.push('\n');
        text.push_str("[Socket]\n");
        text.push_str(&format!(
            "ListenStream={}\n",
            path.to_string_lossy().replace('%', "%%")
        ));
        text.push_str("SocketMode=0600\n");
        text.push_str("DirectoryMode=0700\n");
        text.push('\n');
        text.push_str("[Install]\n");
        text.push_str("WantedBy=sockets.target\n");
        Ok(text)
    }
}

/// The service unit of the session holder: `lptr-holder.service`.
///
/// The unit has no `[Install]` section: the socket unit alone starts it.
/// It sets no `Restart=`, so the default `no` holds. A restart could not
/// bring back the ptys of the sessions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HolderServiceUnit {
    /// The absolute path of the binary that runs the holder.
    pub binary: PathBuf,
    /// The absolute data directory. The unit names it always.
    pub data_dir: PathBuf,
}

impl HolderServiceUnit {
    /// The unit text.
    ///
    /// The binary and the data directory are each one word of
    /// `ExecStart=`, with the quote rule of the Service unit.
    pub fn text(&self) -> String {
        let mut text = String::new();
        text.push_str("[Unit]\n");
        text.push_str("Description=LoopTier session holder\n");
        text.push('\n');
        text.push_str("[Service]\n");
        text.push_str("Type=exec\n");
        text.push_str(&format!(
            "ExecStart={} --data-dir {} holder run\n",
            exec_start_word(&self.binary.to_string_lossy()),
            exec_start_word(&self.data_dir.to_string_lossy())
        ));
        text
    }
}

/// The program path of a unit text. It is the first word of the one
/// `ExecStart=` line, with the quote rule of [`UnitFile::text`] undone.
///
/// The reader knows only the form that [`UnitFile::text`] writes. That
/// form has one `ExecStart=` line. The reader counts each assignment
/// whose key is `ExecStart` with the spaces around it removed, as systemd
/// does. A count other than one gives `None`. An empty value resets the
/// list in systemd, and the reader does not follow a reset. A word with a `%` or a `$` that is not
/// doubled is not of that form. It gives `None`, and so does a quote that
/// does not close.
pub fn unit_program(text: &str) -> Option<PathBuf> {
    let mut values = text
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(key, _)| key.trim() == "ExecStart")
        .map(|(_, value)| value.trim_start());
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let word = match value.strip_prefix('"') {
        Some(rest) => {
            let mut word = String::new();
            let mut chars = rest.chars();
            loop {
                match chars.next()? {
                    '\\' => word.push(chars.next()?),
                    '"' => break,
                    c => word.push(c),
                }
            }
            word
        }
        None => value.split_whitespace().next()?.to_string(),
    };
    let mut path = String::with_capacity(word.len());
    let mut chars = word.chars();
    while let Some(c) = chars.next() {
        // The writer doubles each `%` and each `$`.
        if (c == '%' || c == '$') && chars.next() != Some(c) {
            return None;
        }
        path.push(c);
    }
    (!path.is_empty()).then(|| PathBuf::from(path))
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
    lptr_cap_terminal::holder::activation::user_unit_dir()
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
        text.push_str(PLIST_HEADER);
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

/// The first line of each plist that [`Plist::text`] writes.
const PLIST_HEADER: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";

/// Escape the three characters that XML text cannot hold.
fn xml_escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The program path of a plist text: the first `<string>` of the
/// `ProgramArguments` array, with the escape of [`Plist::text`] undone.
///
/// The reader knows only the form that [`Plist::text`] writes. `None`
/// means that the text holds no such entry, or that the text is not of
/// that form. A text without the XML header of that form gives `None`.
/// A binary plist gives `None` too. A value can hold an XML part that the
/// form never writes. Such a value gives `None` too. The parts are a
/// character reference, another entity, a comment, and a `CDATA` part.
/// The form holds no comment, so a text with a comment anywhere gives
/// `None`. A comment can hold the words of a false entry. The reader then
/// names no path, and no status reads the wrong file.
pub fn plist_program(text: &str) -> Option<PathBuf> {
    let body = text.strip_prefix(PLIST_HEADER)?;
    if body.contains("<!--") {
        return None;
    }
    let (_, rest) = body.split_once("<key>ProgramArguments</key>")?;
    let (_, rest) = rest.split_once("<string>")?;
    let (value, _) = rest.split_once("</string>")?;
    xml_unescape(value).map(PathBuf::from)
}

/// Undo [`xml_escape`]. `None` when `text` holds a `<`, or a `&` that
/// does not start one of the three escapes.
fn xml_unescape(text: &str) -> Option<String> {
    if text.contains('<') {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let (byte, len) = [("&amp;", '&'), ("&lt;", '<'), ("&gt;", '>')]
            .iter()
            .find(|(escape, _)| rest.starts_with(escape))
            .map(|(escape, byte)| (*byte, escape.len()))?;
        out.push(byte);
        rest = &rest[len..];
    }
    out.push_str(rest);
    Some(out)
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
            Environment=LPTR_HOLDER_ACTIVATION=socket\n\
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
        assert_eq!(lines[8], "Environment=LPTR_HOLDER_ACTIVATION=socket");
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

    /// A data directory with a space and a `%` in its path.
    const ODD_DATA_DIR: &str = "/home/a b/100%/data";

    /// The socket unit equals the specification block line for line.
    ///
    /// The `%` of the path is doubled, as systemd expands specifiers in
    /// `ListenStream=`. The space stays as it is with no quote: systemd
    /// v257 takes the rest of the value as the path. The unit binds the
    /// socket with the mode 0600 and starts it through `sockets.target`.
    ///
    /// Falsification: quote the `ListenStream=` path with
    /// `quote_unit_word`. The odd path assertion goes RED.
    #[test]
    fn holder_socket_unit_text() {
        let plain = HolderSocketUnit {
            data_dir: PathBuf::from("/home/u/.local/share/looptier"),
        };
        let expected = "[Unit]\n\
            Description=LoopTier session holder socket\n\
            \n\
            [Socket]\n\
            ListenStream=/home/u/.local/share/looptier/holder.sock\n\
            SocketMode=0600\n\
            DirectoryMode=0700\n\
            \n\
            [Install]\n\
            WantedBy=sockets.target\n";
        assert_eq!(plain.text().expect("the path fits"), expected);

        let odd = HolderSocketUnit {
            data_dir: PathBuf::from(ODD_DATA_DIR),
        };
        let text = odd.text().expect("the path fits");
        assert!(
            text.contains("\nListenStream=/home/a b/100%%/data/holder.sock\n"),
            "the % is doubled and the space stays: {text}"
        );
        assert_eq!(text.lines().count(), expected.lines().count());
    }

    /// The service unit of the holder equals the specification block.
    ///
    /// The unit names the binary and the data directory. Each is one word
    /// with the quote rule of the Service unit. It has no `[Install]`
    /// section and no `Restart=` line.
    ///
    /// Falsification: drop the `exec_start_word` of the data directory.
    /// The odd path then splits into two words, and the assertion goes
    /// RED.
    #[test]
    fn holder_service_unit_text() {
        let plain = HolderServiceUnit {
            binary: PathBuf::from("/usr/local/bin/lptr"),
            data_dir: PathBuf::from("/home/u/.local/share/looptier"),
        };
        let expected = "[Unit]\n\
            Description=LoopTier session holder\n\
            \n\
            [Service]\n\
            Type=exec\n\
            ExecStart=/usr/local/bin/lptr --data-dir /home/u/.local/share/looptier holder run\n";
        assert_eq!(plain.text(), expected);

        let odd = HolderServiceUnit {
            binary: PathBuf::from("/opt/my tools/lptr"),
            data_dir: PathBuf::from(ODD_DATA_DIR),
        };
        let text = odd.text();
        assert!(
            text.contains(
                "\nExecStart=\"/opt/my tools/lptr\" --data-dir \"/home/a b/100%%/data\" holder run\n"
            ),
            "each path is one quoted word with the % doubled: {text}"
        );
        for key in ["[Install]", "Restart=", "KillMode="] {
            assert!(!text.contains(key), "the holder unit must not carry {key}");
        }
    }

    /// The Service unit names the activation of the holder, with and
    /// without a data directory.
    ///
    /// Falsification: drop the activation line of `UnitFile::text`. Both
    /// assertions go RED.
    #[test]
    fn service_unit_names_the_activation() {
        for data_dir in [None, Some(PathBuf::from(ODD_DATA_DIR))] {
            let text = UnitFile {
                binary: PathBuf::from("/usr/local/bin/lptr"),
                data_dir,
            }
            .text();
            let service = text
                .split("[Service]\n")
                .nth(1)
                .and_then(|rest| rest.split("\n\n").next())
                .expect("the unit has a [Service] section");
            assert!(
                service
                    .lines()
                    .any(|line| line == "Environment=LPTR_HOLDER_ACTIVATION=socket"),
                "the [Service] section names the activation: {text}"
            );
        }
    }

    /// A socket path of 108 bytes is refused with `manager_failed` and the
    /// detail `socket_path`. A path of 107 bytes fits.
    ///
    /// unix(7): `sun_path` holds 108 bytes with the closing zero.
    ///
    /// Falsification: compare with `>=` 109 in `HolderSocketUnit::text`.
    /// The 108-byte path then passes, and the refusal assertion goes RED.
    #[test]
    fn a_long_socket_path_is_refused() {
        let suffix = "/holder.sock".len();
        let dir_of = |len: usize| PathBuf::from(format!("/{}", "d".repeat(len - suffix - 1)));
        let fits = HolderSocketUnit {
            data_dir: dir_of(107),
        };
        assert_eq!(fits.data_dir.join("holder.sock").as_os_str().len(), 107);
        assert!(fits.text().is_ok(), "a path of 107 bytes fits");

        let long = HolderSocketUnit {
            data_dir: dir_of(108),
        };
        let path = long.data_dir.join("holder.sock");
        assert_eq!(path.as_os_str().len(), 108);
        let error = long.text().expect_err("a path of 108 bytes must fail");
        assert_eq!(error.code(), "manager_failed");
        match &error {
            ManagerError::HolderUnits { detail } => {
                assert_eq!(detail, &HolderUnitsDetail::SocketPath(path));
                assert_eq!(detail.word(), "socket_path");
            }
            other => panic!("the holder units refuse the path: {other:?}"),
        }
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

    /// Make a link to a program in a new folder. Answer the folder, the
    /// link path, and the resolved path of the program.
    fn linked_program() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::TempDir::new().expect("a folder");
        let root = fs::canonicalize(dir.path()).expect("the folder resolves");
        fs::create_dir(root.join("Cellar")).expect("a folder");
        fs::create_dir(root.join("bin")).expect("a folder");
        let program = root.join("Cellar/lptr");
        fs::write(&program, "#!/bin/sh\n").expect("a program");
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755))
            .expect("an executable program");
        let link = root.join("bin/lptr");
        std::os::unix::fs::symlink(&program, &link).expect("a link");
        (dir, link, program)
    }

    /// The plist names the stable path: the link by which the program
    /// started, not the program behind it.
    ///
    /// Falsification: let `stable_path` resolve the links of its result.
    /// The plist then names the program, and the assertion goes RED.
    #[test]
    fn plist_names_the_stable_path() {
        let (_dir, link, program) = linked_program();
        let binary = super::super::stable_path(link.as_os_str(), None, Path::new("/"), &program);
        let text = Plist {
            binary,
            data_dir: None,
        }
        .text();
        let expected = format!(
            "  <key>ProgramArguments</key>\n  <array>\n    <string>{}</string>\n",
            link.display()
        );
        assert!(text.contains(&expected), "{text}");
        assert!(
            !text.contains(&program.display().to_string()),
            "the plist names no resolved path: {text}"
        );
    }

    /// The program path of a plist reads back as it went in, also with
    /// the three escaped bytes. A text with no `ProgramArguments` gives
    /// no path.
    ///
    /// Falsification: undo `&amp;` first in `plist_program`. The text
    /// `&amp;lt;` then reads as `<`, and the first assertion goes RED.
    #[test]
    fn the_plist_program_reads_back() {
        let binary = PathBuf::from("/opt/a&lt; <b> & c/lptr");
        let text = Plist {
            binary: binary.clone(),
            data_dir: Some(PathBuf::from("/srv/data")),
        }
        .text();
        assert_eq!(plist_program(&text), Some(binary));
        assert_eq!(plist_program("<plist><dict></dict></plist>"), None);
    }

    /// A value with a character reference gives no path. The reader
    /// knows only the three escapes that the install writes.
    ///
    /// Falsification: keep a `&` that starts no known escape in
    /// `xml_unescape`. The reader then gives `/tmp/a&#38;b/lptr`, a path
    /// that the plist does not name, and the first assertion goes RED.
    #[test]
    fn a_character_reference_gives_no_path() {
        let text = Plist {
            binary: PathBuf::from("/tmp/a&b/lptr"),
            data_dir: None,
        }
        .text()
        .replace("&amp;", "&#38;");
        assert!(
            text.contains("<string>/tmp/a&#38;b/lptr</string>"),
            "{text}"
        );
        assert_eq!(plist_program(&text), None);
        let cdata = Plist {
            binary: PathBuf::from("/tmp/lptr"),
            data_dir: None,
        }
        .text()
        .replace("<string>/tmp/lptr", "<string><![CDATA[/tmp/x]]>");
        assert_eq!(plist_program(&cdata), None, "a CDATA part");
    }

    /// The program path of a unit text undoes the quote rule of the
    /// writer. A word that the writer cannot write gives no path.
    ///
    /// Falsification: keep the doubled `%` in `unit_program`. The second
    /// path then reads `100%%`, and its assertion goes RED.
    #[test]
    fn the_unit_program_undoes_the_quote_rule() {
        for binary in [
            "/usr/local/bin/lptr",
            "/home/a b/100%/$x/lptr",
            "/tmp/q\"uote\\back/lptr",
        ] {
            let text = UnitFile {
                binary: PathBuf::from(binary),
                data_dir: Some(PathBuf::from("/srv/data")),
            }
            .text();
            assert_eq!(unit_program(&text), Some(PathBuf::from(binary)), "{text}");
        }
        assert_eq!(unit_program("ExecStart=/a%b service run\n"), None);
        assert_eq!(unit_program("ExecStart=\"/a b service run\n"), None);
        assert_eq!(unit_program("[Service]\nType=exec\n"), None);
    }

    /// A unit text with more than one `ExecStart` assignment gives no path.
    /// The inputs are a reset line, two paths, and an empty first line.
    /// Three more inputs have spaces or a tab before the `=` sign of the
    /// second assignment.
    ///
    /// Falsification: take the first `ExecStart=` line. The reset input
    /// and the input of two paths then give `/this/lptr`, and their
    /// assertions go RED. Match the key by its prefix `ExecStart=`. The
    /// inputs with a space or a tab then give `/this/lptr`.
    #[test]
    fn more_than_one_start_line_gives_no_path() {
        for text in [
            "ExecStart=/this/lptr service run\nExecStart=\nExecStart=/other/lptr service run\n",
            "ExecStart=/this/lptr service run\nExecStart=/other/lptr service run\n",
            "ExecStart=\nExecStart=/this/lptr service run\n",
            "ExecStart=/this/lptr service run\nExecStart =\n",
            "ExecStart=/this/lptr service run\nExecStart = /other/lptr service run\n",
            "ExecStart=/this/lptr service run\nExecStart\t=/other/lptr service run\n",
        ] {
            assert_eq!(unit_program(text), None, "{text}");
        }
        assert_eq!(
            unit_program("ExecStart=/this/lptr service run\n"),
            Some(PathBuf::from("/this/lptr")),
            "one line gives its path"
        );
        assert_eq!(
            unit_program("ExecStart = /this/lptr service run\n"),
            Some(PathBuf::from("/this/lptr")),
            "spaces around the sign keep the one assignment"
        );
    }

    /// A plist with a comment gives no path. The comment holds a false
    /// program entry before the real entry.
    ///
    /// Falsification: drop the comment check in `plist_program`. The
    /// reader then gives `/tmp/wrong`, and the assertion goes RED.
    #[test]
    fn a_comment_gives_no_path() {
        let text = Plist {
            binary: PathBuf::from("/tmp/lptr"),
            data_dir: None,
        }
        .text()
        .replace(
            "<dict>\n",
            "<dict>\n<!-- <key>ProgramArguments</key><array><string>/tmp/wrong</string></array> -->\n",
        );
        assert!(text.contains("/tmp/wrong"), "{text}");
        assert_eq!(plist_program(&text), None);
    }

    /// A binary plist gives no path, also when one of its strings holds
    /// the XML words of a program entry.
    ///
    /// Falsification: drop the header check in `plist_program`. The
    /// reader then finds the entry inside the string of the binary
    /// plist, and the assertion goes RED.
    #[test]
    fn a_binary_plist_gives_no_path() {
        let value = b"<key>ProgramArguments</key><array><string>/tmp/evil</string></array>";
        // One string object at offset 8, a one-byte offset table, and the
        // trailer of 32 bytes.
        let mut bytes = b"bplist00".to_vec();
        bytes.push(0x5f);
        bytes.push(0x10);
        bytes.push(u8::try_from(value.len()).expect("a short value"));
        bytes.extend_from_slice(value);
        let table = u64::try_from(bytes.len()).expect("a small offset");
        bytes.push(8);
        bytes.extend_from_slice(&[0; 6]);
        bytes.extend_from_slice(&[1, 1]);
        bytes.extend_from_slice(&1_u64.to_be_bytes());
        bytes.extend_from_slice(&0_u64.to_be_bytes());
        bytes.extend_from_slice(&table.to_be_bytes());
        let text = String::from_utf8(bytes).expect("the bytes are text");
        assert_eq!(plist_program(&text), None);
    }

    /// Both Linux units name the stable path in `ExecStart=`.
    ///
    /// Falsification: let `stable_path` resolve the links of its result.
    /// Both units then name the program, and the assertions go RED.
    #[test]
    fn both_units_name_the_stable_path() {
        let (_dir, link, program) = linked_program();
        let binary = super::super::stable_path(link.as_os_str(), None, Path::new("/"), &program);
        let service = UnitFile {
            binary: binary.clone(),
            data_dir: None,
        }
        .text();
        assert!(
            service.contains(&format!("ExecStart={} service run\n", link.display())),
            "{service}"
        );
        let holder = HolderServiceUnit {
            binary,
            data_dir: PathBuf::from("/srv/lptr-data"),
        }
        .text();
        assert!(
            holder.contains(&format!(
                "ExecStart={} --data-dir /srv/lptr-data holder run\n",
                link.display()
            )),
            "{holder}"
        );
    }
}
