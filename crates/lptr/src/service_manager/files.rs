//! The unit file of systemd and the plist of launchd as pure text
//! builders, and the folder rules of each.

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
            quote_unit_word(&self.binary.to_string_lossy())
        ));
        if let Some(data_dir) = &self.data_dir {
            text.push_str(&format!(
                "Environment=LPTR_DATA_DIR={}\n",
                quote_unit_word(&data_dir.to_string_lossy())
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

/// Quote one word of a unit line when it holds a space or a quote.
///
/// systemd splits `ExecStart=` and `Environment=` on whitespace. A
/// path without such a character stays as it is, so the common text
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
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => PathBuf::from(std::env::var_os("HOME")?).join(".config"),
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

#[cfg(test)]
mod tests {
    use super::*;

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

    /// A path with a space is quoted; a plain path is not.
    #[test]
    fn a_path_with_a_space_is_quoted() {
        assert_eq!(quote_unit_word("/opt/lptr"), "/opt/lptr");
        assert_eq!(
            quote_unit_word("/home/a b/lptr"),
            "\"/home/a b/lptr\"".to_string()
        );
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
