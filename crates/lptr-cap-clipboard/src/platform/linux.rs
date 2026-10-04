//! The Linux clipboard.
//!
//! The Service finds the display session at request time. It reads its
//! own environment first. Without a display there, it reads the
//! environment of a process of the same user in `/proc`. That is the
//! method of RustDesk. `WAYLAND_DISPLAY` wins over `DISPLAY`.
//!
//! Only the CLIPBOARD selection is in scope. PRIMARY is never read or
//! written.
//!
//! This build holds the lookup and the errors. The Wayland data-control
//! client and the X11 client are not in it yet. A found display session
//! therefore gives `no_data_control`.

use super::{Payload, Platform, PlatformError, Snapshot};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// The variable of a Wayland display.
pub const WAYLAND_DISPLAY: &str = "WAYLAND_DISPLAY";
/// The variable of an X11 display.
pub const DISPLAY: &str = "DISPLAY";
/// The variable of the X11 authority file.
pub const XAUTHORITY: &str = "XAUTHORITY";
/// The variable of the runtime folder that holds the Wayland socket.
pub const XDG_RUNTIME_DIR: &str = "XDG_RUNTIME_DIR";

/// The largest environment file that the lookup reads, in bytes.
const MAX_ENVIRON_BYTES: u64 = 1 << 20;

/// One display session that the lookup found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplaySession {
    /// A Wayland session. `display` serves the X11 fallback.
    Wayland {
        /// The value of `WAYLAND_DISPLAY`.
        wayland_display: String,
        /// The value of `XDG_RUNTIME_DIR`, when set.
        runtime_dir: Option<String>,
        /// The value of `DISPLAY` for XWayland, when set.
        display: Option<String>,
        /// The value of `XAUTHORITY`, when set.
        xauthority: Option<String>,
    },
    /// An X11 session.
    X11 {
        /// The value of `DISPLAY`.
        display: String,
        /// The value of `XAUTHORITY`, when set.
        xauthority: Option<String>,
    },
}

impl DisplaySession {
    /// Build the session from one environment, if it names a display.
    fn from_env(get: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let set = |name: &str| get(name).filter(|value| !value.is_empty());
        if let Some(wayland_display) = set(WAYLAND_DISPLAY) {
            return Some(DisplaySession::Wayland {
                wayland_display,
                runtime_dir: set(XDG_RUNTIME_DIR),
                display: set(DISPLAY),
                xauthority: set(XAUTHORITY),
            });
        }
        set(DISPLAY).map(|display| DisplaySession::X11 {
            display,
            xauthority: set(XAUTHORITY),
        })
    }
}

/// The display lookup of one Service.
#[derive(Debug, Clone)]
pub struct DisplayLookup {
    /// The root of the process table, `/proc` on a real host.
    proc_root: PathBuf,
    /// The user of the Service. Only processes of this user count.
    uid: u32,
    /// The environment of the Service, read at each lookup.
    own_env: fn(&str) -> Option<String>,
}

/// Read one variable of the environment of this process.
fn process_env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// Give no variable: the environment of a test Service.
#[cfg(test)]
fn empty_env(_name: &str) -> Option<String> {
    None
}

impl DisplayLookup {
    /// The lookup of this process: `/proc` and the user of the process.
    ///
    /// The owner of `/proc/self` is the user of this process.
    pub fn system() -> Self {
        let uid = std::fs::metadata("/proc/self")
            .map(|meta| meta.uid())
            .unwrap_or(u32::MAX);
        Self {
            proc_root: PathBuf::from("/proc"),
            uid,
            own_env: process_env,
        }
    }

    /// Find the display session now.
    ///
    /// The environment of the Service wins. Else the processes of the
    /// user count in the order of their IDs. The first Wayland session
    /// wins, else the first X11 session.
    pub fn find(&self) -> Option<DisplaySession> {
        if let Some(session) = DisplaySession::from_env(self.own_env) {
            return Some(session);
        }
        let mut x11 = None;
        for pid in self.user_pids() {
            let Some(env) = read_environ(&self.proc_root.join(pid.to_string()).join("environ"))
            else {
                continue;
            };
            let get = |name: &str| {
                env.iter()
                    .find(|(key, _)| key == name)
                    .map(|(_, value)| value.clone())
            };
            match DisplaySession::from_env(get) {
                Some(session @ DisplaySession::Wayland { .. }) => return Some(session),
                Some(session @ DisplaySession::X11 { .. }) if x11.is_none() => {
                    x11 = Some(session);
                }
                _ => {}
            }
        }
        x11
    }

    /// The IDs of the processes of the user, in rising order.
    fn user_pids(&self) -> Vec<u32> {
        let Ok(entries) = std::fs::read_dir(&self.proc_root) else {
            return Vec::new();
        };
        let mut pids: Vec<u32> = entries
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let pid = entry.file_name().to_str()?.parse::<u32>().ok()?;
                let owner = entry.metadata().ok()?.uid();
                (owner == self.uid).then_some(pid)
            })
            .collect();
        pids.sort_unstable();
        pids
    }
}

/// Read the variables of one `environ` file.
///
/// The file holds `KEY=VALUE` entries split by NUL bytes. An entry that
/// is not UTF-8 is skipped. A file that cannot be read gives nothing.
fn read_environ(path: &Path) -> Option<Vec<(String, String)>> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_ENVIRON_BYTES).read_to_end(&mut bytes).ok()?;
    let env = bytes
        .split(|b| *b == 0)
        .filter_map(|entry| std::str::from_utf8(entry).ok())
        .filter_map(|entry| entry.split_once('='))
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect();
    Some(env)
}

/// The clipboard of a Linux host.
#[derive(Debug)]
pub struct LinuxPlatform {
    /// The display lookup. It runs at each request.
    lookup: DisplayLookup,
}

impl LinuxPlatform {
    /// The clipboard of this host.
    pub fn new() -> Self {
        Self {
            lookup: DisplayLookup::system(),
        }
    }

    /// Find the display session of a request.
    fn session(&self) -> Result<DisplaySession, PlatformError> {
        self.lookup.find().ok_or(PlatformError::NoDisplay)
    }
}

impl Default for LinuxPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl Platform for LinuxPlatform {
    fn read(&self) -> Result<Snapshot, PlatformError> {
        self.session()?;
        Err(PlatformError::NoDataControl)
    }

    fn write(&self, _item: &Payload, _origin: &str) -> Result<(), PlatformError> {
        self.session()?;
        Err(PlatformError::NoDataControl)
    }
}

/// The lookup finds no display, then Wayland, then X11, at each call.
///
/// The Service has no display variable. A process of the user then
/// gains `WAYLAND_DISPLAY`, and later one with `DISPLAY` and
/// `XAUTHORITY` replaces it. One lookup object sees each state, so the
/// lookup runs at request time. A process of another user never counts.
///
/// Falsification: return `None` before the process scan in
/// `DisplayLookup::find`. The Wayland assertion goes RED.
#[cfg(test)]
#[test]
fn display_lookup() {
    let root = tempfile::tempdir().expect("a fake proc root");
    let uid = std::fs::metadata(root.path()).expect("meta").uid();
    let lookup = DisplayLookup {
        proc_root: root.path().to_path_buf(),
        uid,
        own_env: empty_env,
    };
    let platform = LinuxPlatform {
        lookup: lookup.clone(),
    };
    let process = |pid: &str, env: &[u8]| {
        let dir = root.path().join(pid);
        std::fs::create_dir_all(&dir).expect("a process folder");
        std::fs::write(dir.join("environ"), env).expect("an environ file");
    };
    // A folder that is no process, and a process without a display.
    std::fs::create_dir_all(root.path().join("self")).expect("self");
    process("7", b"HOME=/home/a\0PATH=/bin\0");
    assert_eq!(lookup.find(), None);
    assert_eq!(platform.read(), Err(PlatformError::NoDisplay));
    assert_eq!(PlatformError::NoDisplay.code(), "no_display");

    process(
        "40",
        b"WAYLAND_DISPLAY=wayland-0\0XDG_RUNTIME_DIR=/run/user/1000\0DISPLAY=:0\0",
    );
    assert_eq!(
        lookup.find(),
        Some(DisplaySession::Wayland {
            wayland_display: "wayland-0".to_string(),
            runtime_dir: Some("/run/user/1000".to_string()),
            display: Some(":0".to_string()),
            xauthority: None,
        })
    );

    std::fs::remove_dir_all(root.path().join("40")).expect("end the process");
    process("41", b"DISPLAY=:1\0XAUTHORITY=/home/a/.Xauthority\0");
    assert_eq!(
        lookup.find(),
        Some(DisplaySession::X11 {
            display: ":1".to_string(),
            xauthority: Some("/home/a/.Xauthority".to_string()),
        })
    );

    // A Wayland process of another user never counts.
    let other = DisplayLookup {
        uid: uid.wrapping_add(1),
        ..lookup.clone()
    };
    process("42", b"WAYLAND_DISPLAY=wayland-1\0");
    assert_eq!(other.find(), None);
    // The Wayland session of the user wins over its X11 session.
    assert!(matches!(
        lookup.find(),
        Some(DisplaySession::Wayland { wayland_display, .. }) if wayland_display == "wayland-1"
    ));
}

/// The environment of the Service wins over the processes.
#[cfg(test)]
#[test]
fn own_environment_wins() {
    let root = tempfile::tempdir().expect("a fake proc root");
    let lookup = DisplayLookup {
        proc_root: root.path().to_path_buf(),
        uid: 0,
        own_env: |name| (name == DISPLAY).then(|| ":5".to_string()),
    };
    assert_eq!(
        lookup.find(),
        Some(DisplaySession::X11 {
            display: ":5".to_string(),
            xauthority: None,
        })
    );
}
