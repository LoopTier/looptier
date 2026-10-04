//! The Linux clipboard.
//!
//! The Service finds the display session at request time. It reads its
//! own environment first. A value that is missing there comes from the
//! environment of a process of the same user in `/proc`. That is the
//! method of RustDesk. The lookup collects the Wayland values and the
//! X11 values, so XWayland stays a fallback of a Wayland session.
//!
//! On Wayland the client uses the ext data-control protocol, else the
//! wlr one. A display with neither protocol falls back to X11 through
//! XWayland. Only the CLIPBOARD selection is in scope. PRIMARY is never
//! read or written.

mod wayland;
mod x11;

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

/// The Wayland values of a display session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaylandDisplay {
    /// The value of `WAYLAND_DISPLAY`.
    pub display: String,
    /// The value of `XDG_RUNTIME_DIR` of the same source, when set.
    pub runtime_dir: Option<String>,
}

/// The X11 values of a display session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X11Display {
    /// The value of `DISPLAY`.
    pub display: String,
    /// The value of `XAUTHORITY` of the same source, when set.
    pub xauthority: Option<String>,
}

/// The display session that the lookup found.
///
/// A Wayland session usually holds X11 values too: XWayland.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DisplaySession {
    /// The Wayland values, when a source holds them.
    pub wayland: Option<WaylandDisplay>,
    /// The X11 values, when a source holds them.
    pub x11: Option<X11Display>,
}

impl DisplaySession {
    /// Fill the missing values from one environment.
    fn fill(&mut self, get: impl Fn(&str) -> Option<String>) {
        let set = |name: &str| get(name).filter(|value| !value.is_empty());
        if self.wayland.is_none() {
            self.wayland = set(WAYLAND_DISPLAY).map(|display| WaylandDisplay {
                display,
                runtime_dir: set(XDG_RUNTIME_DIR),
            });
        }
        if self.x11.is_none() {
            self.x11 = set(DISPLAY).map(|display| X11Display {
                display,
                xauthority: set(XAUTHORITY),
            });
        }
    }

    /// Return true when both kinds of values are known.
    fn complete(&self) -> bool {
        self.wayland.is_some() && self.x11.is_some()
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
    /// The environment of the Service gives its values first. The
    /// processes of the user then fill the missing values, in the order
    /// of their IDs. The Wayland values and the X11 values can thus come
    /// from two sources.
    pub fn find(&self) -> Option<DisplaySession> {
        let mut session = DisplaySession::default();
        session.fill(self.own_env);
        if !session.complete() {
            for pid in self.user_pids() {
                let path = self.proc_root.join(pid.to_string()).join("environ");
                let Some(env) = read_environ(&path) else {
                    continue;
                };
                session.fill(|name: &str| {
                    env.iter()
                        .find(|(key, _)| key == name)
                        .map(|(_, value)| value.clone())
                });
                if session.complete() {
                    break;
                }
            }
        }
        (session.wayland.is_some() || session.x11.is_some()).then_some(session)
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

/// The client of one display session.
#[derive(Debug)]
enum Backend {
    /// A Wayland data-control client.
    Wayland(Box<wayland::Client>),
    /// An X11 client, also through XWayland.
    X11(Box<x11::Client<x11::Live>>),
}

impl Backend {
    /// Connect to a display session: data-control first, then X11.
    ///
    /// A Wayland display without a data-control protocol and without
    /// usable X11 values gives `no_data_control`. A session with no
    /// usable display gives `no_display`.
    fn connect(session: &DisplaySession) -> Result<Self, PlatformError> {
        let mut no_protocol = false;
        if let Some(display) = &session.wayland {
            match wayland::Client::connect(display) {
                Ok(Some(client)) => return Ok(Backend::Wayland(Box::new(client))),
                Ok(None) => no_protocol = true,
                Err(_) => {}
            }
        }
        if let Some(display) = &session.x11
            && let Ok(live) = x11::Live::connect(&display.display, display.xauthority.as_deref())
        {
            return Ok(Backend::X11(Box::new(x11::Client::new(live))));
        }
        if no_protocol {
            Err(PlatformError::NoDataControl)
        } else {
            Err(PlatformError::NoDisplay)
        }
    }

    /// The name of the path of the client, for the log and the probe.
    fn path(&self) -> &'static str {
        match self {
            Backend::Wayland(client) => client.protocol(),
            Backend::X11(_) => "x11",
        }
    }
}

/// The clipboard of a Linux host.
///
/// The platform keeps one client for the display session of the last
/// request. A new session or a failed call opens a new client.
#[derive(Debug)]
pub struct LinuxPlatform {
    /// The display lookup. It runs at each request.
    lookup: DisplayLookup,
    /// The session and the client of the last request.
    backend: Option<(DisplaySession, Backend)>,
    /// The selection generation. It rises at each observed change.
    generation: u64,
}

impl LinuxPlatform {
    /// The clipboard of this host.
    pub fn new() -> Self {
        Self {
            lookup: DisplayLookup::system(),
            backend: None,
            generation: 0,
        }
    }

    /// The client of the display session of this request.
    ///
    /// A client of another session closes. A new client is a new
    /// selection source, so the generation rises.
    fn backend(&mut self) -> Result<&mut Backend, PlatformError> {
        let session = self.lookup.find().ok_or(PlatformError::NoDisplay)?;
        let same = matches!(&self.backend, Some((current, _)) if *current == session);
        if !same {
            self.backend = None;
            let backend = Backend::connect(&session)?;
            tracing::info!(path = backend.path(), "clipboard display connected");
            self.generation = self.generation.saturating_add(1);
            self.backend = Some((session, backend));
        }
        match &mut self.backend {
            Some((_, backend)) => Ok(backend),
            None => Err(PlatformError::NoDisplay),
        }
    }

    /// Run one call on the client. A failed call closes the client.
    fn with_backend<T>(
        &mut self,
        call: impl FnOnce(&mut Backend) -> Result<T, PlatformError>,
    ) -> Result<T, PlatformError> {
        let answer = call(self.backend()?);
        if matches!(answer, Err(PlatformError::Failed(_))) {
            self.backend = None;
        }
        answer
    }
}

impl Default for LinuxPlatform {
    fn default() -> Self {
        Self::new()
    }
}

impl Platform for LinuxPlatform {
    fn read(&mut self) -> Result<Snapshot, PlatformError> {
        self.pump();
        let snapshot = self.with_backend(|backend| match backend {
            Backend::Wayland(client) => client.read(),
            Backend::X11(client) => client.read(),
        })?;
        Ok(Snapshot {
            generation: self.generation,
            ..snapshot
        })
    }

    fn write(&mut self, item: &Payload, origin: &str) -> Result<u64, PlatformError> {
        self.with_backend(|backend| match backend {
            Backend::Wayland(client) => client.write(item, origin),
            Backend::X11(client) => client.write(item, origin),
        })?;
        self.generation = self.generation.saturating_add(1);
        Ok(self.generation)
    }

    fn pump(&mut self) {
        let changes = match &mut self.backend {
            Some((_, Backend::Wayland(client))) => client.pump(),
            Some((_, Backend::X11(client))) => client.pump().changes,
            None => 0,
        };
        self.generation = self.generation.saturating_add(changes);
    }

    fn needs_pump(&self) -> bool {
        self.backend.is_some()
    }

    fn stop(&mut self) {
        self.backend = None;
    }
}

/// The outcome of a read-only probe of the display session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    /// The session that the lookup found.
    pub session: Option<DisplaySession>,
    /// The data-control globals of the Wayland display, when it answers.
    pub wayland: Option<wayland::Globals>,
    /// The X11 display accepted a connection.
    pub x11_reachable: bool,
    /// The path that a request takes, or the error code.
    pub outcome: Result<&'static str, &'static str>,
    /// The path or the error code without the X11 values: the outcome of a
    /// Wayland display alone.
    pub wayland_only: Result<&'static str, &'static str>,
}

/// Probe the display session of this host and read nothing.
///
/// The probe reads the display variables and the Wayland globals. It
/// opens an X11 connection and closes it. It reads no clipboard
/// content and writes nothing.
pub fn probe() -> Probe {
    let session = DisplayLookup::system().find();
    let wayland = session
        .as_ref()
        .and_then(|session| session.wayland.as_ref())
        .and_then(|display| wayland::globals(display).ok());
    let x11_reachable = session
        .as_ref()
        .and_then(|session| session.x11.as_ref())
        .is_some_and(|display| {
            x11::Live::connect(&display.display, display.xauthority.as_deref()).is_ok()
        });
    let path_of = |session: Option<&DisplaySession>| match session {
        None => Err(PlatformError::NoDisplay.code()),
        Some(session) => Backend::connect(session)
            .map(|backend| backend.path())
            .map_err(|error| error.code()),
    };
    let outcome = path_of(session.as_ref());
    let wayland_alone = session.as_ref().map(|session| DisplaySession {
        x11: None,
        ..session.clone()
    });
    let wayland_only = path_of(wayland_alone.as_ref());
    Probe {
        session,
        wayland,
        x11_reachable,
        outcome,
        wayland_only,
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
    let mut platform = LinuxPlatform {
        lookup: lookup.clone(),
        backend: None,
        generation: 0,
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
        b"WAYLAND_DISPLAY=wayland-0\0XDG_RUNTIME_DIR=/run/user/1000\0",
    );
    assert_eq!(
        lookup.find(),
        Some(DisplaySession {
            wayland: Some(WaylandDisplay {
                display: "wayland-0".to_string(),
                runtime_dir: Some("/run/user/1000".to_string()),
            }),
            x11: None,
        })
    );

    std::fs::remove_dir_all(root.path().join("40")).expect("end the process");
    process("41", b"DISPLAY=:1\0XAUTHORITY=/home/a/.Xauthority\0");
    assert_eq!(
        lookup.find(),
        Some(DisplaySession {
            wayland: None,
            x11: Some(X11Display {
                display: ":1".to_string(),
                xauthority: Some("/home/a/.Xauthority".to_string()),
            }),
        })
    );

    // A Wayland process of another user never counts.
    let other = DisplayLookup {
        uid: uid.wrapping_add(1),
        ..lookup.clone()
    };
    process("42", b"WAYLAND_DISPLAY=wayland-1\0");
    assert_eq!(other.find(), None);
    // The Wayland values of the user join its X11 values.
    let both = lookup.find().expect("a session");
    assert_eq!(
        both.wayland.map(|wayland| wayland.display).as_deref(),
        Some("wayland-1")
    );
    assert_eq!(both.x11.map(|x11| x11.display).as_deref(), Some(":1"));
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
        Some(DisplaySession {
            wayland: None,
            x11: Some(X11Display {
                display: ":5".to_string(),
                xauthority: None,
            }),
        })
    );
}

/// The Service holds only `WAYLAND_DISPLAY`. A process of the same user
/// holds `DISPLAY` and `XAUTHORITY`. The lookup gives both, so the
/// XWayland fallback stays reachable.
///
/// Falsification: return the session in `DisplayLookup::find` as soon
/// as the own environment names a display. The X11 assertion goes RED.
#[cfg(test)]
#[test]
fn split_sources_keep_the_fallback() {
    let root = tempfile::tempdir().expect("a fake proc root");
    let uid = std::fs::metadata(root.path()).expect("meta").uid();
    let dir = root.path().join("77");
    std::fs::create_dir_all(&dir).expect("a process folder");
    std::fs::write(
        dir.join("environ"),
        b"DISPLAY=:0\0XAUTHORITY=/run/user/1000/.mutter-Xwaylandauth.A\0",
    )
    .expect("an environ file");
    let lookup = DisplayLookup {
        proc_root: root.path().to_path_buf(),
        uid,
        own_env: |name| (name == WAYLAND_DISPLAY).then(|| "wayland-0".to_string()),
    };
    let session = lookup.find().expect("a session");
    assert_eq!(
        session.wayland,
        Some(WaylandDisplay {
            display: "wayland-0".to_string(),
            runtime_dir: None,
        })
    );
    assert_eq!(
        session.x11,
        Some(X11Display {
            display: ":0".to_string(),
            xauthority: Some("/run/user/1000/.mutter-Xwaylandauth.A".to_string()),
        })
    );
}

/// The selection calls of a test: each call records its selection.
#[cfg(test)]
#[derive(Debug, Default)]
struct RecordingOps {
    /// The selection of every call, in order.
    selections: Vec<u32>,
    /// The current owner.
    owner: u32,
}

#[cfg(test)]
impl RecordingOps {
    /// The atoms of the recording: PRIMARY keeps its fixed number 1.
    const ATOMS: x11::Atoms = x11::Atoms {
        clipboard: 69,
        targets: 70,
        incr: 71,
        property: 72,
        text: 73,
        utf8_string: 74,
        image: 75,
        origin: 76,
        hint: 77,
    };

    /// The window of the recording client.
    const WINDOW: u32 = 500;

    /// The window of another program that owns the selection first.
    const OTHER: u32 = 600;
}

#[cfg(test)]
impl x11::SelectionOps for RecordingOps {
    fn atoms(&self) -> x11::Atoms {
        Self::ATOMS
    }

    fn window(&self) -> u32 {
        Self::WINDOW
    }

    fn owner(&mut self, selection: u32) -> Result<u32, PlatformError> {
        self.selections.push(selection);
        Ok(self.owner)
    }

    fn take(&mut self, selection: u32) -> Result<(), PlatformError> {
        self.selections.push(selection);
        self.owner = Self::WINDOW;
        Ok(())
    }

    fn convert(&mut self, selection: u32, target: u32) -> Result<Option<Vec<u8>>, PlatformError> {
        self.selections.push(selection);
        let atoms = Self::ATOMS;
        Ok(if target == atoms.targets {
            let list = [atoms.targets, atoms.text, atoms.origin];
            Some(list.iter().flat_map(|atom| atom.to_ne_bytes()).collect())
        } else if target == atoms.text {
            Some(b"from x11".to_vec())
        } else if target == atoms.origin {
            Some(b"abcdefghijkl".to_vec())
        } else {
            None
        })
    }

    fn atom_name(&mut self, _atom: u32) -> Option<String> {
        None
    }

    fn pump(&mut self, _owned: Option<&x11::Owned>) -> x11::Pumped {
        x11::Pumped::default()
    }
}

/// The X11 client names CLIPBOARD in every selection call of a read and
/// a write. No call names PRIMARY.
///
/// Falsification: let `x11::Client::read` ask for the targets of
/// `AtomEnum::PRIMARY`. The PRIMARY assertion goes RED.
#[cfg(test)]
#[test]
fn clipboard_selection_only() {
    use super::super::clip_msg::ItemType;
    const PRIMARY: u32 = 1;
    let mut client = x11::Client::new(RecordingOps {
        owner: RecordingOps::OTHER,
        ..RecordingOps::default()
    });
    let read = client.read().expect("a read");
    assert_eq!(read.text.as_deref(), Some(&b"from x11"[..]));
    assert_eq!(read.origin.as_deref(), Some("abcdefghijkl"));
    let item = Payload {
        kind: ItemType::Text,
        data: b"to x11".to_vec(),
    };
    client.write(&item, "abcdefghijkl").expect("a write");
    assert!(
        client.owns(),
        "the client owns the selection after the write"
    );
    let owned = client.read().expect("a read of the owned item");
    assert_eq!(owned.text.as_deref(), Some(&b"to x11"[..]));
    let ops = client.into_ops();
    assert!(ops.selections.len() >= 6, "{:?}", ops.selections);
    assert!(!ops.selections.contains(&PRIMARY), "{:?}", ops.selections);
    assert!(
        ops.selections
            .iter()
            .all(|selection| *selection == RecordingOps::ATOMS.clipboard),
        "{:?}",
        ops.selections
    );
}

/// Probe the display session of this host, read-only, and print it.
///
/// The probe reads no clipboard content and writes nothing. It runs on
/// request only: `--run-ignored only`.
#[cfg(test)]
#[test]
#[ignore = "a live probe of the display of this host"]
fn live_probe() {
    let probe = probe();
    println!("live probe: {probe:?}");
    assert!(probe.session.is_some(), "a display session on this host");
}
