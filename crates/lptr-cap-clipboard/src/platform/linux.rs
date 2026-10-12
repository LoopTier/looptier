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
use std::sync::mpsc;
use std::time::Duration;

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

/// The longest wait for the connection to a display.
///
/// A display that gives no answer in this time counts as unusable. The
/// connect then goes on alone on its helper thread.
pub const CONNECT_WAIT: Duration = Duration::from_secs(2);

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
    ///
    /// A display name comes from the first source that holds it. Its
    /// companion value comes from the same source, else from a later
    /// source with the same display name. A value that the session
    /// holds stays.
    fn fill(&mut self, get: impl Fn(&str) -> Option<String>) {
        let set = |name: &str| get(name).filter(|value| !value.is_empty());
        let wayland = set(WAYLAND_DISPLAY);
        match &mut self.wayland {
            None => {
                self.wayland = wayland.map(|display| WaylandDisplay {
                    display,
                    runtime_dir: set(XDG_RUNTIME_DIR),
                });
            }
            Some(found)
                if found.runtime_dir.is_none() && wayland == Some(found.display.clone()) =>
            {
                found.runtime_dir = set(XDG_RUNTIME_DIR);
            }
            Some(_) => {}
        }
        let x11 = set(DISPLAY);
        match &mut self.x11 {
            None => {
                self.x11 = x11.map(|display| X11Display {
                    display,
                    xauthority: set(XAUTHORITY),
                });
            }
            Some(found) if found.xauthority.is_none() && x11 == Some(found.display.clone()) => {
                found.xauthority = set(XAUTHORITY);
            }
            Some(_) => {}
        }
    }

    /// Return true when both displays and their companion values are
    /// known.
    fn complete(&self) -> bool {
        let wayland = self
            .wayland
            .as_ref()
            .is_some_and(|wayland| wayland.runtime_dir.is_some());
        let x11 = self
            .x11
            .as_ref()
            .is_some_and(|x11| x11.xauthority.is_some());
        wayland && x11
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

/// Run one blocking connect on a helper thread, and wait
/// [`CONNECT_WAIT`] at most for it.
///
/// A connect that runs past the bound goes on alone, and its result is
/// dropped. The caller gets [`PlatformError::NoDisplay`] then.
fn within<T: Send + 'static>(
    connect: impl FnOnce() -> Result<T, PlatformError> + Send + 'static,
) -> Result<T, PlatformError> {
    let (answer, answered) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("lptr-clipboard-connect".to_string())
        .spawn(move || {
            let _ = answer.send(connect());
        })
        .map_err(|error| PlatformError::Failed(format!("connect thread: {error}")))?;
    answered
        .recv_timeout(CONNECT_WAIT)
        .unwrap_or(Err(PlatformError::NoDisplay))
}

/// The client of one display session.
#[derive(Debug)]
enum Backend {
    /// A Wayland data-control client.
    Wayland(Box<wayland::Client>),
    /// An X11 client, also through XWayland.
    X11(Box<x11::Client<x11::Live>>),
    /// The client of a test.
    #[cfg(test)]
    Fake(FakeBackend),
}

impl Backend {
    /// Connect to a display session: data-control first, then X11.
    ///
    /// A Wayland display without a data-control protocol and without
    /// usable X11 values gives `no_data_control`. A session with no
    /// usable display gives `no_display`.
    fn connect(session: &DisplaySession) -> Result<Self, PlatformError> {
        let mut no_protocol = false;
        if let Some(display) = session.wayland.clone() {
            match within(move || wayland::Client::connect(&display)) {
                Ok(Some(client)) => return Ok(Backend::Wayland(Box::new(client))),
                Ok(None) => no_protocol = true,
                Err(_) => {}
            }
        }
        if let Some(display) = session.x11.clone()
            && let Ok(live) =
                within(move || x11::Live::connect(&display.display, display.xauthority.as_deref()))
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
            #[cfg(test)]
            Backend::Fake(_) => "fake",
        }
    }

    /// Handle the events that wait now and return the selection changes.
    ///
    /// An error means that the display is gone or ended the client.
    fn pump(&mut self) -> Result<u64, PlatformError> {
        match self {
            Backend::Wayland(client) => client.pump(),
            Backend::X11(client) => client.pump(),
            #[cfg(test)]
            Backend::Fake(fake) => fake.pump(),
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
        let Some(session) = self.lookup.find() else {
            // The display is gone: the stale client closes, and an owned
            // selection with it.
            self.backend = None;
            return Err(PlatformError::NoDisplay);
        };
        let same = matches!(&self.backend, Some((current, _)) if *current == session);
        if !same {
            self.backend = None;
            let backend = Backend::connect(&session)?;
            lptr_log::emit!(
                lptr_log::catalog::CLIPBOARD_DISPLAY_CONNECTED,
                display = backend.path()
            );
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
            #[cfg(test)]
            Backend::Fake(_) => Ok(Snapshot::default()),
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
            #[cfg(test)]
            Backend::Fake(_) => Ok(()),
        })?;
        self.generation = self.generation.saturating_add(1);
        Ok(self.generation)
    }

    fn pump(&mut self) {
        let Some((_, backend)) = &mut self.backend else {
            return;
        };
        match backend.pump() {
            Ok(changes) => self.generation = self.generation.saturating_add(changes),
            Err(_) => {
                // The display ended the client. The next request connects
                // again, and the selection is new.
                self.backend = None;
                self.generation = self.generation.saturating_add(1);
            }
        }
    }

    fn generation(&self) -> u64 {
        self.generation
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

/// The client of a test: it serves nothing and notes its end.
#[cfg(test)]
#[derive(Debug, Default)]
struct FakeBackend {
    /// The display ended the client: the next pass fails.
    ended: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The client closed.
    closed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[cfg(test)]
impl FakeBackend {
    /// One event pass: it fails after the display ended the client.
    fn pump(&mut self) -> Result<u64, PlatformError> {
        if self.ended.load(std::sync::atomic::Ordering::SeqCst) {
            Err(PlatformError::Failed("ended".to_string()))
        } else {
            Ok(0)
        }
    }
}

#[cfg(test)]
impl Drop for FakeBackend {
    fn drop(&mut self) {
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A lost display closes the client of the platform, and the next call
/// reports `no_display`. A client that the display ends closes at the
/// next event pass, and the next call connects again.
///
/// The fake session names a socket in a temporary folder. No call
/// reaches a display of this host.
///
/// Falsification: keep the client in `LinuxPlatform::backend` when the
/// lookup finds nothing. The close assertion goes RED. Ignore a failed
/// pass in `LinuxPlatform::pump`. The second close assertion goes RED.
#[cfg(test)]
#[test]
fn a_lost_display_closes_the_client() {
    use std::sync::atomic::Ordering;
    let root = tempfile::tempdir().expect("a fake proc root");
    let uid = std::fs::metadata(root.path()).expect("meta").uid();
    let runtime = root.path().join("runtime");
    std::fs::create_dir_all(&runtime).expect("a runtime folder");
    let dir = root.path().join("40");
    std::fs::create_dir_all(&dir).expect("a process folder");
    let environ = format!(
        "WAYLAND_DISPLAY=wayland-9\0XDG_RUNTIME_DIR={}\0",
        runtime.display()
    );
    std::fs::write(dir.join("environ"), &environ).expect("an environ file");
    let lookup = DisplayLookup {
        proc_root: root.path().to_path_buf(),
        uid,
        own_env: empty_env,
    };
    let session = lookup.find().expect("a session");
    let fake = FakeBackend::default();
    let closed = fake.closed.clone();
    let mut platform = LinuxPlatform {
        lookup,
        backend: Some((session, Backend::Fake(fake))),
        generation: 0,
    };
    assert_eq!(platform.read().map(|item| item.text), Ok(None));
    assert!(platform.needs_pump());

    std::fs::remove_dir_all(&dir).expect("end the session");
    assert_eq!(platform.read(), Err(PlatformError::NoDisplay));
    assert!(closed.load(Ordering::SeqCst), "the stale client closed");
    assert!(!platform.needs_pump(), "no client is left");

    std::fs::create_dir_all(&dir).expect("a process folder");
    std::fs::write(dir.join("environ"), &environ).expect("an environ file");
    let session = platform.lookup.find().expect("a session");
    let fake = FakeBackend::default();
    let (ended, closed) = (fake.ended.clone(), fake.closed.clone());
    platform.backend = Some((session, Backend::Fake(fake)));
    ended.store(true, Ordering::SeqCst);
    platform.pump();
    assert!(closed.load(Ordering::SeqCst), "the ended client closed");
    assert_eq!(
        platform.read(),
        Err(PlatformError::NoDisplay),
        "the socket of the session is gone"
    );
}

/// The Service and a process name the same displays. Only the process
/// holds the companion values, and the lookup takes them. A process of
/// another display gives none.
///
/// Falsification: let `DisplaySession::fill` skip a display that the
/// session holds already. The companion assertions go RED.
#[cfg(test)]
#[test]
fn partial_sources_keep_their_values() {
    let root = tempfile::tempdir().expect("a fake proc root");
    let uid = std::fs::metadata(root.path()).expect("meta").uid();
    let process = |pid: &str, env: &[u8]| {
        let dir = root.path().join(pid);
        std::fs::create_dir_all(&dir).expect("a process folder");
        std::fs::write(dir.join("environ"), env).expect("an environ file");
    };
    process(
        "30",
        b"WAYLAND_DISPLAY=wayland-1\0XDG_RUNTIME_DIR=/run/user/7\0",
    );
    process(
        "31",
        b"WAYLAND_DISPLAY=wayland-0\0XDG_RUNTIME_DIR=/run/user/1000\0DISPLAY=:0\0XAUTHORITY=/a/auth\0",
    );
    let lookup = DisplayLookup {
        proc_root: root.path().to_path_buf(),
        uid,
        own_env: |name| match name {
            WAYLAND_DISPLAY => Some("wayland-0".to_string()),
            DISPLAY => Some(":0".to_string()),
            _ => None,
        },
    };
    let session = lookup.find().expect("a session");
    assert_eq!(
        session.wayland,
        Some(WaylandDisplay {
            display: "wayland-0".to_string(),
            runtime_dir: Some("/run/user/1000".to_string()),
        })
    );
    assert_eq!(
        session.x11,
        Some(X11Display {
            display: ":0".to_string(),
            xauthority: Some("/a/auth".to_string()),
        })
    );
}

/// A display that accepts the connection and then gives no answer ends
/// the connect after the bound. The silent Wayland display is a socket
/// in a temporary folder. The silent X11 display is a TCP listener on
/// the loopback address. No call reaches a display of this host.
///
/// Falsification: wait for the helper thread with no bound in `within`.
/// The time assertion goes RED.
#[cfg(test)]
#[test]
fn a_silent_display_ends_the_connect() {
    let dir = tempfile::tempdir().expect("a folder");
    let wayland = dir.path().join("wayland-silent");
    let _wayland = std::os::unix::net::UnixListener::bind(&wayland).expect("a socket");
    // X11 display N listens on TCP port 6000 + N.
    let x11 = std::net::TcpListener::bind("127.0.0.1:0").expect("a listener");
    let port = x11.local_addr().expect("an address").port();
    let number = port.checked_sub(6000).expect("a port above 6000");
    let session = DisplaySession {
        wayland: Some(WaylandDisplay {
            display: wayland.display().to_string(),
            runtime_dir: None,
        }),
        x11: Some(X11Display {
            display: format!("127.0.0.1:{number}"),
            xauthority: None,
        }),
    };
    let (answer, answered) = mpsc::channel();
    std::thread::spawn(move || {
        let start = std::time::Instant::now();
        let outcome = Backend::connect(&session).map(|backend| backend.path());
        let _ = answer.send((outcome, start.elapsed()));
    });
    let (outcome, elapsed) = answered
        .recv_timeout(CONNECT_WAIT * 4)
        .expect("the connect ends within its bounds");
    assert_eq!(outcome, Err(PlatformError::NoDisplay));
    assert!(
        elapsed >= CONNECT_WAIT * 2,
        "both displays waited for the bound: {elapsed:?}"
    );
    assert!(
        elapsed < CONNECT_WAIT * 2 + Duration::from_secs(1),
        "the connect took {elapsed:?}"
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
    /// Another program takes the selection at the next pass that finds
    /// an owned item.
    takeover: bool,
    /// For each pass: whether it got an item to serve.
    passes: Vec<bool>,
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

    fn pump(&mut self, owned: Option<&x11::Owned>) -> x11::Pumped {
        self.passes.push(owned.is_some());
        let lost = self.takeover && owned.is_some();
        if lost {
            self.takeover = false;
            self.owner = Self::OTHER;
        }
        x11::Pumped {
            lost,
            ..x11::Pumped::default()
        }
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

/// After another program takes the selection, the X11 client owns no
/// item. Its later passes serve nothing, and a read asks the new owner.
///
/// Falsification: keep the item at a lost selection in
/// `x11::Client::pump`. The later pass then still serves the item, and
/// the case goes RED.
#[cfg(test)]
#[test]
fn a_takeover_ends_the_ownership() {
    use super::super::clip_msg::ItemType;
    let mut client = x11::Client::new(RecordingOps {
        owner: RecordingOps::OTHER,
        takeover: true,
        ..RecordingOps::default()
    });
    let item = Payload {
        kind: ItemType::Text,
        data: b"to x11".to_vec(),
    };
    client.write(&item, "abcdefghijkl").expect("a write");
    assert!(client.owns(), "the client owns the selection");
    assert_eq!(client.pump(), Ok(0), "the takeover is no change");
    assert!(!client.owns(), "the takeover ends the ownership");
    assert_eq!(client.pump(), Ok(0));
    let read = client.read().expect("a read");
    assert_eq!(read.text.as_deref(), Some(&b"from x11"[..]));
    let ops = client.into_ops();
    assert_eq!(ops.passes, [true, false], "the later pass serves nothing");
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
