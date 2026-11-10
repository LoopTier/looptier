//! The fake agent executables and the registry reader of the agent cases.
//!
//! [`FakeAgents`] writes one shell script per agent name into a folder of
//! its own. A case puts that folder alone on the `PATH` of the Service
//! under test, and a fresh home in its `HOME`. No real agent of the host
//! then answers a probe. Each script records its call with every
//! argument, and answers `--version` with `fake <name> 1.0`. A sidecar
//! file sets its exit code or a sleep.
//!
//! [`RecordingSocket`] stands at the place of the IPC socket and counts
//! each connection. A case that must send no request reads zero.
//!
//! The registry functions read `agents.json` of a data folder and its
//! mode.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

/// The name of the registry file in a data folder.
#[allow(dead_code)]
pub const REGISTRY_FILE: &str = "agents.json";

/// A folder of fake agent executables with the record of their calls.
#[allow(dead_code)]
pub struct FakeAgents {
    /// The folder that goes on `PATH`.
    bin: tempfile::TempDir,
    /// The record file and the sidecar files.
    state: tempfile::TempDir,
    /// The home of the Service under test.
    home: tempfile::TempDir,
}

#[allow(dead_code)]
impl FakeAgents {
    /// An empty fixture: no fake exists yet.
    pub fn new() -> Self {
        Self {
            bin: tempfile::TempDir::new().expect("the fake folder"),
            state: tempfile::TempDir::new().expect("the state folder"),
            home: tempfile::TempDir::new().expect("the fake home"),
        }
    }

    /// A fixture with the fakes of the four agent names.
    pub fn with_all() -> Self {
        let fakes = Self::new();
        for name in ["codex", "claude", "pi", "opencode"] {
            fakes.write(name);
        }
        fakes
    }

    /// The folder of the fakes. It goes alone on the `PATH` of the
    /// Service.
    pub fn bin(&self) -> &Path {
        self.bin.path()
    }

    /// The home of the Service under test. It holds no agent.
    pub fn home(&self) -> &Path {
        self.home.path()
    }

    /// The path of the fake of one name in the folder.
    pub fn path_of(&self, name: &str) -> PathBuf {
        self.bin.path().join(name)
    }

    /// Write the fake of `name` into the folder, with mode 0755.
    pub fn write(&self, name: &str) -> PathBuf {
        let path = self.path_of(name);
        self.write_at(&path, name);
        path
    }

    /// Write the fake of `name` at `path`, with mode 0755.
    ///
    /// The script records `<name> <arguments>` as one line. It sleeps
    /// the seconds of the sidecar `<name>.sleep` and prints the version
    /// line. It exits with the code of the sidecar `<name>.exit`.
    /// Every command of the script is a builtin of `sh` but the sleep,
    /// so the script needs no `PATH`.
    pub fn write_at(&self, path: &Path, name: &str) {
        let state = self.state.path().display();
        let script = format!(
            "#!/bin/sh\n\
             printf '%s\\n' \"{name} $*\" >> '{state}/record'\n\
             if [ -f '{state}/{name}.sleep' ]; then read secs < '{state}/{name}.sleep'; /bin/sleep \"$secs\"; fi\n\
             echo 'fake {name} 1.0'\n\
             code=0\n\
             if [ -f '{state}/{name}.exit' ]; then read code < '{state}/{name}.exit'; fi\n\
             exit \"$code\"\n"
        );
        std::fs::write(path, script).expect("the fake writes");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .expect("the mode applies");
    }

    /// Remove the fake of one name from the folder.
    pub fn remove(&self, name: &str) {
        std::fs::remove_file(self.path_of(name)).expect("the fake goes");
    }

    /// Let the fake of `name` exit with `code`.
    pub fn set_exit(&self, name: &str, code: i32) {
        std::fs::write(
            self.state.path().join(format!("{name}.exit")),
            code.to_string(),
        )
        .expect("the sidecar writes");
    }

    /// Let the fake of `name` sleep `secs` seconds before its answer.
    pub fn set_sleep(&self, name: &str, secs: u32) {
        std::fs::write(
            self.state.path().join(format!("{name}.sleep")),
            secs.to_string(),
        )
        .expect("the sidecar writes");
    }

    /// The recorded calls, one line per call.
    pub fn calls(&self) -> Vec<String> {
        std::fs::read_to_string(self.state.path().join("record"))
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// The search of an in-process Service: this folder alone and the
    /// fake home.
    pub fn search(&self) -> lptr_cap_agent::probe::SearchEnv {
        lptr_cap_agent::probe::SearchEnv {
            path_var: Some(self.bin.path().as_os_str().to_owned()),
            home: Some(self.home.path().to_path_buf()),
        }
    }
}

/// The registry file of a data folder as JSON, when it exists.
#[allow(dead_code)]
pub fn registry(data_dir: &Path) -> Option<serde_json::Value> {
    let bytes = registry_bytes(data_dir)?;
    Some(serde_json::from_slice(&bytes).expect("the registry is JSON"))
}

/// The bytes of the registry file of a data folder, when it exists.
#[allow(dead_code)]
pub fn registry_bytes(data_dir: &Path) -> Option<Vec<u8>> {
    std::fs::read(data_dir.join(REGISTRY_FILE)).ok()
}

/// The permission bits of the registry file of a data folder.
#[allow(dead_code)]
pub fn registry_mode(data_dir: &Path) -> Option<u32> {
    let metadata = std::fs::metadata(data_dir.join(REGISTRY_FILE)).ok()?;
    Some(metadata.permissions().mode() & 0o777)
}

/// The IDs of the registry file, in file order.
#[allow(dead_code)]
pub fn registry_ids(data_dir: &Path) -> Vec<String> {
    registry(data_dir)
        .and_then(|file| file["agents"].as_array().cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|entry| entry["id"].as_str().map(str::to_string))
        .collect()
}

/// The temporary files of a registry write that stay in a data folder.
#[allow(dead_code)]
pub fn registry_temp_files(data_dir: &Path) -> Vec<String> {
    std::fs::read_dir(data_dir)
        .expect("the data folder reads")
        .filter_map(|item| item.ok())
        .map(|item| item.file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("agents.json.") && name.ends_with(".tmp"))
        .collect()
}

/// A socket at the place of the IPC socket that counts each connection.
///
/// Each connection closes at once. A command that connects therefore
/// fails, and the count shows the connect.
#[allow(dead_code)]
pub struct RecordingSocket {
    /// The number of accepted connections.
    count: Arc<AtomicUsize>,
    /// The stop of the accept thread.
    stop: Arc<AtomicBool>,
    /// The accept thread.
    thread: Option<std::thread::JoinHandle<()>>,
    /// The path of the socket.
    path: PathBuf,
}

#[allow(dead_code)]
impl RecordingSocket {
    /// Bind the socket of `data_dir` and count on a thread of its own.
    pub fn listen(data_dir: &Path) -> Self {
        let path = data_dir.join("lptr.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("the socket binds");
        listener
            .set_nonblocking(true)
            .expect("the socket takes the mode");
        let count = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let count = Arc::clone(&count);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            count.fetch_add(1, Ordering::SeqCst);
                            drop(stream);
                        }
                        Err(_) => std::thread::sleep(std::time::Duration::from_millis(10)),
                    }
                }
            })
        };
        Self {
            count,
            stop,
            thread: Some(thread),
            path,
        }
    }

    /// The number of connections so far.
    pub fn connections(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }
}

impl Drop for RecordingSocket {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Send one `agent_add` with `args` over the IPC socket of a data folder.
///
/// `point` names the Point of the request; none names the own Point.
///
/// The request skips the checks of the command line. The call reads the
/// error of the reply.
#[allow(dead_code)]
pub fn raw_agent_add(data: &Path, point: Option<&str>, args: Vec<String>) -> lptr_ipc::IpcError {
    use std::io::{Read, Write};
    let params = lptr_ipc::AgentAddParams {
        point: point.map(str::to_string),
        network: None,
        id: "big-1".to_string(),
        agent_type: "codex".to_string(),
        name: "Big".to_string(),
        exec: None,
        fields: Default::default(),
        args,
        env: Default::default(),
    };
    let request = lptr_ipc::ClientMsg::Request {
        v: lptr_ipc::PROTOCOL_VERSION,
        cmd: lptr_ipc::CMD_AGENT_ADD.to_string(),
        params: lptr_ipc::encode_body(&params).expect("the params encode"),
    };
    let mut socket =
        std::os::unix::net::UnixStream::connect(data.join("lptr.sock")).expect("the socket");
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .expect("the timeout applies");
    socket
        .write_all(&lptr_ipc::encode_frame(&request).expect("the request encodes"))
        .expect("the request goes");
    let mut length = [0u8; 4];
    socket.read_exact(&mut length).expect("the length");
    let mut reply = vec![0u8; u32::from_be_bytes(length) as usize];
    socket.read_exact(&mut reply).expect("the reply");
    match lptr_ipc::decode_body::<lptr_ipc::ServerMsg>(&reply).expect("the reply decodes") {
        lptr_ipc::ServerMsg::Final {
            error: Some(error), ..
        } => error,
        other => panic!("an error final: {other:?}"),
    }
}
