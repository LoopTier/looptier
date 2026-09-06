//! Shared test helpers for `lptr` CLI tests.

pub mod headscale;
pub mod pairing;

use assert_cmd::Command;
use std::io::Read;
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex};

/// Build an `lptr` command with LPTR_DATA_DIR set to the given temp directory.
#[allow(dead_code)]
pub fn lptr_cmd(data_dir: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("lptr").expect("lptr binary must exist");
    cmd.env("LPTR_DATA_DIR", data_dir);
    cmd
}

/// Read one stream to its end, keep every byte, and split the lines.
///
/// The call starts one thread and returns at once. The byte buffer holds
/// the raw stream, which a leak scan needs. The line buffer holds the same
/// content, split at every newline, with a lossy conversion of each line.
/// A line reader alone stops at the first byte that is not UTF-8. A scan of
/// its output would then miss the rest of the stream.
///
/// `sender` receives every line as it arrives. A caller that waits for one
/// line passes a channel; another caller passes `None`.
#[allow(dead_code)]
pub fn capture_stream<R>(
    mut stream: R,
    bytes: Arc<Mutex<Vec<u8>>>,
    lines: Arc<Mutex<Vec<String>>>,
    sender: Option<std::sync::mpsc::Sender<String>>,
) where
    R: Read + Send + 'static,
{
    std::thread::spawn(move || {
        let mut buffer = [0u8; 4096];
        let mut pending: Vec<u8> = Vec::new();
        loop {
            let read = match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(count) => count,
            };
            if let Ok(mut kept) = bytes.lock() {
                kept.extend_from_slice(&buffer[..read]);
            }
            pending.extend_from_slice(&buffer[..read]);
            while let Some(index) = pending.iter().position(|byte| *byte == b'\n') {
                let mut line: Vec<u8> = pending.drain(..=index).collect();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                push_line(&lines, sender.as_ref(), &line);
            }
        }
        // The last line of a stream can arrive without a newline.
        if !pending.is_empty() {
            push_line(&lines, sender.as_ref(), &pending);
        }
    });
}

/// Add one captured line to the buffer and to the channel.
fn push_line(
    lines: &Arc<Mutex<Vec<String>>>,
    sender: Option<&std::sync::mpsc::Sender<String>>,
    line: &[u8],
) {
    let text = String::from_utf8_lossy(line).into_owned();
    if let Ok(mut kept) = lines.lock() {
        kept.push(text.clone());
    }
    if let Some(tx) = sender {
        let _ = tx.send(text);
    }
}

/// A running `lptr service run` process with RAII cleanup.
///
/// The child process is killed and reaped on every exit path, including
/// assertion panics in tests. Drop sends SIGTERM for a clean shutdown,
/// waits up to 2 seconds, then sends SIGKILL as a fallback.
#[allow(dead_code)]
pub struct ServiceProcess {
    child: Child,
    /// The port the service bound, parsed from the ready line.
    pub port: u16,
    /// Captured stderr lines, buffered by a background reader thread.
    stderr_lines: Arc<Mutex<Vec<String>>>,
    /// Captured stdout lines, buffered by a background reader thread.
    stdout_lines: Arc<Mutex<Vec<String>>>,
    /// Every raw stderr byte of the process.
    stderr_bytes: Arc<Mutex<Vec<u8>>>,
    /// Every raw stdout byte of the process.
    stdout_bytes: Arc<Mutex<Vec<u8>>>,
}

/// Builder for a `ServiceProcess` with extra configuration.
#[allow(dead_code)]
pub struct ServiceProcessBuilder {
    data_dir: std::path::PathBuf,
    env_vars: Vec<(String, String)>,
}

#[allow(dead_code)]
impl ServiceProcessBuilder {
    /// Add an environment variable to the child process.
    pub fn env(mut self, key: &str, value: &str) -> Self {
        self.env_vars.push((key.to_string(), value.to_string()));
        self
    }

    /// Spawn the service and wait for the ready line.
    pub fn start(self) -> ServiceProcess {
        ServiceProcess::start_inner(&self.data_dir, &self.env_vars)
    }
}

impl ServiceProcess {
    /// Create a builder with extra configuration for the child process.
    #[allow(dead_code)]
    pub fn builder(data_dir: &std::path::Path) -> ServiceProcessBuilder {
        ServiceProcessBuilder {
            data_dir: data_dir.to_path_buf(),
            env_vars: Vec::new(),
        }
    }

    /// Spawn `lptr service run` and wait for the ready line on stdout.
    ///
    /// Returns the running process with the bound port. Panics when the
    /// service does not print the ready line within 15 seconds. Both stdout
    /// and stderr are captured in background threads and available via
    /// `captured_stdout` and `captured_stderr`.
    #[allow(dead_code)]
    pub fn start(data_dir: &std::path::Path) -> Self {
        Self::start_inner(data_dir, &[])
    }

    /// Internal constructor shared by `start` and the builder.
    fn start_inner(data_dir: &std::path::Path, extra_env: &[(String, String)]) -> Self {
        let bin = assert_cmd::cargo::cargo_bin("lptr");
        let mut cmd = std::process::Command::new(bin);
        cmd.env("LPTR_DATA_DIR", data_dir)
            .args(["service", "run"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in extra_env {
            cmd.env(key, value);
        }
        let mut child = cmd.spawn().expect("spawn must succeed");

        let stdout = child.stdout.take().expect("stdout must be piped");
        let stderr = child.stderr.take().expect("stderr must be piped");

        // Buffer stderr in the background, as bytes and as lines.
        let stderr_lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let stderr_bytes = Arc::new(Mutex::new(Vec::<u8>::new()));
        capture_stream(
            stderr,
            Arc::clone(&stderr_bytes),
            Arc::clone(&stderr_lines),
            None,
        );

        // Buffer stdout the same way. The channel lets the constructor
        // wait for the ready line.
        let stdout_lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let stdout_bytes = Arc::new(Mutex::new(Vec::<u8>::new()));
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        capture_stream(
            stdout,
            Arc::clone(&stdout_bytes),
            Arc::clone(&stdout_lines),
            Some(tx),
        );

        let timeout = std::time::Duration::from_secs(15);
        let deadline = std::time::Instant::now() + timeout;
        let mut port = 0u16;

        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                let _ = child.kill();
                let _ = child.wait();
                panic!("service did not print ready line within {timeout:?}");
            }
            match rx.recv_timeout(remaining) {
                Ok(line) if line.contains("service ready:") => {
                    if let Some(port_str) = line.rsplit("port ").next() {
                        port = port_str
                            .trim()
                            .parse()
                            .expect("port in ready line must be a number");
                    }
                    break;
                }
                Ok(_) => continue,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("service did not print ready line within {timeout:?}");
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("service stdout closed before ready line");
                }
            }
        }

        ServiceProcess {
            child,
            port,
            stderr_lines,
            stdout_lines,
            stderr_bytes,
            stdout_bytes,
        }
    }

    /// Return true when the child process is still running.
    #[allow(dead_code)]
    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Return a snapshot of the captured stderr lines.
    #[allow(dead_code)]
    pub fn captured_stderr(&self) -> Vec<String> {
        self.stderr_lines
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Return a snapshot of the captured stdout lines.
    #[allow(dead_code)]
    pub fn captured_stdout(&self) -> Vec<String> {
        self.stdout_lines
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Return every raw stderr byte of the process.
    ///
    /// A leak scan reads the bytes, not the lines. A lossy conversion can
    /// hide a raw key byte.
    #[allow(dead_code)]
    pub fn raw_stderr(&self) -> Vec<u8> {
        self.stderr_bytes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Return every raw stdout byte of the process.
    #[allow(dead_code)]
    pub fn raw_stdout(&self) -> Vec<u8> {
        self.stdout_bytes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Wait for one line of the service log.
    ///
    /// The check reads both streams. The service prints its operator
    /// diagnostics on stderr, and the tracing subscriber writes its
    /// records on stdout.
    ///
    /// Returns the first line that holds the text, or `None` at the
    /// bound. The reader threads buffer the lines, and they can lag
    /// the exit of the process, so the check polls.
    #[allow(dead_code)]
    pub fn wait_for_log_line(&self, needle: &str, bound: std::time::Duration) -> Option<String> {
        let deadline = std::time::Instant::now() + bound;
        loop {
            if let Some(line) = self
                .captured_stdout()
                .into_iter()
                .chain(self.captured_stderr())
                .find(|line| line.contains(needle))
            {
                return Some(line);
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    /// Return the child process ID.
    #[allow(dead_code)]
    pub fn pid(&self) -> i32 {
        self.child.id() as i32
    }

    /// Wait for the child to exit within the given timeout.
    ///
    /// Returns `Some(status)` when the child exits, or `None` on timeout.
    #[allow(dead_code)]
    pub fn wait(&mut self, timeout: std::time::Duration) -> Option<std::process::ExitStatus> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        return None;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(_) => return None,
            }
        }
    }
}

impl Drop for ServiceProcess {
    fn drop(&mut self) {
        // Check whether the process already exited before sending a
        // signal. This avoids killing a reused PID.
        match self.child.try_wait() {
            Ok(Some(_)) => return, // already exited
            Err(_) => return,      // cannot determine state
            Ok(None) => {}         // still running, continue to signal
        }

        let pid = self.child.id() as i32;
        // Send SIGTERM for a clean shutdown.
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        // Wait up to 2 seconds for the process to exit.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
        // SIGKILL as a fallback.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Resolve the headscale test binary path.
///
/// The lookup reads `HEADSCALE_PATH` first. It then falls back to
/// `$HOME/.cache/looptier-test/net-env/headscale`.
///
/// The function panics when the binary is absent. Every test host
/// carries the fixture, so an absent binary is a broken host. A skip
/// would hide the overlay tests and turn a broken host into a green
/// run.
#[allow(dead_code)]
pub fn headscale_bin() -> std::path::PathBuf {
    let mut checked: Vec<String> = Vec::new();
    if let Ok(p) = std::env::var("HEADSCALE_PATH") {
        let path = std::path::PathBuf::from(p);
        if path.exists() {
            return path;
        }
        checked.push(format!("HEADSCALE_PATH={}", path.display()));
    }
    if let Ok(home) = std::env::var("HOME") {
        let path = std::path::PathBuf::from(home)
            .join(".cache")
            .join("looptier-test")
            .join("net-env")
            .join("headscale");
        if path.exists() {
            return path;
        }
        checked.push(path.display().to_string());
    }
    panic!(
        "the headscale test fixture is absent. Set HEADSCALE_PATH to \
         the binary, or install it at \
         $HOME/.cache/looptier-test/net-env/headscale. Checked: {}",
        checked.join(", ")
    );
}

/// One IPv4 address of a host interface.
#[allow(dead_code)]
pub struct HostAddress {
    /// The interface name, for example "eth0".
    pub name: String,
    /// The IPv4 address in dotted form.
    pub address: String,
}

/// Enumerate the IPv4 addresses of the host interfaces.
///
/// The list comes from the operating system interface table, not from
/// the service under test. A test uses it to require that a shown
/// address and a shown interface name belong to a real host interface.
#[allow(dead_code)]
pub fn host_ipv4_addresses() -> Vec<HostAddress> {
    let mut out = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs writes one owned list head into `head` on
    // success. The list stays valid until freeifaddrs below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return out;
    }
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: the cursor points to a list node of the list that
        // getifaddrs returned.
        let node = unsafe { &*cursor };
        if !node.ifa_addr.is_null() {
            // SAFETY: ifa_addr points to a sockaddr. The read is
            // unaligned because the node buffer has sockaddr alignment.
            let family = unsafe { std::ptr::read_unaligned(node.ifa_addr) }.sa_family;
            if i32::from(family) == libc::AF_INET {
                // SAFETY: the AF_INET family tag says the sockaddr is a
                // sockaddr_in. The read is unaligned for the same reason.
                let sin =
                    unsafe { std::ptr::read_unaligned(node.ifa_addr as *const libc::sockaddr_in) };
                let address = std::net::Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                // SAFETY: ifa_name points to a NUL-terminated C string.
                let name = unsafe { std::ffi::CStr::from_ptr(node.ifa_name) }
                    .to_string_lossy()
                    .into_owned();
                out.push(HostAddress {
                    name,
                    address: address.to_string(),
                });
            }
        }
        cursor = node.ifa_next;
    }
    // SAFETY: the head came from getifaddrs and is freed exactly once.
    unsafe { libc::freeifaddrs(head) };
    out
}

/// Read one labeled line from a detail view such as `network show` or
/// `network local`.
///
/// Returns `None` when the view holds no line with that label. A view
/// prints a field only when the value exists, so an absent line means
/// an absent field.
#[allow(dead_code)]
pub fn detail_field(stdout: &str, label: &str) -> Option<String> {
    let prefix = format!("{label}: ");
    stdout
        .lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .map(|value| value.trim().to_string())
}
