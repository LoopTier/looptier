//! Shared test helpers for `lptr` CLI tests.

use assert_cmd::Command;
use std::io::{BufRead, BufReader};
use std::process::{Child, Stdio};
use std::sync::{Arc, Mutex};

/// Build an `lptr` command with LPTR_DATA_DIR set to the given temp directory.
pub fn lptr_cmd(data_dir: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("lptr").expect("lptr binary must exist");
    cmd.env("LPTR_DATA_DIR", data_dir);
    cmd
}

/// A running `lptr service run` process. Kills the child on drop.
#[allow(dead_code)]
pub struct ServiceProcess {
    child: Child,
    /// The port the service bound, parsed from the ready line.
    pub port: u16,
    /// Captured stderr lines, buffered by a background reader thread.
    stderr_lines: Arc<Mutex<Vec<String>>>,
    /// Captured stdout lines, buffered by a background reader thread.
    stdout_lines: Arc<Mutex<Vec<String>>>,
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

        // Buffer stderr lines in the background.
        let stderr_lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let stderr_lines_clone = Arc::clone(&stderr_lines);
        std::thread::spawn(move || {
            let reader = BufReader::new(stderr);
            for line in reader.lines() {
                match line {
                    Ok(l) => {
                        if let Ok(mut buf) = stderr_lines_clone.lock() {
                            buf.push(l);
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        // Buffer stdout lines in the background. Also send through a
        // channel so the constructor can wait for the ready line.
        let stdout_lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let stdout_lines_clone = Arc::clone(&stdout_lines);
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            let reader = BufReader::new(stdout);
            for line in reader.lines() {
                match line {
                    Ok(l) => {
                        if let Ok(mut buf) = stdout_lines_clone.lock() {
                            buf.push(l.clone());
                        }
                        // The channel may disconnect after the ready line is
                        // found. Keep buffering, but stop sending.
                        let _ = tx.send(l);
                    }
                    Err(_) => break,
                }
            }
        });

        let timeout = std::time::Duration::from_secs(15);
        let deadline = std::time::Instant::now() + timeout;
        let mut port = 0u16;

        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                let _ = child.kill();
                panic!("service did not print ready line within {timeout:?}");
            }
            match rx.recv_timeout(remaining) {
                Ok(line) if line.contains("service ready:") => {
                    // Parse port from "service ready: <id> port <port>".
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
                    panic!("service did not print ready line within {timeout:?}");
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    let _ = child.kill();
                    panic!("service stdout closed before ready line");
                }
            }
        }

        ServiceProcess {
            child,
            port,
            stderr_lines,
            stdout_lines,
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
}

impl Drop for ServiceProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
