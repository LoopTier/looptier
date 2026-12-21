//! One `lptr` watch as a child process, read line by line.
//!
//! A watch case starts the real `lptr` binary with a piped output. A
//! reader thread keeps the arrival time of every line, so a case checks
//! the one-second rule of a change line.

use std::io::{BufRead, BufReader, Read};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

/// One `lptr` watch with a piped output.
///
/// A reader thread sends every line with its arrival time. The drop
/// kills and reaps the child, so no watch outlives its case.
#[allow(dead_code)]
pub struct WatchChild {
    /// The child, until the case reaps it.
    child: Option<Child>,
    /// The lines of the output, each with its arrival time.
    lines: mpsc::Receiver<(Instant, String)>,
    /// Every byte of the error output.
    stderr: Arc<Mutex<Vec<u8>>>,
    /// Every line that the case read, in order.
    pub seen: Vec<String>,
}

#[allow(dead_code)]
impl WatchChild {
    /// Start `lptr <args>` against one data directory under a locale.
    pub fn spawn(data_dir: &Path, args: &[&str], locale: &str) -> Self {
        let mut child = Command::new(assert_cmd::cargo::cargo_bin("lptr"))
            .env_remove("RUST_LOG")
            .env("LPTR_DATA_DIR", data_dir)
            .env("LC_ALL", locale)
            .env("LANG", locale)
            .env_remove("COLUMNS")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the watch must start");
        let stdout = child.stdout.take().expect("a piped output");
        let mut stderr_pipe = child.stderr.take().expect("a piped error output");
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            loop {
                let mut line = Vec::new();
                match reader.read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        let text =
                            String::from_utf8(line).unwrap_or_else(|_| "<not utf-8>".to_string());
                        if sender.send((Instant::now(), text)).is_err() {
                            return;
                        }
                    }
                }
            }
        });
        let stderr = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&stderr);
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let _ = stderr_pipe.read_to_end(&mut bytes);
            sink.lock().expect("the error buffer").extend(bytes);
        });
        Self {
            child: Some(child),
            lines,
            stderr,
            seen: Vec::new(),
        }
    }

    /// The process ID of the watch.
    pub fn pid(&self) -> i32 {
        self.child
            .as_ref()
            .and_then(|child| i32::try_from(child.id()).ok())
            .unwrap_or(0)
    }

    /// Read the next line inside the bound, or nothing.
    pub fn try_next(&mut self, bound: Duration) -> Option<(Instant, String)> {
        let (at, line) = self.lines.recv_timeout(bound).ok()?;
        self.seen.push(line.clone());
        Some((at, line))
    }

    /// Read the next line inside the bound.
    pub fn next(&mut self, bound: Duration) -> (Instant, String) {
        match self.try_next(bound) {
            Some(line) => line,
            None => panic!(
                "a line inside {bound:?}; seen {:?}; stderr {}",
                self.seen,
                self.stderr_text()
            ),
        }
    }

    /// Read lines until one meets the test, and return it.
    pub fn until(&mut self, bound: Duration, test: impl Fn(&str) -> bool) -> (Instant, String) {
        let deadline = Instant::now() + bound;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let (at, line) = self.next(left);
            if test(&line) {
                return (at, line);
            }
        }
    }

    /// Wait for the end of the watch inside the bound.
    pub fn wait(&mut self, bound: Duration) -> ExitStatus {
        let deadline = Instant::now() + bound;
        let child = self.child.as_mut().expect("the watch runs");
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                self.child = None;
                return status;
            }
            assert!(Instant::now() < deadline, "the watch ends inside {bound:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Report whether the watch still runs.
    pub fn running(&mut self) -> bool {
        self.child
            .as_mut()
            .is_some_and(|child| matches!(child.try_wait(), Ok(None)))
    }

    /// The error output so far.
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr.lock().expect("the error buffer")).into_owned()
    }
}

impl Drop for WatchChild {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
