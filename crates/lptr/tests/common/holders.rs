//! Helpers of the cases that start a session holder.
//!
//! A holder runs as `lptr --data-dir <dir> holder`. Every case gives its
//! holder a data directory of its own, so the arguments name the holders
//! of one case alone. The guard ends them at the end of the case.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use lptr_cap_terminal::holder::socket::lock_path;

use super::fixture_log::{End, Settings, Tracked};

#[allow(dead_code)]
/// Ends every holder of one data directory at the drop.
///
/// The guard sends SIGTERM first and SIGKILL after five seconds. It then
/// waits until no holder of the directory runs. It finds the holders by
/// their arguments, so it also ends a holder whose start the test never
/// saw. The data directory is unique to the test, so the guard never
/// touches a process of another test.
///
/// When the fixture log is on, the guard writes a `start` line for each
/// holder that it finds. After the end it writes a `stop` line for each.
/// A holder is no child of the test, so the end is `not_a_child`.
pub struct HolderGuard {
    /// The data directory of the holders.
    pub data_dir: PathBuf,
}

#[allow(dead_code)]
impl HolderGuard {
    /// End every holder of the directory: SIGTERM, then SIGKILL.
    fn end_holders(&self) {
        for pid in holder_pids(&self.data_dir) {
            send_signal(pid, libc::SIGTERM);
        }
        if wait_until(Duration::from_secs(5), || {
            holder_pids(&self.data_dir).is_empty()
        }) {
            return;
        }
        for pid in holder_pids(&self.data_dir) {
            send_signal(pid, libc::SIGKILL);
        }
        wait_until(Duration::from_secs(5), || {
            holder_pids(&self.data_dir).is_empty()
        });
    }
}

impl Drop for HolderGuard {
    fn drop(&mut self) {
        let found: Vec<Tracked> = match Settings::from_env() {
            Some(_) => holder_pids(&self.data_dir)
                .into_iter()
                .map(Tracked::found)
                .collect(),
            None => Vec::new(),
        };
        for holder in &found {
            holder.log_start();
        }
        self.end_holders();
        for holder in &found {
            holder.log_stop(End::NotAChild);
        }
    }
}

#[allow(dead_code)]
/// Return the process IDs of the live holders of one data directory.
///
/// The process table gives the whole arguments of each process. A holder
/// runs with `--data-dir <dir> holder`, or with `holder run` and the resume
/// arguments after a restart in place. A holder that ended and waits for
/// its parent shows no arguments, so the list holds live holders only.
pub fn holder_pids(data_dir: &Path) -> Vec<i32> {
    let needle = format!("--data-dir {} holder", data_dir.display());
    let resumed = format!("{needle} run ");
    let output = Command::new("ps")
        .args(["-A", "-ww", "-o", "pid=", "-o", "args="])
        .output()
        .expect("ps must run");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.trim_end().ends_with(&needle) || line.contains(&resumed))
        .filter_map(|line| line.split_whitespace().next()?.parse().ok())
        .collect()
}

#[allow(dead_code)]
/// Return the process IDs of the holders of one data directory that run
/// the `lptr` binary under test.
///
/// A process counts only on two conditions. Its executable is the `lptr`
/// binary under test. Its argument list is exactly a holder form with the
/// directory: `--data-dir <dir> holder`, or that form with the resume
/// arguments `run --resume-fd <n> --keeper-pid <pid>`. A wrapper whose
/// arguments hold the same text therefore never counts.
pub fn own_holder_pids(data_dir: &Path) -> Vec<i32> {
    let binary = assert_cmd::cargo::cargo_bin("lptr");
    let binary = std::fs::canonicalize(&binary).unwrap_or(binary);
    holder_pids(data_dir)
        .into_iter()
        .filter(|pid| runs_holder_form(*pid, &binary, data_dir))
        .collect()
}

/// Whether the process `pid` runs `binary` with exactly a holder form of
/// `data_dir`. The process table of the kernel gives both values.
#[cfg(target_os = "linux")]
fn runs_holder_form(pid: i32, binary: &Path, data_dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let process = PathBuf::from(format!("/proc/{pid}"));
    if std::fs::read_link(process.join("exe")).ok().as_deref() != Some(binary) {
        return false;
    }
    let Ok(line) = std::fs::read(process.join("cmdline")) else {
        return false;
    };
    let args: Vec<&[u8]> = line
        .strip_suffix(b"\0")
        .unwrap_or(&line)
        .split(|byte| *byte == 0)
        .collect();
    let dir = data_dir.as_os_str().as_bytes();
    match args.as_slice() {
        [_, flag, folder, holder] => {
            *flag == b"--data-dir" && *folder == dir && *holder == b"holder"
        }
        [_, flag, folder, holder, run, resume, _, keeper, _] => {
            *flag == b"--data-dir"
                && *folder == dir
                && *holder == b"holder"
                && *run == b"run"
                && *resume == b"--resume-fd"
                && *keeper == b"--keeper-pid"
        }
        _ => false,
    }
}

/// Whether the process `pid` runs `binary` with exactly a holder form of
/// `data_dir`. A host without the process folder of Linux compares the
/// whole argument text of the process table.
#[cfg(not(target_os = "linux"))]
fn runs_holder_form(pid: i32, binary: &Path, data_dir: &Path) -> bool {
    let output = Command::new("ps")
        .args(["-ww", "-o", "args=", "-p", &pid.to_string()])
        .output()
        .expect("ps must run");
    let text = String::from_utf8_lossy(&output.stdout);
    let text = text.trim_end();
    let form = format!(
        "{} --data-dir {} holder",
        binary.display(),
        data_dir.display()
    );
    text == form
        || text
            .strip_prefix(&format!("{form} run --resume-fd "))
            .and_then(|rest| rest.split_once(" --keeper-pid "))
            .is_some_and(|(fd, keeper)| fd.parse::<i32>().is_ok() && keeper.parse::<i32>().is_ok())
}

#[allow(dead_code)]
/// End each holder of one data directory that [`own_holder_pids`] finds:
/// SIGTERM, then SIGKILL after five seconds. No other process gets a
/// signal.
pub fn end_own_holders(data_dir: &Path) {
    for pid in own_holder_pids(data_dir) {
        send_signal(pid, libc::SIGTERM);
    }
    if wait_until(Duration::from_secs(5), || {
        own_holder_pids(data_dir).is_empty()
    }) {
        return;
    }
    for pid in own_holder_pids(data_dir) {
        send_signal(pid, libc::SIGKILL);
    }
    wait_until(Duration::from_secs(5), || {
        own_holder_pids(data_dir).is_empty()
    });
}

#[allow(dead_code)]
/// Return the process IDs of the children of one process.
pub fn children_of(pid: i32) -> Vec<i32> {
    let output = Command::new("ps")
        .args(["-A", "-o", "pid=", "-o", "ppid="])
        .output()
        .expect("ps must run");
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let child: i32 = fields.next()?.parse().ok()?;
            let parent: i32 = fields.next()?.parse().ok()?;
            (parent == pid).then_some(child)
        })
        .collect()
}

#[allow(dead_code)]
/// Return the parent process ID of one process, when it runs.
pub fn parent_of(pid: i32) -> Option<i32> {
    let output = Command::new("ps")
        .args(["-o", "ppid=", "-p", &pid.to_string()])
        .output()
        .expect("ps must run");
    String::from_utf8_lossy(&output.stdout).trim().parse().ok()
}

#[allow(dead_code)]
/// Send one signal to one process.
pub fn send_signal(pid: i32, signal: i32) {
    // SAFETY: `kill` takes two numbers and touches no memory of this
    // process. The caller names a process that the test started.
    unsafe {
        libc::kill(pid, signal);
    }
}

#[allow(dead_code)]
/// Report whether a process ID names a live process.
///
/// A process that ended and waits for its parent counts as gone.
pub fn alive(pid: i32) -> bool {
    let output = Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .expect("ps must run");
    let state = String::from_utf8_lossy(&output.stdout);
    let state = state.trim();
    !state.is_empty() && !state.starts_with('Z')
}

#[allow(dead_code)]
/// Report whether a process ID names no process at all.
///
/// A process that ended and waits for its parent still counts: its
/// parent has not reaped it.
pub fn absent(pid: i32) -> bool {
    let output = Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .expect("ps must run");
    String::from_utf8_lossy(&output.stdout).trim().is_empty()
}

#[allow(dead_code)]
/// Wait until `ready` answers true, or until the bound passes.
pub fn wait_until(bound: Duration, mut ready: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + bound;
    while Instant::now() < deadline {
        if ready() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    ready()
}

#[allow(dead_code)]
/// Report whether the holder lock of a data directory is free.
///
/// The probe takes the lock and releases it at once.
pub fn lock_is_free(data_dir: &Path) -> bool {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(lock_path(data_dir))
        .expect("the lock file must exist");
    match file.try_lock() {
        Ok(()) => true,
        Err(std::fs::TryLockError::WouldBlock) => false,
        Err(std::fs::TryLockError::Error(error)) => panic!("the lock probe failed: {error}"),
    }
}

#[allow(dead_code)]
/// Ends the process groups whose leaders wrote their IDs to files.
///
/// Some programs of a case outlive a stop on purpose. Such a program writes
/// its process ID to a file at its start. The case creates this guard before
/// it starts the program. The drop runs on every path, also after a failed
/// assertion. It reads each file that exists and ends the group of that
/// process and the process itself. A missing file means that the program
/// never started.
pub struct PidFileGuard(pub Vec<PathBuf>);

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        for file in &self.0 {
            let Some(pid) = std::fs::read_to_string(file)
                .ok()
                .and_then(|text| text.trim().parse::<i32>().ok())
                .filter(|pid| *pid > 1)
            else {
                continue;
            };
            send_signal(-pid, libc::SIGKILL);
            send_signal(pid, libc::SIGKILL);
        }
    }
}
