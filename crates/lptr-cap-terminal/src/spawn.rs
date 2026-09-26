//! The spawn of one command and the end of its process group.
//!
//! The Target runs one command as the Service user. The shell comes
//! from the passwd entry of that user. The command runs as
//! `<shell> -l -c <text>`, so the login shell builds the environment of
//! the child.
//!
//! Every command runs in a new process group. The end of the command
//! therefore reaches every child of the shell. The Service never
//! elevates: the child keeps the user and the groups of the Service.

use std::ffi::{CStr, OsStr};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;
use tokio::process::{Child, ChildStderr, ChildStdout, Command};
use tokio::sync::Notify;

use lptr_proto::{MIN_DATA_CHARGE, data_charge};

use crate::wire::{MAX_OUTPUT_BYTES, OUTPUT_ENVELOPE};

/// The shell of a user without a passwd entry.
pub const FALLBACK_SHELL: &str = "/bin/sh";

/// The working directory of a user without a passwd entry.
pub const FALLBACK_HOME: &str = "/";

/// The name of a user without a passwd entry.
pub const FALLBACK_USER: &str = "unknown";

/// The search path that the child starts with.
///
/// The login shell reads the profile of the system and of the user. The
/// profile sets the search path of the session. This value is the start
/// of that work, so a shell without a profile still finds the standard
/// commands.
pub const DEFAULT_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// The time between the SIGTERM and the SIGKILL of a process group.
pub const END_GRACE: Duration = Duration::from_secs(5);

/// The whole bound of the end of one command.
///
/// The first signal starts the end. The second signal follows after
/// [`END_GRACE`]. The last message of the command and its registry
/// entry follow inside this bound.
pub const END_BOUND: Duration = Duration::from_secs(6);

/// The last step of the end of one command.
///
/// The owner sends the second signal this far before the deadline of
/// the end. The status of the command, its last message, and the
/// registry entry keep this step.
pub const END_LAST_STEP: Duration = Duration::from_secs(1);

// The three times of the end hold one relation. The grace and the last
// step fill the whole bound.
const _: () = assert!(END_BOUND.as_secs() == END_GRACE.as_secs() + END_LAST_STEP.as_secs());

/// How often the wait for the leader reads its state.
///
/// The wait listens for the child signal of the operating system. A
/// system that gives no such stream leaves this poll.
const LEADER_PROBE: Duration = Duration::from_millis(20);

/// The directory of the process table of this system.
#[cfg(any(target_os = "linux", target_os = "android"))]
const PROCESS_TABLE: &str = "/proc";

/// The age of a read of the process table that a command accepts.
///
/// The owner of a command reads the table again and again while the
/// end of the command runs. Commands that end at the same time share
/// a read of this age. A burst of ends therefore holds the table of
/// the operating system for one read.
///
/// The first read at the exit of a shell takes the age zero. That
/// answer decides the first signal of the group, so it comes from a
/// read of this moment.
pub(crate) const GROUP_SCAN_AGE: Duration = Duration::from_millis(25);

/// How many reads of the process table run at one time.
///
/// One read walks the whole table of the operating system. This bound
/// holds the work of a burst of commands. It leaves the blocking
/// threads of the runtime for other work.
const GROUP_SCAN_LIMIT: usize = 2;

/// The bound of one wait for a read of the process table.
///
/// The relay of a command reads the group between the steps of its
/// end. A read that waits for a place, or a system that answers late,
/// must not hold that relay. The value stays under the margin of the
/// end deadline. The second signal of a group therefore comes on
/// time.
///
/// A wait that passes this bound answers "unknown". The end sequence
/// of the command then runs one step more.
const GROUP_SCAN_BOUND: Duration = Duration::from_millis(200);

/// The bound of the reads of the process table that run at one time.
static SCAN_PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(GROUP_SCAN_LIMIT);

/// Take every place of the process-table read. Test use only.
///
/// A case of the relay holds the places while a command ends. Every
/// read of a group then waits for a place, and the bound of the wait
/// answers. The places go back at the drop of the guard.
///
/// The call waits for the reads that run now. It answers nothing when
/// the semaphore is closed, and no case closes it.
#[cfg(any(test, feature = "test-util"))]
pub async fn hold_the_table_reads() -> Option<TableReadPlaces> {
    let limit = u32::try_from(GROUP_SCAN_LIMIT).ok()?;
    let places = SCAN_PERMITS.acquire_many(limit).await.ok()?;
    Some(TableReadPlaces(places))
}

/// The places of the process-table read of one case. Test use only.
///
/// The guard holds every place. A read of a group therefore finds no
/// place while the guard stands.
#[cfg(any(test, feature = "test-util"))]
pub struct TableReadPlaces(tokio::sync::SemaphorePermit<'static>);

#[cfg(any(test, feature = "test-util"))]
impl TableReadPlaces {
    /// Give every place back.
    ///
    /// The drop of the guard does the same. A case that reads the
    /// state after the places go back calls this instead.
    pub fn release(self) {
        drop(self.0);
    }
}

/// The last read of the process table of this process.
///
/// A command that ends reads this value first. That read answers the
/// command when it covers the group and holds the age of the
/// caller.
static LAST_READING: Mutex<Option<GroupReading>> = Mutex::new(None);

/// How many reads of the process table run now. Test use only.
#[cfg(test)]
static SCANS_NOW: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The largest number of reads that ran at one time. Test use only.
#[cfg(test)]
static SCANS_PEAK: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How many reads of the process table ran. Test use only.
#[cfg(test)]
static SCANS_TOTAL: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// How long one read of the process table holds. Test use only.
///
/// The hold of a moment lets a case read the number of reads that
/// meet each other. A case of the read bound raises the value above
/// [`GROUP_SCAN_BOUND`], so its caller leaves while the read runs on.
#[cfg(test)]
static SCAN_HOLD_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(20);

/// The count of the reads that run. Test use only.
///
/// The value stands while one read runs. It holds that read for
/// [`SCAN_HOLD_MS`], so a case reads the number of reads that meet
/// each other.
#[cfg(test)]
struct ScanCount;

#[cfg(test)]
impl ScanCount {
    /// Count one read of the process table.
    fn enter() -> Self {
        use std::sync::atomic::Ordering;

        SCANS_TOTAL.fetch_add(1, Ordering::SeqCst);
        let now = SCANS_NOW.fetch_add(1, Ordering::SeqCst) + 1;
        SCANS_PEAK.fetch_max(now, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(SCAN_HOLD_MS.load(Ordering::SeqCst)));
        Self
    }
}

#[cfg(test)]
impl Drop for ScanCount {
    fn drop(&mut self) {
        SCANS_NOW.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The lowest descriptor that the child never inherits.
///
/// The child keeps the standard input and the two standard outputs.
/// Every number above them belongs to the Service.
const FIRST_SERVICE_DESCRIPTOR: i32 = 3;

/// The bound of the sweep when the system reports no other one.
const DESCRIPTOR_SWEEP_LIMIT: i32 = 65_536;

/// The largest descriptor sweep that a spawn runs.
///
/// The sweep marks one descriptor per call. A bound far above this
/// number holds the child of a command for seconds. That wait sits
/// between the fork and the exec. A spawn that needs such a sweep fails instead,
/// and the error names the bound and this limit.
const MAX_SWEEP_BOUND: i32 = 1_048_576;

/// The flag of `close_range` that marks a descriptor close-on-exec.
///
/// The kernel header names the value. The crate holds its own copy, so
/// the build needs no recent system header.
#[cfg(target_os = "linux")]
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;

/// The credit that one full output block takes.
///
/// The block crosses the wire as one message. The charge of that
/// message covers the bytes of the block and its envelope.
const FULL_BLOCK_CHARGE: u32 = MAX_OUTPUT_BYTES as u32 + OUTPUT_ENVELOPE as u32;

/// The first buffer of the passwd lookup, in bytes.
const PASSWD_BUFFER: usize = 1024;

/// The largest buffer of the passwd lookup, in bytes.
const PASSWD_BUFFER_LIMIT: usize = 64 * 1024;

/// The login shell and the home of one user.
///
/// The Service reads the entry of its own user once. Every command of
/// that Service then runs with these values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginShell {
    /// The path of the login shell.
    pub shell: PathBuf,
    /// The home directory. It is the working directory of a command
    /// without a named one.
    pub home: PathBuf,
    /// The login name of the user.
    pub name: String,
}

impl LoginShell {
    /// The values of a user without a passwd entry.
    ///
    /// The shell is [`FALLBACK_SHELL`] and the home is
    /// [`FALLBACK_HOME`].
    pub fn fallback() -> Self {
        Self {
            shell: PathBuf::from(FALLBACK_SHELL),
            home: PathBuf::from(FALLBACK_HOME),
            name: FALLBACK_USER.to_string(),
        }
    }
}

/// Read the login shell and the home of one user.
///
/// The values come from the passwd entry of the user. An entry without
/// a shell, and a user without an entry, both give
/// [`LoginShell::fallback`].
pub fn login_shell(uid: u32) -> LoginShell {
    passwd_entry(uid).unwrap_or_else(LoginShell::fallback)
}

/// The effective user of this process.
///
/// The Service reads its own user with this call. The spawn never
/// changes the user, so the child runs as this user.
pub fn service_uid() -> u32 {
    // SAFETY: `geteuid` takes no argument and reads no memory of this
    // process. The call always succeeds, and it returns a plain number.
    unsafe { libc::geteuid() }
}

/// Read one passwd entry, or nothing.
///
/// The lookup grows its buffer while the C library asks for more room.
/// It stops at [`PASSWD_BUFFER_LIMIT`], so one call holds a bounded
/// amount of memory.
fn passwd_entry(uid: u32) -> Option<LoginShell> {
    let mut size = PASSWD_BUFFER;
    loop {
        let mut buffer = vec![0u8; size];
        // SAFETY: `libc::passwd` holds plain numbers and raw pointers.
        // A zeroed value of that shape is valid, and `getpwuid_r`
        // writes every field that it reports.
        let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: `entry` and `found` are live local values. The buffer
        // is live and holds `size` writable bytes. The call writes the
        // strings of the entry into that buffer. It sets `found` to
        // `&mut entry` when it finds the user.
        let code = unsafe {
            libc::getpwuid_r(
                libc::uid_t::from(uid),
                &mut entry,
                buffer.as_mut_ptr().cast::<libc::c_char>(),
                buffer.len(),
                &mut found,
            )
        };
        if code == libc::ERANGE && size < PASSWD_BUFFER_LIMIT {
            size = size.saturating_mul(2).min(PASSWD_BUFFER_LIMIT);
            continue;
        }
        if code != 0 || found.is_null() {
            return None;
        }
        // SAFETY: the call reported an entry, so every string pointer
        // of `entry` is null or points into `buffer`. The buffer lives
        // until the end of this turn, and the read copies the bytes.
        let shell = unsafe { read_c_path(entry.pw_shell) };
        // SAFETY: the same report covers this pointer.
        let home = unsafe { read_c_path(entry.pw_dir) };
        // SAFETY: the same report covers this pointer.
        let name = unsafe { read_c_path(entry.pw_name) };
        let fallback = LoginShell::fallback();
        return Some(LoginShell {
            shell: shell.unwrap_or(fallback.shell),
            home: home.unwrap_or(fallback.home),
            name: name
                .map(|path| path.to_string_lossy().into_owned())
                .unwrap_or(fallback.name),
        });
    }
}

/// Read one C string of a passwd entry as a path.
///
/// An empty string reads as nothing, so the caller takes its fallback.
///
/// # Safety
///
/// `text` must be null, or must point at a null-ended string that lives
/// for the whole call.
unsafe fn read_c_path(text: *const libc::c_char) -> Option<PathBuf> {
    if text.is_null() {
        return None;
    }
    // SAFETY: the caller promises a live null-ended string.
    let bytes = unsafe { CStr::from_ptr(text) }.to_bytes();
    if bytes.is_empty() {
        return None;
    }
    Some(PathBuf::from(OsStr::from_bytes(bytes)))
}

/// Join the words of a command with one space.
///
/// The shell splits the text again. The Target adds no quotation, so
/// the words reach the shell as the Controller wrote them.
pub fn join_words(words: &[String]) -> String {
    words.join(" ")
}

/// Why a working directory does not serve a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CwdError {
    /// No directory stands at the path.
    #[error("no directory stands at that path")]
    Missing,
    /// The Service user cannot read the directory.
    #[error("the service user cannot read that directory")]
    Unreadable,
}

impl CwdError {
    /// The stable code of this refusal.
    pub fn code(self) -> &'static str {
        match self {
            CwdError::Missing => "cwd_missing",
            CwdError::Unreadable => "cwd_unreadable",
        }
    }
}

/// Classify one failure of a directory read.
///
/// A path that no entry holds is missing. Every other failure is a
/// directory that this user cannot read.
fn classify_cwd(error: &io::Error) -> CwdError {
    match error.kind() {
        io::ErrorKind::NotFound => CwdError::Missing,
        _ => CwdError::Unreadable,
    }
}

/// Check the working directory of a command before any process starts.
///
/// The path comes from the Controller. The check reads it as the
/// Service user, so the answer is the answer that the child would get.
pub fn check_cwd(path: &str) -> Result<PathBuf, CwdError> {
    check_dir(Path::new(path))
}

/// Check a directory path before any process starts.
///
/// The check reads the path as the Service user, as [`check_cwd`] does.
/// The path may hold bytes that are no UTF-8, such as the directory of a
/// shell that the system reports.
pub fn check_dir(path: &Path) -> Result<PathBuf, CwdError> {
    let path = path.to_path_buf();
    match std::fs::metadata(&path) {
        Ok(entry) if entry.is_dir() => {}
        Ok(_) => return Err(CwdError::Missing),
        Err(error) => return Err(classify_cwd(&error)),
    }
    match std::fs::read_dir(&path) {
        Ok(_) => Ok(path),
        Err(error) => Err(classify_cwd(&error)),
    }
}

/// Why one command did not start.
#[derive(Debug, thiserror::Error)]
pub enum SpawnError {
    /// The working directory does not serve the command.
    #[error("the working directory does not serve the command: {0}")]
    Cwd(#[from] CwdError),

    /// The shell did not start.
    #[error("the shell did not start: {source}")]
    Start {
        /// What the operating system reported.
        #[source]
        source: io::Error,
    },

    /// The child started without a pipe or without a process ID.
    #[error("the child started without {part}")]
    NoHandle {
        /// The part that the child did not carry.
        part: &'static str,
    },

    /// The descriptor bound of the Service is too large for a sweep.
    ///
    /// The kernel of this host holds no range operation. Each child
    /// therefore marks the descriptors of the Service one at a time.
    /// The Service refuses a command instead of a sweep that stalls.
    #[error("the open descriptor bound {bound} passes the sweep limit {limit}")]
    DescriptorBound {
        /// The bound of the open descriptors of this process.
        bound: i32,
        /// The largest sweep that a spawn runs.
        limit: i32,
    },
}

impl SpawnError {
    /// The reason of this refusal, for a log line.
    ///
    /// The text names the fault and the numbers of the descriptor
    /// bound. It never holds the command, the working directory, or
    /// the shell of the user.
    pub fn reason(&self) -> String {
        match self {
            SpawnError::Cwd(error) => format!("the working directory: {}", error.code()),
            SpawnError::Start { .. } => "the shell did not start".to_string(),
            SpawnError::NoHandle { part } => format!("the child started without {part}"),
            SpawnError::DescriptorBound { bound, limit } => {
                format!("the open descriptor bound {bound} passes the sweep limit {limit}")
            }
        }
    }
}

/// One command that is ready to start.
///
/// The value holds the checked working directory and the joined text.
/// No field comes from the peer after the check.
#[derive(Debug, Clone)]
pub struct SpawnRequest {
    /// The login shell and the user of the Service.
    user: LoginShell,
    /// The working directory of the command.
    cwd: PathBuf,
    /// The joined command text.
    command: String,
}

impl SpawnRequest {
    /// Build the request of one command.
    ///
    /// The words join with one space. A named working directory passes
    /// the check of [`check_cwd`] before this call returns, so a bad
    /// path starts no process. Without a named directory the command
    /// runs in the home of the user.
    pub fn prepare(
        user: LoginShell,
        words: &[String],
        cwd: Option<&str>,
    ) -> Result<Self, SpawnError> {
        let cwd = match cwd {
            Some(path) => check_cwd(path)?,
            None => user.home.clone(),
        };
        Ok(Self {
            command: join_words(words),
            user,
            cwd,
        })
    }

    /// The working directory of the command.
    pub fn cwd(&self) -> &Path {
        &self.cwd
    }

    /// The joined command text.
    ///
    /// No log line ever carries this text.
    pub fn command(&self) -> &str {
        &self.command
    }

    /// The arguments of the child, after the shell.
    ///
    /// The list is the login form with one command text.
    pub fn shell_arguments(&self) -> [&str; 3] {
        ["-l", "-c", &self.command]
    }

    /// The path of the shell that runs the command.
    pub fn shell(&self) -> &Path {
        &self.user.shell
    }
}

/// One started command.
///
/// The value owns the guard of the command and both of its pipes. The
/// whole process group ends when this value drops, so no exit path of
/// the owner leaves a process.
#[derive(Debug)]
pub struct Spawned {
    /// The shell of the command and its process group.
    pub guard: GroupGuard,
    /// The standard output pipe of the child.
    pub stdout: ChildStdout,
    /// The standard error pipe of the child.
    pub stderr: ChildStderr,
    /// The process ID of the shell.
    pub pid: u32,
    /// The process group of the command. The shell leads it.
    pub pgid: i32,
}

/// The guard of one command and its process group.
///
/// The value holds the shell of the command while the owner ends the
/// group. The shell stays unreaped, so the operating system holds the
/// process group ID. No signal therefore reaches a group of another
/// owner.
///
/// A drop of the owner is an end of the command. The drop therefore
/// sends SIGKILL to the whole group, and the child handle ends the
/// shell. No path of the Service leaves a process behind.
///
/// SIGKILL is the only signal of a drop. A drop runs no await, so it
/// cannot wait for a grace. An owner that ends a command in order
/// sends SIGTERM first and reads the status with [`GroupGuard::reap`].
#[derive(Debug)]
pub struct GroupGuard {
    /// The shell of the command, while no owner read its status.
    child: Option<Child>,
    /// The process group of the command. The shell leads it.
    pgid: i32,
}

impl GroupGuard {
    /// Hold one started command.
    pub(crate) fn new(child: Child, pgid: i32) -> Self {
        Self {
            child: Some(child),
            pgid,
        }
    }

    /// Read the status of the shell and reap it.
    ///
    /// The owner sends its last signal to the group before this call.
    /// The operating system frees the process group ID after it, and
    /// this guard signals nothing more.
    ///
    /// The shell already ended, so the call returns at once. A guard
    /// without a child, and a failed read, both give the failure code
    /// 1. Every command therefore carries one status.
    pub async fn reap(&mut self) -> ExecEnd {
        let Some(mut child) = self.child.take() else {
            return ExecEnd::Code(1);
        };
        match child.wait().await {
            Ok(status) => ExecEnd::from_status(status),
            Err(_) => ExecEnd::Code(1),
        }
    }
}

impl Drop for GroupGuard {
    fn drop(&mut self) {
        if self.child.is_none() {
            return;
        }
        // The owner of this command is gone. The shell still stands,
        // so the operating system still holds the group ID. Every
        // process of the group therefore meets this signal, and no
        // group of another owner reads it.
        let _ = signal_group(self.pgid, libc::SIGKILL);
        // The child handle drops here. It ends the shell and reaps it.
    }
}

/// The bound of the descriptor sweep of one child.
///
/// The value is the whole hard bound of the open descriptors of this
/// process. No descriptor of the Service stands above it, so a sweep
/// to this number covers every one of them.
///
/// A hard bound without a number gives the largest number of open
/// descriptors of the platform (`_SC_OPEN_MAX`). A soft bound above
/// that number takes its place. A system that reports neither gives
/// [`DESCRIPTOR_SWEEP_LIMIT`].
///
/// The call reads the bound of the process, so the caller runs it
/// before the fork. The child then needs no lookup of its own.
pub fn descriptor_sweep_bound() -> i32 {
    // SAFETY: `libc::rlimit` holds two plain numbers. A zeroed value of
    // that shape is valid, and `getrlimit` writes both fields.
    let mut limit: libc::rlimit = unsafe { std::mem::zeroed() };
    // SAFETY: `limit` is a live local value of the shape that
    // `getrlimit` writes. The call touches no other memory.
    let read = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    let mut bound: i64 = -1;
    if read == 0 && limit.rlim_max != libc::RLIM_INFINITY {
        bound = i64::try_from(limit.rlim_max).unwrap_or(i64::from(i32::MAX));
    }
    if bound < 0 {
        // The hard bound carries no number. The platform holds its own
        // largest number of open descriptors, and no descriptor of
        // this process stands above it.
        // SAFETY: `sysconf` takes one number and touches no memory of
        // this process.
        let answer = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
        if answer > 0 {
            // The answer is a `long` of the platform. Every such
            // number fits this one.
            bound = answer as i64;
        }
        if read == 0 && limit.rlim_cur != libc::RLIM_INFINITY {
            let soft = i64::try_from(limit.rlim_cur).unwrap_or(i64::from(i32::MAX));
            bound = bound.max(soft);
        }
    }
    if bound < i64::from(FIRST_SERVICE_DESCRIPTOR) {
        bound = i64::from(DESCRIPTOR_SWEEP_LIMIT);
    }
    i32::try_from(bound).unwrap_or(i32::MAX)
}

/// Mark every descriptor of the Service close-on-exec, as a range.
///
/// The kernel of Linux holds one call for the whole range. It needs no
/// list and no bound. A descriptor that another thread opened after
/// the bound was read therefore goes too.
///
/// The answer is nothing when the kernel does not hold the call. The
/// caller then sweeps.
///
/// # Safety
///
/// The caller runs this between the fork and the exec of a child. The
/// call is one system call: it allocates nothing and takes no lock.
#[cfg(target_os = "linux")]
unsafe fn range_cloexec() -> Option<io::Result<()>> {
    loop {
        // SAFETY: the call takes three plain numbers. It touches no
        // memory of this process.
        let answer = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                FIRST_SERVICE_DESCRIPTOR as libc::c_uint,
                libc::c_uint::MAX,
                CLOSE_RANGE_CLOEXEC,
            )
        };
        if answer == 0 {
            return Some(Ok(()));
        }
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            // Another signal reached the child. The call runs again.
            Some(libc::EINTR) => continue,
            // The kernel holds no such call, or no such flag. The
            // caller sweeps instead.
            Some(libc::ENOSYS) | Some(libc::EINVAL) => None,
            _ => Some(Err(error)),
        };
    }
}

/// Mark every descriptor of the Service close-on-exec, as a range.
///
/// This system holds no such call, so the caller sweeps.
///
/// # Safety
///
/// The call does nothing. It carries the shape of the Linux call.
#[cfg(not(target_os = "linux"))]
unsafe fn range_cloexec() -> Option<io::Result<()>> {
    None
}

/// Report whether this kernel holds the range operation.
///
/// The Service asks the kernel once and keeps the answer. The probe
/// marks a range that holds no open descriptor, so it changes nothing
/// of this process. A kernel without the call, and one without the
/// flag, both answer false.
#[cfg(target_os = "linux")]
fn range_cloexec_works() -> bool {
    static WORKS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *WORKS.get_or_init(|| {
        // SAFETY: the call takes three plain numbers and touches no
        // memory of this process. The range holds the largest
        // descriptor number alone, and no part of this process opens
        // that number.
        let answer = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                libc::c_uint::MAX,
                libc::c_uint::MAX,
                CLOSE_RANGE_CLOEXEC,
            )
        };
        answer == 0
    })
}

/// Report whether this kernel holds the range operation.
///
/// This system holds no such call, so every spawn sweeps.
#[cfg(not(target_os = "linux"))]
fn range_cloexec_works() -> bool {
    false
}

/// Plan the descriptor work of one child.
///
/// The answer is nothing when the kernel marks the whole range with
/// one call. The child then needs no sweep and no bound.
///
/// The answer is the bound of the sweep when the kernel holds no such
/// call. A bound above [`MAX_SWEEP_BOUND`] fails the spawn. A sweep of
/// that size holds the child for seconds, and a stalled spawn serves
/// nobody. macOS holds a finite and small bound, so its sweep stands.
fn sweep_plan(bound: i32, range_works: bool) -> Result<Option<i32>, SpawnError> {
    if range_works {
        return Ok(None);
    }
    if bound > MAX_SWEEP_BOUND {
        return Err(SpawnError::DescriptorBound {
            bound,
            limit: MAX_SWEEP_BOUND,
        });
    }
    Ok(Some(bound))
}

/// The descriptor work of one child between its fork and its exec.
///
/// The parent plans the work before the fork, so the child reads no
/// bound of its own. The child then marks every descriptor above the
/// standard three close-on-exec. No child keeps the lock file, the local
/// socket, or a live connection of its parent.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DescriptorSweep {
    /// The bound of the sweep when the range operation fails.
    bound: i32,
}

impl DescriptorSweep {
    /// Plan the work of one child. The parent calls this before the fork.
    ///
    /// A kernel with the range operation needs no sweep. The child still
    /// carries a bound for the case where that one call fails. The
    /// practical limit covers every sweep that a child can run.
    pub(crate) fn plan() -> Result<Self, SpawnError> {
        let bound = descriptor_sweep_bound();
        let bound = sweep_plan(bound, range_cloexec_works())?.unwrap_or(bound.min(MAX_SWEEP_BOUND));
        Ok(Self { bound })
    }

    /// Mark every descriptor above the standard three close-on-exec.
    ///
    /// # Safety
    ///
    /// The caller runs this in the child, between the fork and the exec.
    /// The call runs one range operation of the kernel, or `fcntl` in a
    /// loop. POSIX names `fcntl` async-signal-safe, and the range
    /// operation is one system call. The call allocates nothing and takes
    /// no lock.
    pub(crate) unsafe fn run(self) -> io::Result<()> {
        // SAFETY: the caller runs this between the fork and the exec, the
        // one place that both calls allow.
        if let Some(answer) = unsafe { range_cloexec() } {
            return answer;
        }
        // SAFETY: as above.
        unsafe { sweep_cloexec(self.bound) }
    }
}

/// Mark each descriptor of one range close-on-exec, one at a time.
///
/// A descriptor that is not open answers `EBADF`, and the sweep passes
/// over it. Every other error fails the spawn, so no child ever keeps
/// a descriptor of the Service.
///
/// # Safety
///
/// The caller runs this between the fork and the exec of a child. The
/// loop calls `fcntl` alone, which POSIX names async-signal-safe. It
/// allocates nothing and takes no lock.
unsafe fn sweep_cloexec(bound: i32) -> io::Result<()> {
    let mut descriptor = FIRST_SERVICE_DESCRIPTOR;
    while descriptor < bound {
        loop {
            // SAFETY: the call takes three plain numbers. It touches no
            // memory of this process.
            let answer = unsafe { libc::fcntl(descriptor, libc::F_SETFD, libc::FD_CLOEXEC) };
            if answer != -1 {
                break;
            }
            let error = io::Error::last_os_error();
            match error.raw_os_error() {
                // Another signal reached the child. The call runs again.
                Some(libc::EINTR) => continue,
                // The number is not open. The next number follows.
                Some(libc::EBADF) => break,
                _ => return Err(error),
            }
        }
        descriptor += 1;
    }
    Ok(())
}

/// One past the highest signal number of this system, as `NSIG` in C.
///
/// Linux numbers its signals from 1 to 64.
#[cfg(any(target_os = "linux", target_os = "android"))]
const SIGNAL_END: libc::c_int = 65;

/// One past the highest signal number of this system, as `NSIG` in C.
///
/// macOS and the BSD systems number their signals from 1 to 31.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const SIGNAL_END: libc::c_int = 32;

/// Give the child the default action of each signal and an empty signal
/// mask.
///
/// tmux does the same for the child of a pane.
///
/// A process keeps its ignored signals and its signal mask through fork
/// and exec. A holder that starts with SIGHUP ignored, as under `nohup`,
/// would pass that state to each shell. A shell that is not interactive
/// cannot trap a signal that was ignored at its start. The close of the
/// pty would then leave such a shell running. The reset also removes the
/// handlers of the parent, whose pipes the child shares until the exec.
///
/// SIGKILL and SIGSTOP keep their action, which no process can change. The
/// C library of Linux keeps two numbers for its threads. Their change
/// answers `EINVAL`, and the reset passes over them.
///
/// # Safety
///
/// The caller runs this in the child, between the fork and the exec. The
/// call runs `sigemptyset`, `sigaction`, and `sigprocmask`, which POSIX
/// names async-signal-safe. It allocates nothing and takes no lock.
pub(crate) unsafe fn reset_signals() -> io::Result<()> {
    // SAFETY: `sigaction` holds a handler, a signal set, and plain
    // numbers. A zeroed value of that shape is valid.
    let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
    action.sa_sigaction = libc::SIG_DFL;
    // SAFETY: the set is a live field of a local, of the shape that
    // `sigemptyset` writes.
    unsafe { libc::sigemptyset(&mut action.sa_mask) };
    for signal in 1..SIGNAL_END {
        if signal == libc::SIGKILL || signal == libc::SIGSTOP {
            continue;
        }
        // SAFETY: `action` is a live local of the shape that `sigaction`
        // reads. The old action is null, which the call allows.
        if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINVAL) {
                return Err(error);
            }
        }
    }
    let mut empty = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
    // SAFETY: `empty` is a live local of the shape that `sigemptyset`
    // writes. The call writes the whole set.
    unsafe { libc::sigemptyset(empty.as_mut_ptr()) };
    // SAFETY: `sigemptyset` wrote the set. `sigprocmask` reads it, and the
    // old mask is null, which the call allows.
    if unsafe { libc::sigprocmask(libc::SIG_SETMASK, empty.as_ptr(), std::ptr::null_mut()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Start one command.
///
/// The child reads nothing: its standard input is the null device. It
/// writes its two outputs into pipes. It leads a new process group, so
/// the end of the command reaches every process that it starts.
///
/// The environment starts clean. The child gets the home, the shell,
/// the user, and a base search path. The login shell then builds the
/// rest from the profile of the system and of the user. No variable of
/// the Service reaches the child, so no secret of the Service leaks
/// through the environment.
///
/// The child starts with the default action of each signal and an empty
/// signal mask. The child of a pane does the same. A Service that runs with
/// SIGHUP or SIGTERM ignored thus passes nothing on.
///
/// The child inherits no descriptor of the Service above the standard
/// three. Such a descriptor would give the command the lock file, the
/// local socket, or a live connection. The kernel of Linux marks the
/// whole range with one call. Every other system sweeps to
/// [`descriptor_sweep_bound`].
///
/// A host without the range operation and with a bound above the
/// practical limit starts no command. The error of that spawn names
/// the bound and the limit.
pub fn spawn(request: &SpawnRequest) -> Result<Spawned, SpawnError> {
    // The bound of the sweep comes from the parent. The child then
    // reads no bound of its own between the fork and the exec.
    let sweep = DescriptorSweep::plan()?;
    let mut command = Command::new(&request.user.shell);
    command
        .arg("-l")
        .arg("-c")
        .arg(&request.command)
        .current_dir(&request.cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("HOME", &request.user.home)
        .env("SHELL", &request.user.shell)
        .env("USER", &request.user.name)
        .env("LOGNAME", &request.user.name)
        .env("PATH", DEFAULT_PATH)
        .process_group(0)
        .kill_on_drop(true);
    // SAFETY: the closure runs in the child, between the fork and the
    // exec. It first runs the signal reset, whose contract allows this
    // place. It then calls one range operation of the kernel, or `fcntl`
    // in a loop. POSIX names `fcntl` async-signal-safe, and the range
    // operation is one system call. The closure allocates nothing, it
    // takes no lock, and it reads one number of the parent. The
    // standard input and the two outputs of the child carry the numbers
    // 0, 1, and 2 at this point. The work starts above them.
    unsafe {
        command.pre_exec(move || {
            reset_signals()?;
            sweep.run()
        });
    }
    let mut child = command
        .spawn()
        .map_err(|source| SpawnError::Start { source })?;
    let stdout = child
        .stdout
        .take()
        .ok_or(SpawnError::NoHandle { part: "an output" })?;
    let stderr = child.stderr.take().ok_or(SpawnError::NoHandle {
        part: "an error output",
    })?;
    let pid = child.id().ok_or(SpawnError::NoHandle {
        part: "a process number",
    })?;
    let pgid = i32::try_from(pid).map_err(|_| SpawnError::NoHandle {
        part: "a process number that fits",
    })?;
    Ok(Spawned {
        guard: GroupGuard::new(child, pgid),
        stdout,
        stderr,
        pid,
        pgid,
    })
}

/// The first wait between two reads of the process group.
///
/// The relay reads the group once at the exit of the shell. Every
/// later read follows this wait, and the wait grows to
/// [`LAST_GROUP_SCAN`]. A command whose group ends at its first signal
/// therefore ends inside one short wait.
pub(crate) const FIRST_GROUP_SCAN: Duration = Duration::from_millis(50);

/// The longest wait between two reads of the process group.
pub(crate) const LAST_GROUP_SCAN: Duration = Duration::from_millis(250);

/// The end sequence of one command.
///
/// The relay starts this sequence at the first trigger of the end. The
/// value holds the deadline of that end. Two times follow from it: the
/// second signal and the next read of the process group.
#[derive(Debug)]
pub(crate) struct EndState {
    /// Whether the end sequence runs.
    pub(crate) running: bool,
    /// When the second signal of the group is due.
    pub(crate) kill_at: Option<tokio::time::Instant>,
    /// When the whole end of the command is due.
    pub(crate) at: Option<tokio::time::Instant>,
    /// When the next read of the process group is due.
    pub(crate) scan_at: Option<tokio::time::Instant>,
    /// The wait before the next read of the process group.
    scan_step: Duration,
}

impl EndState {
    /// Build the sequence of a command that runs.
    pub(crate) fn new() -> Self {
        Self {
            running: false,
            kill_at: None,
            at: None,
            scan_at: None,
            scan_step: FIRST_GROUP_SCAN,
        }
    }

    /// Start the end of one process group.
    ///
    /// The first signal asks the group to end. The deadline comes from
    /// the registry of the Service, so every step keeps one bound. The
    /// second signal follows one last step before that deadline.
    ///
    /// A sequence that runs keeps its first deadline.
    pub(crate) fn begin(&mut self, pgid: i32, deadline: tokio::time::Instant) {
        if self.running {
            return;
        }
        self.running = true;
        let _ = signal_group(pgid, libc::SIGTERM);
        self.kill_at = Some(deadline.checked_sub(END_LAST_STEP).unwrap_or(deadline));
        self.at = Some(deadline);
    }

    /// Send the second signal to the process group.
    ///
    /// The call runs at the last step. It sends nothing when no second
    /// signal is due.
    pub(crate) fn kill(&mut self, pgid: i32) {
        if self.kill_at.take().is_some() {
            let _ = signal_group(pgid, libc::SIGKILL);
        }
    }

    /// Read the process group again after the first short wait.
    pub(crate) fn first_scan(&mut self) {
        self.scan_step = FIRST_GROUP_SCAN;
        self.scan_again();
    }

    /// Read the process group again after the next wait.
    ///
    /// Each wait is longer than the one before it, to
    /// [`LAST_GROUP_SCAN`]. A long end therefore reads the process
    /// table of the operating system a bounded number of times.
    pub(crate) fn scan_again(&mut self) {
        self.scan_at = Some(tokio::time::Instant::now() + self.scan_step);
        self.scan_step = (self.scan_step * 2).min(LAST_GROUP_SCAN);
    }
}

/// Send one signal to a process group.
///
/// The call reports the failure of the operating system. A group that
/// is already gone reports an error, and the caller ignores it.
pub fn signal_group(pgid: i32, signal: i32) -> io::Result<()> {
    if pgid <= 1 {
        // The call would reach every process of the session, or the
        // process that starts the system. No command of this crate
        // leads such a group.
        return Err(io::Error::from(io::ErrorKind::InvalidInput));
    }
    // SAFETY: `kill` takes two numbers and touches no memory of this
    // process. A negative first argument names the process group.
    let answer = unsafe { libc::kill(-pgid, signal) };
    if answer == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Report whether a process group still holds a process.
///
/// The probe signal reaches no process. It reports the state of the
/// group only.
///
/// A leader that ended and waits for its owner still holds its group.
/// The answer is therefore true until the owner reads that end. A
/// caller that must know about the other members of the group reads
/// the pipes of the command instead.
pub fn group_lives(pgid: i32) -> bool {
    signal_group(pgid, 0).is_ok()
}

/// What one read of the process table found about a group.
///
/// The owner of a command must never end a group that still holds a
/// member. A read that fails therefore counts as a member, not as an
/// empty group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupScan {
    /// The read found a live member besides the leader.
    Member,
    /// The read found no member, and every step of it was certain.
    NoMember,
    /// One step of the read failed, so a member can live.
    Unknown,
}

impl GroupScan {
    /// Whether a member of the group can live.
    ///
    /// An uncertain read counts as a member. The owner then runs the
    /// end sequence of the command, which keeps its own deadline.
    fn may_live(self) -> bool {
        !matches!(self, GroupScan::NoMember)
    }
}

/// Report whether one process group holds a live member.
///
/// The leader of the group is the shell of the command. The owner
/// leaves that shell unreaped while it ends the group, so the process
/// table still holds it. The call therefore drops the leader from its
/// answer.
///
/// A process that ended and waits for its parent is no member. It runs
/// nothing, and it holds nothing of the command.
///
/// The owner calls this once at the exit of the shell, with the age
/// zero. It calls it again at a short interval while the end of the
/// command runs, with [`GROUP_SCAN_AGE`]. A command whose group is
/// empty therefore ends with no wait.
pub(crate) async fn group_member_lives(pgid: i32, leader: u32, max_age: Duration) -> bool {
    scan_group(pgid, leader, max_age).await.may_live()
}

/// Answer one group from a read of the process table.
///
/// The answer can come from the read of another command. That read
/// must cover this group and hold the age `max_age`. Commands that
/// end at the same time therefore share one read.
///
/// Every other call runs a read of its own. The read blocks, so it
/// runs as blocking work of the runtime. [`GROUP_SCAN_LIMIT`] bounds
/// the reads that run at one time.
///
/// [`GROUP_SCAN_BOUND`] bounds the whole wait: the place of the read
/// and the read itself. The caller of a slow read gets "unknown" at
/// that bound. The end sequence of a command keeps its schedule.
async fn scan_group(pgid: i32, leader: u32, max_age: Duration) -> GroupScan {
    if let Some(answer) = last_reading(pgid, leader, max_age) {
        return answer;
    }
    let deadline = tokio::time::Instant::now() + GROUP_SCAN_BOUND;
    match tokio::time::timeout_at(deadline, read_group(pgid, leader, max_age)).await {
        Ok(answer) => answer,
        // The read holds the table of the operating system. The owner
        // of the command must not end a group that it did not read.
        Err(_) => GroupScan::Unknown,
    }
}

/// Read the process table for one group.
///
/// The call takes one of the places of the read and runs the read as
/// blocking work. The place moves into that work. A caller that
/// leaves at its bound therefore gives no place back early. The limit
/// of the reads that run at one time holds.
///
/// The work writes its reading into the shared value. A read whose
/// caller left therefore still answers the next caller.
async fn read_group(pgid: i32, leader: u32, max_age: Duration) -> GroupScan {
    let Ok(permit) = SCAN_PERMITS.acquire().await else {
        // No permit stands. The owner of the command must not end a
        // group that it did not read.
        return GroupScan::Unknown;
    };
    // Another command can finish its read while this one waits here.
    if let Some(answer) = last_reading(pgid, leader, max_age) {
        return answer;
    }
    let taken = tokio::time::Instant::now();
    let Ok(answer) = tokio::task::spawn_blocking(move || {
        #[cfg(test)]
        let _count = ScanCount::enter();
        let reading = read_table(taken, pgid);
        let answer = reading.answer(pgid, leader);
        *LAST_READING.lock().unwrap_or_else(PoisonError::into_inner) = Some(reading);
        // The count of a test leaves before the place goes back. A read
        // that takes the place then never meets this count.
        #[cfg(test)]
        drop(_count);
        // The place of this read goes back here. It goes back at
        // the end of the work, not at the end of the caller.
        drop(permit);
        answer
    })
    .await
    else {
        // The runtime dropped the read. The group of this command
        // stays open.
        return GroupScan::Unknown;
    };
    answer
}

/// The answer of the last read of the process table for one group.
///
/// The answer is nothing when no read stands. It is nothing when the
/// read is older than `max_age`, and when it covers another group.
fn last_reading(pgid: i32, leader: u32, max_age: Duration) -> Option<GroupScan> {
    let reading = LAST_READING.lock().unwrap_or_else(PoisonError::into_inner);
    let reading = reading.as_ref()?;
    reading
        .answers(pgid, max_age)
        .then(|| reading.answer(pgid, leader))
}

/// One read of the process table of the operating system.
struct GroupReading {
    /// When the read started.
    taken: tokio::time::Instant,
    /// The one group that this read covers.
    ///
    /// A read of the whole table covers every group. The value is
    /// then nothing.
    only_group: Option<i32>,
    /// The live processes of each covered group.
    members: std::collections::HashMap<i32, Vec<u32>>,
    /// Whether one step of the read failed.
    uncertain: bool,
}

impl GroupReading {
    /// Whether this read answers one group at an age.
    fn answers(&self, pgid: i32, max_age: Duration) -> bool {
        self.only_group.is_none_or(|id| id == pgid) && self.taken.elapsed() <= max_age
    }

    /// The answer of this read for one group.
    ///
    /// The leader of the group is no member. Without a member, one
    /// failed step of the read holds the answer open.
    fn answer(&self, pgid: i32, leader: u32) -> GroupScan {
        let member = self
            .members
            .get(&pgid)
            .is_some_and(|pids| pids.iter().any(|pid| *pid != leader));
        if member {
            GroupScan::Member
        } else if self.uncertain {
            GroupScan::Unknown
        } else {
            GroupScan::NoMember
        }
    }
}

/// Read the process table of this system.
///
/// The read walks the whole table, so it covers every group. The
/// caller runs it as blocking work.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn read_table(taken: tokio::time::Instant, _pgid: i32) -> GroupReading {
    let mut reading = GroupReading {
        taken,
        only_group: None,
        members: std::collections::HashMap::new(),
        uncertain: false,
    };
    let Ok(entries) = std::fs::read_dir(PROCESS_TABLE) else {
        // This system gave no process table. A member of a group can
        // stand behind that failure.
        reading.uncertain = true;
        return reading;
    };
    for entry in entries {
        let Ok(entry) = entry else {
            reading.uncertain = true;
            continue;
        };
        let name = entry.file_name();
        // The table holds files that carry no process number. Such a
        // file names no process.
        let Some(pid) = name.to_str().and_then(|text| text.parse::<u32>().ok()) else {
            continue;
        };
        match table_entry(std::fs::read_to_string(entry.path().join("stat"))) {
            TableEntry::Live(group) => reading.members.entry(group).or_default().push(pid),
            TableEntry::Gone => {}
            TableEntry::Unknown => reading.uncertain = true,
        }
    }
    reading
}

/// What one read of one process of the table found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TableEntry {
    /// The process runs and belongs to this group.
    Live(i32),
    /// The process ended, or the table lost it.
    Gone,
    /// The read failed, so the group of the process stays open.
    Unknown,
}

/// Read the state and the group of one process of the table.
///
/// A read that reports no such process is certain: that process ended
/// between the two steps of the read. Every other failure leaves the
/// state of the process open.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn table_entry(read: io::Result<String>) -> TableEntry {
    match read {
        Ok(line) => member_group(&line),
        Err(error) if vanished(&error) => TableEntry::Gone,
        Err(_) => TableEntry::Unknown,
    }
}

/// Report whether one failure names a process that is gone.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn vanished(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH)
}

/// Read the state and the group of one record of the table.
///
/// The record holds the name of the command in brackets. That name
/// can hold a space and a bracket, so the read starts after the last
/// bracket. The three fields there are the state, the parent, and the
/// process group.
///
/// A process in the state `Z` ended and waits for its parent. Such a
/// process is no member of a running command, so the answer is `Gone`.
///
/// A record that this reader cannot parse holds an open state. The
/// answer is then `Unknown`, because a member of the group can stand
/// behind it.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn member_group(line: &str) -> TableEntry {
    let Some((_, rest)) = line.rsplit_once(')') else {
        return TableEntry::Unknown;
    };
    let mut fields = rest.split_whitespace();
    let Some(state) = fields.next() else {
        return TableEntry::Unknown;
    };
    if state == "Z" {
        return TableEntry::Gone;
    }
    // The parent stands between the state and the process group.
    if fields.next().is_none() {
        return TableEntry::Unknown;
    }
    match fields.next().and_then(|group| group.parse::<i32>().ok()) {
        Some(group) => TableEntry::Live(group),
        None => TableEntry::Unknown,
    }
}

/// Read the process table for the members of one group.
///
/// The process library of this system lists the members of a group.
/// The read therefore covers that one group.
///
/// The call writes the members into a buffer of zeros. It answers with
/// the number of members on this platform, and the manual page names
/// bytes. The read therefore takes the whole buffer and drops every
/// place that stays zero. It grows the buffer while the answer reaches
/// its length under either rule.
///
/// A member that ended and waits for its parent stands in the list.
/// The read of its state drops it, so such a member holds no command.
///
/// The caller runs this read as blocking work.
#[cfg(target_os = "macos")]
fn read_table(taken: tokio::time::Instant, pgid: i32) -> GroupReading {
    /// How many process numbers one read of a group holds.
    const GROUP_ROOM: usize = 256;

    /// The largest list that one read of a group builds.
    const GROUP_LIMIT: usize = 16 * GROUP_ROOM;

    let mut reading = GroupReading {
        taken,
        only_group: Some(pgid),
        members: std::collections::HashMap::new(),
        uncertain: false,
    };
    let mut pids = vec![0 as libc::pid_t; GROUP_ROOM];
    loop {
        // Every place of the buffer starts empty. The call writes the
        // members of the group, and every other place keeps the zero.
        pids.fill(0);
        let room = std::mem::size_of_val(&pids[..]);
        let Ok(bytes) = libc::c_int::try_from(room) else {
            reading.uncertain = true;
            return reading;
        };
        // SAFETY: the buffer is live and holds `bytes` writable bytes.
        // The call writes at most that many bytes of process numbers.
        // It reads no other memory of this process.
        let written = unsafe {
            libc::proc_listpgrppids(pgid, pids.as_mut_ptr().cast::<libc::c_void>(), bytes)
        };
        if written < 0 {
            // The system gave no answer. A member of the group can
            // stand behind that failure.
            reading.uncertain = true;
            return reading;
        }
        if written as usize >= pids.len() && pids.len() < GROUP_LIMIT {
            // The answer reaches the length of the buffer. A larger
            // buffer holds every member of the group.
            pids.resize(pids.len() * 2, 0);
            continue;
        }
        let live = reading.members.entry(pgid).or_default();
        for &pid in pids.iter().filter(|&&pid| pid > 0) {
            match member_state(pid) {
                TableEntry::Live(_) => live.push(pid.unsigned_abs()),
                TableEntry::Gone => {}
                TableEntry::Unknown => reading.uncertain = true,
            }
        }
        return reading;
    }
}

/// Read the state of one member of a group.
///
/// A process that ended and waits for its parent is no member. It runs
/// nothing, and it holds nothing of the command. This system reports
/// no such process for it, so the answer is `Gone`.
///
/// Every other failure leaves the state of the process open. The end
/// sequence of the command then runs one step more.
#[cfg(target_os = "macos")]
fn member_state(pid: libc::pid_t) -> TableEntry {
    // SAFETY: `libc::proc_bsdinfo` holds plain numbers. A zeroed value
    // of that shape is valid, and the call writes the fields that it
    // reports.
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let room = i32::try_from(std::mem::size_of::<libc::proc_bsdinfo>()).unwrap_or(0);
    // SAFETY: `info` is a live local value of the shape that
    // `PROC_PIDTBSDINFO` writes. The call writes at most `room` bytes
    // of it and reads no other memory of this process.
    let written = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            std::ptr::from_mut(&mut info).cast::<libc::c_void>(),
            room,
        )
    };
    if written != room {
        let error = io::Error::last_os_error();
        // The system holds no such process. That process ended, or it
        // waits for its parent. It runs nothing in both cases.
        if error.raw_os_error() == Some(libc::ESRCH) {
            return TableEntry::Gone;
        }
        return TableEntry::Unknown;
    }
    if info.pbi_status == libc::SZOMB {
        return TableEntry::Gone;
    }
    TableEntry::Live(pid)
}

/// Read the process table of this system.
///
/// This system holds no list of the members of a group. The answer is
/// therefore uncertain, and the end sequence of a command runs to its
/// bound.
#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
fn read_table(taken: tokio::time::Instant, pgid: i32) -> GroupReading {
    GroupReading {
        taken,
        only_group: Some(pgid),
        members: std::collections::HashMap::new(),
        uncertain: true,
    }
}

/// End one process group.
///
/// The call sends SIGTERM, waits the grace, and then sends SIGKILL to
/// the group that still lives. The caller drops this future as soon as
/// its child ends. A group that ends inside the grace therefore reads
/// no SIGKILL.
///
/// The process group keeps its number while the caller holds the child.
/// The leader of the group stays a process until the owner reads its
/// end. The SIGKILL of this call therefore reaches no other group.
pub async fn end_group(pgid: i32, grace: Duration) {
    let _ = signal_group(pgid, libc::SIGTERM);
    tokio::time::sleep(grace).await;
    if group_lives(pgid) {
        let _ = signal_group(pgid, libc::SIGKILL);
    }
}

/// The process number that one `waitid` answer reports.
///
/// The answer is zero when no child of the identifier ended.
#[cfg(target_os = "linux")]
fn reported_pid(info: &libc::siginfo_t) -> libc::pid_t {
    // SAFETY: the value holds the child fields after a `waitid` call
    // with `WEXITED`. The read takes one plain number of it.
    unsafe { info.si_pid() }
}

/// The process number that one `waitid` answer reports.
///
/// The answer is zero when no child of the identifier ended.
#[cfg(not(target_os = "linux"))]
fn reported_pid(info: &libc::siginfo_t) -> libc::pid_t {
    info.si_pid
}

/// Report whether the leader of one command ended.
///
/// The call reads the state of the leader and leaves it unreaped. The
/// leader of a group stays a process of that group while it waits for
/// its owner. The operating system therefore holds the process group
/// ID, and a later signal of the owner reaches no other group.
///
/// The answer is true when the leader ended, and true when the
/// operating system holds no such child.
fn leader_ended(pid: u32) -> bool {
    let Ok(id) = libc::pid_t::try_from(pid) else {
        return true;
    };
    loop {
        // SAFETY: `libc::siginfo_t` holds plain numbers. A zeroed value
        // of that shape is valid, and the call writes the fields that
        // it reports. A call that reports nothing leaves the zero.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a live local value of the shape that
        // `waitid` writes. The call touches no other memory of this
        // process. `WNOWAIT` leaves the child for a later reader.
        let answer = unsafe {
            libc::waitid(
                libc::P_PID,
                id as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOWAIT | libc::WNOHANG,
            )
        };
        if answer == -1 {
            let error = io::Error::last_os_error();
            // Another signal reached this process. The call runs again.
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            // No such child stands. The owner holds no process, so
            // nothing waits for a signal.
            return true;
        }
        return reported_pid(&info) != 0;
    }
}

/// Wait until the leader of one command ends.
///
/// The call leaves the leader unreaped, so the operating system holds
/// the process group ID of the command. The caller reaps the leader
/// with [`GroupGuard::reap`] after its last signal to the group.
///
/// The wait reads the state of the leader after each child signal of
/// the operating system. A system that gives no such stream gets a
/// poll.
pub(crate) async fn wait_leader_end(pid: u32) {
    if let Ok(mut children) = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::child())
    {
        loop {
            if leader_ended(pid) {
                return;
            }
            if children.recv().await.is_none() {
                break;
            }
        }
    }
    while !leader_ended(pid) {
        tokio::time::sleep(LEADER_PROBE).await;
    }
}

/// The name of one signal.
///
/// The Controller prints the number and this name. A signal outside
/// this table keeps its number alone.
pub fn signal_name(signal: i32) -> Option<&'static str> {
    let name = match signal {
        libc::SIGHUP => "SIGHUP",
        libc::SIGINT => "SIGINT",
        libc::SIGQUIT => "SIGQUIT",
        libc::SIGILL => "SIGILL",
        libc::SIGTRAP => "SIGTRAP",
        libc::SIGABRT => "SIGABRT",
        libc::SIGBUS => "SIGBUS",
        libc::SIGFPE => "SIGFPE",
        libc::SIGKILL => "SIGKILL",
        libc::SIGUSR1 => "SIGUSR1",
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGUSR2 => "SIGUSR2",
        libc::SIGPIPE => "SIGPIPE",
        libc::SIGALRM => "SIGALRM",
        libc::SIGTERM => "SIGTERM",
        _ => return None,
    };
    Some(name)
}

/// How one command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecEnd {
    /// The command ended on its own with this exit code.
    Code(i32),
    /// A signal with this number ended the command.
    Signal(i32),
}

impl ExecEnd {
    /// Read the end of one child.
    ///
    /// A status without a code and without a signal cannot come from a
    /// POSIX system. Such a status reads as the failure code 1, so the
    /// Controller always gets one status.
    pub fn from_status(status: ExitStatus) -> Self {
        match status.code() {
            Some(code) => ExecEnd::Code(code),
            None => match status.signal() {
                Some(signal) => ExecEnd::Signal(signal),
                None => ExecEnd::Code(1),
            },
        }
    }

    /// The exit code, when the command ended on its own.
    pub fn code(self) -> Option<i32> {
        match self {
            ExecEnd::Code(code) => Some(code),
            ExecEnd::Signal(_) => None,
        }
    }

    /// The signal number, when a signal ended the command.
    pub fn signal(self) -> Option<i32> {
        match self {
            ExecEnd::Code(_) => None,
            ExecEnd::Signal(signal) => Some(signal),
        }
    }
}

/// The send credit of one exec stream, in frame charges.
///
/// The pipe readers take from this window before they read. The window
/// grows again when the peer gives credit back. A window at zero stops
/// every reader. The process then blocks on its pipe, and the Target
/// holds one window of output.
///
/// The window counts the charge of a frame, the unit of the credit of
/// the wire. The reader takes the charge of the message that it builds,
/// and the peer returns that same charge. Both ends of the stream
/// therefore hold one number.
#[derive(Debug)]
pub struct CreditWindow {
    /// The charge that the readers may still take.
    left: Mutex<u32>,
    /// The first size of the window.
    ///
    /// The window never holds more than this number, so the bytes that
    /// the readers hold in flight never pass it.
    ceiling: u32,
    /// The wake-up of the readers that wait for bytes.
    wake: Notify,
}

impl CreditWindow {
    /// Build a window with a start credit.
    ///
    /// The start credit is also the ceiling of the window.
    pub fn new(bytes: u32) -> Self {
        Self {
            left: Mutex::new(bytes),
            ceiling: bytes,
            wake: Notify::new(),
        }
    }

    /// Build an empty window with a ceiling.
    ///
    /// The readers take nothing until the peer grants credit. The
    /// window then never passes the ceiling.
    pub fn empty(ceiling: u32) -> Self {
        Self {
            left: Mutex::new(0),
            ceiling,
            wake: Notify::new(),
        }
    }

    /// The first size of the window.
    pub fn ceiling(&self) -> u32 {
        self.ceiling
    }

    /// Take the lock of the window.
    ///
    /// A poisoned lock means a panic while a call held it. The window
    /// holds one number, so the recovery keeps it usable.
    fn left(&self) -> std::sync::MutexGuard<'_, u32> {
        self.left.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Take at most `most` charge of the window.
    ///
    /// The call waits while the window holds less than `least`. It
    /// returns the charge that it took. The reader gives back the part
    /// that its frame does not cost.
    ///
    /// The smallest frame of a stream costs [`MIN_DATA_CHARGE`], so a
    /// reader asks for that much before it reads. A window whose
    /// ceiling is under that number gives its whole ceiling instead.
    pub async fn take(&self, least: u32, most: u32) -> u32 {
        let least = least.min(self.ceiling).max(1);
        loop {
            // The wake-up registers before the read of the window. A
            // credit that arrives in between therefore reaches this
            // waiter.
            let waiting = self.wake.notified();
            {
                let mut left = self.left();
                if *left >= least {
                    let take = most.min(*left);
                    *left -= take;
                    return take;
                }
            }
            waiting.await;
        }
    }

    /// Give charge to the window.
    ///
    /// The peer sends credit for each frame that it took, in the charge
    /// of that frame. The reader of this end took the same charge for
    /// the same frame. The grant therefore returns what the frame
    /// holds.
    ///
    /// The ceiling bounds the window. The Target also sends a start
    /// message and a last message. The grant of the peer for those two
    /// frames belongs to no reader.
    pub fn give(&self, bytes: u32) {
        {
            let mut left = self.left();
            *left = left.saturating_add(bytes).min(self.ceiling);
        }
        self.wake.notify_waiters();
    }

    /// Give back charge that a reader took and its frame did not cost.
    pub fn give_back(&self, bytes: u32) {
        if bytes == 0 {
            return;
        }
        self.give(bytes);
    }

    /// Open the window to its whole ceiling.
    ///
    /// The stream of the command is gone, so no grant of the peer
    /// follows. The readers then drain the pipes of the command while
    /// the group ends.
    pub(crate) fn open(&self) {
        self.give(self.ceiling);
    }

    /// The charge that the window still holds.
    pub fn left_bytes(&self) -> u32 {
        *self.left()
    }
}

/// One block of output of a command, as one message.
///
/// The reader of a pipe builds the message and pays its charge. The
/// relay sends the body and needs no charge of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputBlock {
    /// The body of one output message, ready for the wire.
    pub body: Vec<u8>,
    /// The credit that the frame of this body takes.
    pub charge: u32,
}

/// Read one pipe of the child and send its blocks.
///
/// The reader takes the credit of a whole frame before every read. It
/// reads no more bytes than that credit carries. It then builds the
/// message and gives back the rest of that credit. A window under the
/// charge of one frame therefore stops the reader, and the process
/// blocks on its pipe.
///
/// The reader ends at the end of the pipe, at a read failure, and when
/// the owner drops the receiver.
pub async fn read_pipe<R>(
    fd: u8,
    mut pipe: R,
    credit: std::sync::Arc<CreditWindow>,
    blocks: tokio::sync::mpsc::Sender<OutputBlock>,
) where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let mut buffer = vec![0u8; MAX_OUTPUT_BYTES];
    loop {
        let reserved = tokio::select! {
            reserved = credit.take(MIN_DATA_CHARGE, FULL_BLOCK_CHARGE) => reserved,
            () = blocks.closed() => return,
        };
        // The message carries the block and its envelope. The read
        // therefore stops under the credit that the reader holds.
        let room = usize::try_from(reserved.saturating_sub(OUTPUT_ENVELOPE as u32))
            .unwrap_or(0)
            .min(MAX_OUTPUT_BYTES);
        if room == 0 {
            // The window of this stream carries no message.
            credit.give_back(reserved);
            return;
        }
        let read = match pipe.read(&mut buffer[..room]).await {
            Ok(read) => read,
            Err(_) => {
                credit.give_back(reserved);
                return;
            }
        };
        if read == 0 {
            credit.give_back(reserved);
            return;
        }
        let body = match crate::wire::encode(&crate::wire::ExecMsg::Output {
            fd,
            data: buffer[..read].to_vec(),
        }) {
            Ok(body) => body,
            Err(_) => {
                credit.give_back(reserved);
                return;
            }
        };
        let charge = data_charge(body.len());
        credit.give_back(reserved.saturating_sub(charge));
        if blocks.send(OutputBlock { body, charge }).await.is_err() {
            credit.give_back(charge);
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A kernel with the range operation needs no sweep.
    ///
    /// The one call of the kernel covers every descriptor. The bound
    /// of the process then decides nothing.
    ///
    /// Falsification: drop the `range_works` branch of `sweep_plan`.
    /// The plan then answers a sweep and the case goes RED.
    #[test]
    fn a_range_operation_needs_no_sweep() {
        let plan = sweep_plan(i32::MAX, true).expect("the plan must stand");
        assert_eq!(plan, None, "the kernel marks the whole range");
    }

    /// A practical bound sweeps.
    ///
    /// The child marks every descriptor of the Service, one at a
    /// time, to this bound.
    #[test]
    fn a_practical_bound_sweeps() {
        let plan = sweep_plan(MAX_SWEEP_BOUND, false).expect("the plan must stand");
        assert_eq!(plan, Some(MAX_SWEEP_BOUND), "the child sweeps the range");
    }

    /// An impractical bound refuses the spawn before the fork.
    ///
    /// A sweep of that size holds the child of the command for
    /// seconds. The Service starts no command instead, and the error
    /// names the bound and the limit.
    ///
    /// Falsification: drop the limit check of `sweep_plan`. The plan
    /// then answers a sweep of two million numbers and the case goes
    /// RED.
    #[test]
    fn an_impractical_bound_refuses_the_spawn() {
        let error = sweep_plan(2_000_000, false).expect_err("the plan must refuse the bound");
        assert!(
            matches!(
                error,
                SpawnError::DescriptorBound {
                    bound: 2_000_000,
                    limit: MAX_SWEEP_BOUND,
                }
            ),
            "the refusal carries the two numbers: {error}"
        );
        let line = error.to_string();
        assert!(
            line.contains("2000000") && line.contains("1048576"),
            "the line names the bound and the limit: {line}"
        );
    }

    /// A process that waits for its parent is no member.
    ///
    /// The list of a group holds every process of it. A process that
    /// ended stands in that list until its parent reads the end. Such
    /// a process runs nothing, so the read of its state drops it.
    ///
    /// A process number without a process leaves the state open. The
    /// end sequence of that command then runs one step more.
    ///
    /// Falsification: drop the `SZOMB` arm of `member_state`
    /// (`src/spawn.rs`). The child of this case then reads as a live
    /// member and the case goes RED at its bound.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_process_that_waits_for_its_parent_is_no_member() {
        /// The bound of the wait for the end of the child.
        const BOUND: Duration = Duration::from_secs(5);

        /// A process number that no process of this host holds.
        const HIGH_NUMBER: libc::pid_t = 99_999;

        let mut child = std::process::Command::new("/usr/bin/true")
            .spawn()
            .expect("the child must start");
        let pid = libc::pid_t::try_from(child.id()).expect("the number must fit");
        assert!(
            matches!(member_state(pid), TableEntry::Live(_)),
            "a process that runs is a member of its group"
        );

        // The child ends and waits for this process. No call reads
        // that end before the assertion below.
        let deadline = std::time::Instant::now() + BOUND;
        let mut state = member_state(pid);
        while state != TableEntry::Gone && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
            state = member_state(pid);
        }
        let ended = state;
        child.wait().expect("the child must be reaped");

        assert_eq!(
            ended,
            TableEntry::Gone,
            "a process that waits for its parent is no member"
        );
        assert_eq!(
            member_state(HIGH_NUMBER),
            TableEntry::Gone,
            "a number without a process is gone"
        );
        assert_eq!(
            member_state(1),
            TableEntry::Unknown,
            "a process of another user leaves the state open"
        );
    }

    /// The reads of the process table hold a bound, and commands
    /// share one read.
    ///
    /// Each read walks the table of the operating system. A burst of
    /// commands that end at the same time therefore meets a bound.
    /// Every command after a read takes the answer of that read.
    ///
    /// Falsification: drop the permit of `scan_group` (`src/spawn.rs`).
    /// Every call then reads the table at one time and the first
    /// assertion goes RED. Drop the age check of
    /// `GroupReading::answers`, and the second assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_reads_of_the_process_table_hold_a_bound() {
        use std::sync::atomic::Ordering;

        /// How many commands of this case end at the same time.
        const COMMANDS: i32 = 8;

        /// The group of the commands that share one read.
        const SHARED_GROUP: i32 = 999_000;

        /// The age of a read that this case accepts.
        const LONG: Duration = Duration::from_secs(30);

        let mut ends = Vec::new();
        for step in 0..COMMANDS {
            // Each command asks for its own group with the age zero,
            // so each one needs a read of its own.
            ends.push(tokio::spawn(async move {
                group_member_lives(SHARED_GROUP + step, 1, Duration::ZERO).await
            }));
        }
        for end in ends {
            end.await.expect("the read must not panic");
        }
        let peak = SCANS_PEAK.load(Ordering::SeqCst);
        assert!(
            peak <= GROUP_SCAN_LIMIT,
            "the reads of the table hold their bound: {peak}"
        );

        // One read of this moment, then the answers of the commands
        // that end with it.
        group_member_lives(SHARED_GROUP, 1, Duration::ZERO).await;
        let after_one = SCANS_TOTAL.load(Ordering::SeqCst);
        for _ in 0..COMMANDS {
            group_member_lives(SHARED_GROUP, 1, LONG).await;
        }
        assert_eq!(
            SCANS_TOTAL.load(Ordering::SeqCst),
            after_one,
            "commands that end together share one read"
        );
    }

    /// A slow read answers "unknown" at the bound of the wait.
    ///
    /// The caller leaves at the bound. The place of the read stays
    /// with the work, so the limit of the reads holds after that. The
    /// late read still writes its answer, so the next caller reads it
    /// without a read of its own.
    ///
    /// Falsification: drop the bound of `scan_group` (`src/spawn.rs`).
    /// The call then waits for the whole read, the answer names the
    /// group, and the first assertion goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_slow_read_answers_unknown_at_the_bound() {
        use std::sync::atomic::Ordering;

        /// The group of this case.
        const SLOW_GROUP: i32 = 999_100;

        /// How long the read of this case holds.
        const HOLD: Duration = Duration::from_millis(500);

        /// The age of a read that the second call accepts.
        const LONG: Duration = Duration::from_secs(30);

        let hold = u64::try_from(HOLD.as_millis()).expect("the hold must fit");
        SCAN_HOLD_MS.store(hold, Ordering::SeqCst);

        let started = tokio::time::Instant::now();
        let answer = scan_group(SLOW_GROUP, 1, Duration::ZERO).await;
        let took = started.elapsed();
        let places_now = SCAN_PERMITS.available_permits();

        assert_eq!(answer, GroupScan::Unknown, "the slow read answers open");
        assert!(
            took < GROUP_SCAN_BOUND * 2,
            "the caller leaves at the bound of the wait: {took:?}"
        );
        assert_eq!(
            places_now,
            GROUP_SCAN_LIMIT - 1,
            "the place of the read stays with the work"
        );

        // The read ends and writes its answer. The next caller takes
        // that answer, so the late read still serves the command.
        tokio::time::sleep(HOLD).await;
        let total = SCANS_TOTAL.load(Ordering::SeqCst);
        let late = scan_group(SLOW_GROUP, 1, LONG).await;
        assert_eq!(
            late,
            GroupScan::NoMember,
            "the late read answers the next caller"
        );
        assert_eq!(
            SCANS_TOTAL.load(Ordering::SeqCst),
            total,
            "the next caller needs no read of its own"
        );
        assert_eq!(
            SCAN_PERMITS.available_permits(),
            GROUP_SCAN_LIMIT,
            "the place goes back at the end of the read"
        );
    }

    /// A member of a process group reads from the process table.
    ///
    /// The name of a command can hold a space and a bracket. The read
    /// therefore starts after the last bracket of the record.
    ///
    /// A record that the reader cannot parse holds an open state. Only
    /// a process that waits for its parent is certainly gone.
    ///
    /// Falsification: split the record at the first bracket in
    /// `member_group`. The name with a bracket then hides the group
    /// and the case goes RED. Answer `Gone` for a record without a
    /// bracket, and the malformed assertion goes RED.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn the_process_table_names_the_group_of_a_member() {
        let plain = "421 (sleep) S 7 99 99 0 -1 4194304";
        assert_eq!(
            member_group(plain),
            TableEntry::Live(99),
            "the record names the group"
        );
        let tricky = "421 (a b) c) S 7 99 99 0 -1 4194304";
        assert_eq!(
            member_group(tricky),
            TableEntry::Live(99),
            "the name holds a bracket and a space"
        );
        let ended = "421 (sleep) Z 7 99 99 0 -1 4194304";
        assert_eq!(
            member_group(ended),
            TableEntry::Gone,
            "a process that waits for its parent is no member"
        );
        for malformed in ["", "421 sleep S 7 99", "421 (sleep) S", "421 (sleep) S 7 x"] {
            assert_eq!(
                member_group(malformed),
                TableEntry::Unknown,
                "a record that the reader cannot parse holds an open state: {malformed:?}"
            );
        }
    }

    /// A read that fails counts as a member of the group.
    ///
    /// The read must never end a group that still holds a process. A
    /// process whose state stays unknown can be such a process. Only a
    /// process that the table lost is certainly gone.
    ///
    /// Falsification: drop the `uncertain` arm of
    /// `GroupReading::answer`. An uncertain read then ends the
    /// command, its member lives on, and the case goes RED.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn an_uncertain_read_counts_as_a_member() {
        let line = "421 (sleep) S 7 99 99 0 -1 4194304".to_string();
        assert_eq!(
            table_entry(Ok(line)),
            TableEntry::Live(99),
            "the line names a live process of the group"
        );
        let refused = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(
            table_entry(Err(refused)),
            TableEntry::Unknown,
            "a refused read leaves the state open"
        );
        let gone = io::Error::from(io::ErrorKind::NotFound);
        assert_eq!(
            table_entry(Err(gone)),
            TableEntry::Gone,
            "the table lost this process, so it is gone"
        );
        let malformed = "421 (sleep".to_string();
        assert_eq!(
            table_entry(Ok(malformed)),
            TableEntry::Unknown,
            "a record without a name leaves the state open"
        );
        let ended = "421 (sleep) Z 7 99 99 0 -1 4194304".to_string();
        assert_eq!(
            table_entry(Ok(ended)),
            TableEntry::Gone,
            "a process that waits for its parent is gone"
        );

        let mut reading = GroupReading {
            taken: tokio::time::Instant::now(),
            only_group: None,
            members: std::collections::HashMap::new(),
            uncertain: true,
        };
        assert_eq!(
            reading.answer(99, 421),
            GroupScan::Unknown,
            "an uncertain read holds the group open"
        );
        assert!(
            reading.answer(99, 421).may_live(),
            "an uncertain read counts as a member"
        );
        reading.uncertain = false;
        assert_eq!(
            reading.answer(99, 421),
            GroupScan::NoMember,
            "a certain read of an empty group ends the command"
        );
        reading.members.insert(99, vec![421]);
        assert_eq!(
            reading.answer(99, 421),
            GroupScan::NoMember,
            "the leader of the group is no member"
        );
        reading.members.insert(99, vec![421, 422]);
        assert_eq!(
            reading.answer(99, 421),
            GroupScan::Member,
            "another process of the group is a member"
        );
    }
}
