//! The git calls of an Agent session: the branch step and the current
//! branch.
//!
//! The Service runs the `git` on its own search path, on the Point of the
//! session. [`Git`] holds that search path and the bounds of the calls.
//! Each call runs in a process group of its own, with the null device on
//! stdin. It does not get the variables `GIT_DIR`, `GIT_WORK_TREE`, and
//! `GIT_INDEX_FILE` of the Service. Those variables would point git at
//! another tree.
//!
//! The branch step of a start with a branch runs five calls in order:
//!
//! 1. `git -C <dir> rev-parse --is-inside-work-tree`: the answer `false`,
//!    or the git text "not a git repository", gives
//!    [`GitError::NotAGitTree`]. The match of the text ignores the case:
//!    an old git starts it with a capital letter.
//! 2. `git -C <dir> status --porcelain --untracked-files=no`: any output
//!    gives [`GitError::TreeDirty`]. An untracked file does not count.
//! 3. `git -C <dir> for-each-ref --format=%(refname:lstrip=2)
//!    refs/heads/`: a branch outside the list gives
//!    [`GitError::BranchNotFound`] with the list. The list holds branch
//!    names only.
//! 4. `git -C <dir> branch --show-current`: the current branch.
//! 5. `git -C <dir> checkout <branch>`, only when the current branch
//!    differs.
//!
//! A branch name that starts with `-` is refused before the first call.
//! Git would read such a name as an option.
//!
//! The four read calls run under [`GIT_BOUND`] each, and the checkout
//! runs under [`CHECKOUT_BOUND`]. At its bound a call gets SIGTERM on its
//! process group, so git removes its lock file. The group gets SIGKILL
//! after [`STOP_GRACE`]. The refusal is [`GitError::CheckoutFailed`] with
//! the call name and the word `timeout`. A checkout that stopped at its
//! bound can leave the tree between two branches.
//!
//! A call that is dropped before its end gets SIGTERM on its process
//! group too, so git removes its lock file there as well. A stop of the
//! Service drops a call. No SIGKILL follows a drop: nothing waits for the
//! grace then. A process of the call that ignores SIGTERM runs on.
//!
//! Every other failure of a call gives [`GitError::CheckoutFailed`] with
//! the text of git. For the calls 2 to 4 the call name comes first.
//!
//! The step makes no branch and no worktree. No rollback runs after a
//! checkout that passed. A `git` that the search path does not hold gives
//! [`GitError::Unavailable`] at the first call.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Output, Stdio};
use std::time::Duration;

use tokio::io::AsyncReadExt;

use crate::probe::RunningGroup;

/// The bound of one read call of git.
pub const GIT_BOUND: Duration = Duration::from_secs(10);

/// The bound of the checkout call.
pub const CHECKOUT_BOUND: Duration = Duration::from_secs(60);

/// The time between SIGTERM and SIGKILL for a call that passed its bound.
pub const STOP_GRACE: Duration = Duration::from_secs(2);

/// The longest wait for the end of a killed call.
const REAP_BOUND: Duration = Duration::from_secs(1);

/// The name of the git program on the search path.
const GIT_PROGRAM: &str = "git";

/// The word of a call that passed its bound, after the call name.
const DETAIL_TIMEOUT: &str = "timeout";

/// The separator of the branch names in an error detail.
const BRANCH_SEPARATOR: &str = ", ";

/// The first character of an option of git. No branch name starts with
/// it.
const OPTION_PREFIX: char = '-';

/// The text of git for a directory outside every repository, in the C
/// locale, in lower case. The match ignores the case of the git text.
const TEXT_NOT_A_REPOSITORY: &str = "not a git repository";

/// The variables of the Service that no call gets. Each one points git
/// at another repository, tree, or index.
const DROPPED_VARIABLES: [&str; 3] = ["GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"];

/// Why the branch step refused a start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GitError {
    /// The search path holds no `git`.
    #[error("no git is on the search path of the Service")]
    Unavailable,
    /// The directory is no git work tree.
    #[error("the directory is no git work tree")]
    NotAGitTree,
    /// The tree holds changes to tracked files.
    #[error("the tree holds changes to tracked files")]
    TreeDirty,
    /// No local branch has the name.
    #[error("the branch does not exist")]
    BranchNotFound {
        /// The local branches of the tree, in the order of git.
        branches: Vec<String>,
    },
    /// The branch name starts with `-`. No call ran.
    #[error("the branch name starts with '-'")]
    BranchName,
    /// A call failed, or it passed its bound. The value is the text of
    /// git, or the call name and the word `timeout`.
    #[error("git checkout failed: {0}")]
    CheckoutFailed(String),
}

impl GitError {
    /// The stable code of the refusal. The IPC and the wire carry it
    /// unchanged.
    pub fn code(&self) -> &'static str {
        match self {
            GitError::Unavailable => lptr_ipc::ERR_GIT_UNAVAILABLE,
            GitError::NotAGitTree => lptr_ipc::ERR_NOT_A_GIT_TREE,
            GitError::TreeDirty => lptr_ipc::ERR_TREE_DIRTY,
            GitError::BranchNotFound { .. } | GitError::BranchName => {
                lptr_ipc::ERR_BRANCH_NOT_FOUND
            }
            GitError::CheckoutFailed(_) => lptr_ipc::ERR_CHECKOUT_FAILED,
        }
    }

    /// The detail of the refusal, as the wire carries it.
    ///
    /// `branch_not_found` gives the branch list, and `checkout_failed`
    /// gives the text of git. A call that passed its bound gives its name
    /// and the word `timeout`. The other refusals have no detail. A long
    /// detail ends with `…` at a character boundary.
    pub fn detail(&self) -> Option<String> {
        match self {
            GitError::BranchNotFound { branches } => {
                Some(crate::error::cut_detail(branches.join(BRANCH_SEPARATOR)))
            }
            GitError::CheckoutFailed(text) => Some(crate::error::cut_detail(text.clone())),
            GitError::Unavailable
            | GitError::NotAGitTree
            | GitError::TreeDirty
            | GitError::BranchName => None,
        }
    }
}

/// One call of git.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Call {
    /// `rev-parse --is-inside-work-tree`.
    RevParse,
    /// `status --porcelain --untracked-files=no`.
    Status,
    /// `for-each-ref --format=%(refname:lstrip=2) refs/heads/`.
    List,
    /// `branch --show-current`.
    Current,
    /// `checkout <branch>`.
    Checkout,
}

impl Call {
    /// The name of the call in an error detail: its git command.
    fn name(self) -> &'static str {
        match self {
            Call::RevParse => "rev-parse",
            Call::Status => "status",
            Call::List => "for-each-ref",
            Call::Current => "branch",
            Call::Checkout => "checkout",
        }
    }

    /// The detail of this call when it passed its bound.
    fn timeout_detail(self) -> String {
        format!("{}: {DETAIL_TIMEOUT}", self.name())
    }

    /// The refusal of this call when it ran and failed.
    ///
    /// The first call and the checkout give the text of git alone. The
    /// other calls put their name first.
    fn failed(self, text: &str) -> GitError {
        match self {
            Call::RevParse | Call::Checkout => GitError::CheckoutFailed(text.to_string()),
            Call::Status | Call::List | Call::Current => {
                GitError::CheckoutFailed(format!("{}: {text}", self.name()))
            }
        }
    }
}

/// Why one git call gave no output.
#[derive(Debug)]
enum CallError {
    /// The search path holds no `git`.
    Absent,
    /// The call did not start for another cause, or its output did not
    /// read.
    Failed(String),
    /// The call passed its bound.
    Timeout,
}

impl CallError {
    /// The refusal of the branch step for this error of `call`.
    fn refusal(self, call: Call) -> GitError {
        match self {
            CallError::Absent => GitError::Unavailable,
            CallError::Failed(text) => call.failed(&text),
            CallError::Timeout => GitError::CheckoutFailed(call.timeout_detail()),
        }
    }
}

/// The bounds of the git calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The bound of one read call.
    pub read: Duration,
    /// The bound of the checkout call.
    pub checkout: Duration,
    /// The time between SIGTERM and SIGKILL at a bound.
    pub grace: Duration,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            read: GIT_BOUND,
            checkout: CHECKOUT_BOUND,
            grace: STOP_GRACE,
        }
    }
}

/// The git of one Service: the search path that finds `git`, and the
/// bounds of its calls.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Git {
    /// The `PATH` of each call. Nothing keeps the `PATH` of this process.
    path_var: Option<OsString>,
    /// The bounds of the calls.
    bounds: Bounds,
}

impl Git {
    /// The git of a search path, with the bounds of the product. Nothing
    /// keeps the `PATH` of this process.
    pub fn new(path_var: Option<OsString>) -> Self {
        Self {
            path_var,
            bounds: Bounds::default(),
        }
    }

    /// The same git with other bounds. A test sets short bounds.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn with_bounds(mut self, bounds: Bounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// The current branch of a directory: `git -C <dir> branch
    /// --show-current`.
    ///
    /// The answer is nothing when git is absent or the directory is no git
    /// tree. It is nothing when the call fails or passes its bound. It is
    /// nothing when git names no branch (a detached head). A start never
    /// fails on it.
    pub async fn current_branch(&self, dir: &Path) -> Option<String> {
        let output = self
            .call(dir, Call::Current, &["branch", "--show-current"])
            .await
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let branch = String::from_utf8(output.stdout).ok()?;
        let branch = branch.trim();
        (!branch.is_empty()).then(|| branch.to_string())
    }

    /// Check out an existing branch of a clean tree: the five calls of the
    /// branch step, in order.
    ///
    /// A branch name that starts with `-` runs no call. A tree on that
    /// branch already runs no checkout. A refused step runs no later
    /// call.
    pub async fn check_out(&self, dir: &Path, branch: &str) -> Result<(), GitError> {
        if branch.starts_with(OPTION_PREFIX) {
            return Err(GitError::BranchName);
        }

        let inside = self
            .call(dir, Call::RevParse, &["rev-parse", "--is-inside-work-tree"])
            .await
            .map_err(|error| error.refusal(Call::RevParse))?;
        if !inside.status.success() {
            let text = failure_text(&inside);
            if text.to_ascii_lowercase().contains(TEXT_NOT_A_REPOSITORY) {
                return Err(GitError::NotAGitTree);
            }
            return Err(Call::RevParse.failed(&text));
        }
        // Git answers `false` inside a bare repository and inside `.git`.
        if stdout_text(&inside) != "true" {
            return Err(GitError::NotAGitTree);
        }

        let status = self
            .passed(
                dir,
                Call::Status,
                &["status", "--porcelain", "--untracked-files=no"],
            )
            .await?;
        if !stdout_text(&status).is_empty() {
            return Err(GitError::TreeDirty);
        }

        let listed = self
            .passed(
                dir,
                Call::List,
                &[
                    "for-each-ref",
                    "--format=%(refname:lstrip=2)",
                    "refs/heads/",
                ],
            )
            .await?;
        let branches: Vec<String> = String::from_utf8_lossy(&listed.stdout)
            .lines()
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .collect();
        if !branches.iter().any(|name| name == branch) {
            return Err(GitError::BranchNotFound { branches });
        }

        let current = self
            .passed(dir, Call::Current, &["branch", "--show-current"])
            .await?;
        if stdout_text(&current) == branch {
            return Ok(());
        }

        self.passed(dir, Call::Checkout, &["checkout", branch])
            .await?;
        Ok(())
    }

    /// Run one call that must exit with code 0. Another end gives the
    /// refusal of the call.
    async fn passed(&self, dir: &Path, call: Call, args: &[&str]) -> Result<Output, GitError> {
        let output = self
            .call(dir, call, args)
            .await
            .map_err(|error| error.refusal(call))?;
        if !output.status.success() {
            return Err(call.failed(&failure_text(&output)));
        }
        Ok(output)
    }

    /// The command `git -C <dir> <args>` of one call.
    ///
    /// The command starts git in a process group of its own. It drops
    /// the variables of [`DROPPED_VARIABLES`]. The first call reads its
    /// messages in the C locale, so the text of git has one form. The
    /// other calls keep the locale of the Service: a hook can need it.
    ///
    /// A drop of the child sends no SIGKILL to git. The guard of the call
    /// sends SIGTERM to the group, and git then removes its lock file.
    fn command(&self, dir: &Path, call: Call, args: &[&str]) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(GIT_PROGRAM);
        command
            .arg("-C")
            .arg(dir)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        for name in DROPPED_VARIABLES {
            command.env_remove(name);
        }
        if call == Call::RevParse {
            command.env("LC_ALL", "C");
        }
        // The `PATH` of the command also finds the program.
        if let Some(path_var) = &self.path_var {
            command.env("PATH", path_var);
        }
        command
    }

    /// Run `git -C <dir> <args>` under the bound of the call.
    ///
    /// The output ends when every process that holds it ended. At the
    /// bound the process group of the call stops (see [`Git::stop`]). A
    /// call that is dropped before its end sends SIGTERM to that group.
    async fn call(&self, dir: &Path, call: Call, args: &[&str]) -> Result<Output, CallError> {
        let bound = match call {
            Call::Checkout => self.bounds.checkout,
            Call::RevParse | Call::Status | Call::List | Call::Current => self.bounds.read,
        };
        let mut child =
            self.command(dir, call, args)
                .spawn()
                .map_err(|error| match error.kind() {
                    std::io::ErrorKind::NotFound => CallError::Absent,
                    _ => CallError::Failed(error.to_string()),
                })?;
        // The guard comes after the child, so it drops first. The child is
        // then not reaped yet, and its ID still names its group.
        let mut group = RunningGroup::of(&child, libc::SIGTERM);
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let ended = tokio::time::timeout(bound, async {
            let (stdout, stderr) = tokio::join!(read_all(stdout), read_all(stderr));
            (child.wait().await, stdout, stderr)
        })
        .await;
        match ended {
            Ok((status, stdout, stderr)) => {
                group.reaped();
                match status {
                    Ok(status) => Ok(Output {
                        status,
                        stdout,
                        stderr,
                    }),
                    Err(error) => Err(CallError::Failed(error.to_string())),
                }
            }
            Err(_) => {
                self.stop(&mut child, &mut group).await;
                Err(CallError::Timeout)
            }
        }
    }

    /// Stop the process group of a call that passed its bound.
    ///
    /// The group gets SIGTERM first, so git removes its lock file. It
    /// gets SIGKILL after the grace, also when git ended: a child of git
    /// can ignore SIGTERM. Nothing waits for the call between the two
    /// signals. Its process ID thus still names its group at the second
    /// signal. The wait after the second signal can reap the child, so
    /// the guard of the group is cleared before it.
    async fn stop(&self, child: &mut tokio::process::Child, group: &mut RunningGroup) {
        if let Some(id) = group.id() {
            crate::probe::signal_group(id, libc::SIGTERM);
            tokio::time::sleep(self.bounds.grace).await;
            crate::probe::signal_group(id, libc::SIGKILL);
        }
        group.reaped();
        let _ = tokio::time::timeout(REAP_BOUND, child.wait()).await;
    }
}

/// Read one output of a call to its end. A read error ends the read.
async fn read_all<R: tokio::io::AsyncRead + Unpin>(source: Option<R>) -> Vec<u8> {
    let mut bytes = Vec::new();
    if let Some(mut source) = source {
        let _ = source.read_to_end(&mut bytes).await;
    }
    bytes
}

/// The trimmed standard output of a call.
fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// The text of a failed call: its trimmed standard error, else its exit
/// status.
fn failure_text(output: &Output) -> String {
    let text = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if text.is_empty() {
        output.status.to_string()
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// The fixed author of every commit of a test tree.
    const AUTHOR: [&str; 4] = [
        "-c",
        "user.name=LoopTier Test",
        "-c",
        "user.email=test@example.invalid",
    ];

    /// A fake git that records each call and answers from files of its
    /// folder.
    ///
    /// `rev-parse` answers `true`. With the file `plain` it fails with the
    /// text of git for a folder outside a repository. With the file
    /// `plain-old` it fails with that text as an old git writes it. With
    /// the file `owner` it fails with another text, and with the file
    /// `bare` it answers `false`. `status` prints the file `status`, and
    /// it fails with the file `broken`. `for-each-ref` prints `main` and
    /// `work`, and `branch` prints `main`. `checkout` fails with one line
    /// when the file `refuse` exists.
    ///
    /// Each call adds its command and its `LC_ALL` to the file `locales`.
    ///
    /// The file `hang` names one git command. That call starts two
    /// children and waits 20 s. One child ignores SIGTERM. The call
    /// writes the three process IDs to the file `pids`. On SIGTERM it
    /// writes one line to the file `signals` and ends.
    ///
    /// The file `lock` names one git command. That call writes the file
    /// `index.lock`, starts one child, and waits 300 s. It writes the two
    /// process IDs to the file `pids`. On SIGTERM it removes the lock
    /// file, as git does, writes one line to the file `signals`, and
    /// ends.
    const FAKE_GIT: &str = r#"#!/bin/sh
# The search path of the step holds this folder alone.
PATH=/usr/bin:/bin
here='@HERE@'
printf '%s\n' "$*" >> "$here/calls"
shift 2
printf '%s %s\n' "$1" "${LC_ALL-unset}" >> "$here/locales"
if [ -f "$here/hang" ] && [ "$1" = "$(cat "$here/hang")" ]; then
  trap 'echo term >> "$here/signals"; exit 143' TERM
  (trap '' TERM; exec sleep 20) &
  echo $! >> "$here/pids"
  sleep 20 &
  echo $! >> "$here/pids"
  echo $$ >> "$here/pids"
  wait
  exit 0
fi
if [ -f "$here/lock" ] && [ "$1" = "$(cat "$here/lock")" ]; then
  trap 'rm -f "$here/index.lock"; echo term >> "$here/signals"; exit 143' TERM
  : > "$here/index.lock"
  sleep 300 &
  echo $! >> "$here/pids"
  echo $$ >> "$here/pids"
  wait
  exit 0
fi
case "$1" in
  rev-parse)
    if [ -f "$here/plain" ]; then echo 'fatal: not a git repository (or any of the parent directories): .git' >&2; exit 128; fi
    if [ -f "$here/plain-old" ]; then echo 'fatal: Not a git repository (or any of the parent directories): .git' >&2; exit 128; fi
    if [ -f "$here/owner" ]; then echo 'fatal: detected dubious ownership in repository' >&2; exit 128; fi
    if [ -f "$here/bare" ]; then echo false; exit 0; fi
    echo true ;;
  status)
    if [ -f "$here/broken" ]; then echo 'fatal: the index file is corrupt' >&2; exit 128; fi
    cat "$here/status" 2>/dev/null ;;
  for-each-ref) printf 'main\nwork\n' ;;
  branch) echo main ;;
  checkout)
    if [ -f "$here/refuse" ]; then echo 'error: the checkout would overwrite a.txt' >&2; exit 1; fi ;;
esac
exit 0
"#;

    /// A wrapper of the real git that records each call. It runs git
    /// without the global and the system configuration, and with a
    /// ceiling at the temporary root.
    const RECORDING_GIT: &str = r#"#!/bin/sh
printf '%s\n' "$*" >> '@CALLS@'
GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_CEILING_DIRECTORIES='@ROOT@' exec '@GIT@' "$@"
"#;

    /// A text of a test path for a single-quoted shell word.
    fn quoted(path: &Path) -> String {
        let text = path.display().to_string();
        assert!(!text.contains('\''), "the test path holds no quote: {text}");
        text
    }

    /// Write one executable script.
    fn write_script(path: &Path, text: &str) {
        std::fs::write(path, text).expect("the script writes");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
            .expect("the script mode");
    }

    /// The temporary root of a case, with its canonical path.
    fn root() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::TempDir::new().expect("a temporary root");
        let path = dir.path().canonicalize().expect("the root resolves");
        (dir, path)
    }

    /// The folder of a fake git under `root`, and its call file.
    ///
    /// The fake starts once before the case, and its two record files
    /// then go. macOS checks a new script at its first start. That check
    /// can take longer than the short bound of a case.
    fn fake_git(root: &Path) -> (PathBuf, PathBuf) {
        let bin = root.join("fake-bin");
        std::fs::create_dir(&bin).expect("the fake folder");
        let git = bin.join("git");
        write_script(&git, &FAKE_GIT.replace("@HERE@", &quoted(&bin)));
        let warm = std::process::Command::new(&git)
            .args(["-C", "/", "warm"])
            .status()
            .expect("the fake git starts");
        assert!(warm.success(), "the first start of the fake git: {warm}");
        let calls = bin.join("calls");
        std::fs::remove_file(&calls).expect("the call line of the first start goes");
        std::fs::remove_file(bin.join("locales")).expect("the locale line of the first start goes");
        (bin, calls)
    }

    /// The lines of a call file. A file that does not exist gives none.
    fn calls_of(path: &Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// The git of the search path of this process, when it holds one.
    fn found_git() -> Option<PathBuf> {
        let path_var = std::env::var_os("PATH")?;
        std::env::split_paths(&path_var)
            .map(|folder| folder.join(GIT_PROGRAM))
            .find(|candidate| candidate.is_file())
    }

    /// The real git of the search path of this process.
    fn real_git() -> PathBuf {
        found_git().expect("the tests need git on the PATH")
    }

    /// Run the real git in `dir` with the test environment, and answer
    /// its trimmed output. The call must pass.
    fn git(root: &Path, dir: &Path, args: &[&str]) -> String {
        let output = std::process::Command::new(real_git())
            .arg("-C")
            .arg(dir)
            .args(AUTHOR)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .env("GIT_CEILING_DIRECTORIES", root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .expect("git runs");
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout).trim().to_string()
    }

    /// A tree under `root` with the branches `main` and `work`, one commit
    /// on each, and a clean tree on `main`.
    fn tree(root: &Path, name: &str) -> PathBuf {
        let dir = root.join(name);
        std::fs::create_dir(&dir).expect("the tree folder");
        git(root, &dir, &["init", "-q", "-b", "main"]);
        assert_eq!(
            PathBuf::from(git(root, &dir, &["rev-parse", "--show-toplevel"])),
            dir,
            "the tree is its own toplevel"
        );
        std::fs::write(dir.join("a.txt"), "one\n").expect("a.txt");
        git(root, &dir, &["add", "a.txt"]);
        git(root, &dir, &["commit", "-q", "-m", "one"]);
        git(root, &dir, &["checkout", "-q", "-b", "work"]);
        std::fs::write(dir.join("b.txt"), "two\n").expect("b.txt");
        git(root, &dir, &["add", "b.txt"]);
        git(root, &dir, &["commit", "-q", "-m", "two"]);
        git(root, &dir, &["checkout", "-q", "main"]);
        dir
    }

    /// The git of a recording wrapper of the real git, and its call file.
    fn recording_git(root: &Path) -> (Git, PathBuf) {
        let bin = root.join("bin");
        std::fs::create_dir(&bin).expect("the wrapper folder");
        let calls = bin.join("calls");
        let script = RECORDING_GIT
            .replace("@CALLS@", &quoted(&calls))
            .replace("@ROOT@", &quoted(root))
            .replace("@GIT@", &quoted(&real_git()));
        write_script(&bin.join("git"), &script);
        (Git::new(Some(bin.into_os_string())), calls)
    }

    /// The marker of the inner run of the variable case. Its value is the
    /// root folder of the case.
    const INNER_ROOT_VAR: &str = "LPTR_TEST_GIT_VARIABLES_ROOT";

    /// Short bounds of a case with a call that hangs.
    fn short_bounds(read: u64, checkout: u64) -> Bounds {
        Bounds {
            read: Duration::from_millis(read),
            checkout: Duration::from_millis(checkout),
            grace: Duration::from_millis(400),
        }
    }

    /// Whether a process of this ID exists.
    fn alive(pid: &str) -> bool {
        std::process::Command::new("kill")
            .args(["-0", pid])
            .stderr(Stdio::null())
            .status()
            .expect("kill runs")
            .success()
    }

    /// Wait until no process of `pids` exists, at most 5 s.
    fn all_gone(pids: &[String]) -> bool {
        let end = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if pids.iter().all(|pid| !alive(pid)) {
                return true;
            }
            if std::time::Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// The branch step runs its five calls in order, and a tree on the
    /// branch runs no checkout.
    ///
    /// The fake git reads `main` as the current branch. A step to `work`
    /// runs `rev-parse`, `status --porcelain --untracked-files=no`,
    /// `for-each-ref` over `refs/heads/`, `branch --show-current`, and
    /// `checkout work`, each with `-C` and the directory. A step to `main`
    /// stops after the fourth call. The product bounds are 10 s for a read
    /// call and 60 s for the checkout. The two signals are 2 s apart.
    ///
    /// The first call runs in the C locale, so its text has one form. The
    /// other calls keep the `LC_ALL` of this process.
    ///
    /// Falsification: remove the checkout call. The step to `work` then
    /// runs four calls, and the test goes RED.
    #[tokio::test]
    async fn the_five_calls_run_in_order() {
        let (_dir, root) = root();
        let (bin, calls) = fake_git(&root);
        let git = Git::new(Some(bin.into_os_string()));
        let dir = root.join("tree");
        let prefix = format!("-C {}", dir.display());

        assert_eq!(git.check_out(&dir, "work").await, Ok(()));
        assert_eq!(
            calls_of(&calls),
            vec![
                format!("{prefix} rev-parse --is-inside-work-tree"),
                format!("{prefix} status --porcelain --untracked-files=no"),
                format!("{prefix} for-each-ref --format=%(refname:lstrip=2) refs/heads/"),
                format!("{prefix} branch --show-current"),
                format!("{prefix} checkout work"),
            ]
        );

        let own = std::env::var("LC_ALL").unwrap_or_else(|_| "unset".to_string());
        assert_eq!(
            calls_of(&calls.with_file_name("locales")),
            vec![
                "rev-parse C".to_string(),
                format!("status {own}"),
                format!("for-each-ref {own}"),
                format!("branch {own}"),
                format!("checkout {own}"),
            ]
        );

        std::fs::remove_file(&calls).expect("the call file goes");
        assert_eq!(git.check_out(&dir, "main").await, Ok(()));
        let seen = calls_of(&calls);
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert_eq!(seen[3], format!("{prefix} branch --show-current"));

        assert_eq!(
            Bounds::default(),
            Bounds {
                read: Duration::from_secs(10),
                checkout: Duration::from_secs(60),
                grace: Duration::from_secs(2),
            }
        );
    }

    /// Each refusal of the branch step has its code and its detail, and a
    /// refused step runs no checkout.
    ///
    /// The git text "not a git repository" gives `not_a_git_tree`, and so
    /// does the answer `false`. Another failure of the first call gives
    /// `checkout_failed` with the git text. A `status` line gives
    /// `tree_dirty`. A failed `status` gives `checkout_failed` with the
    /// call name and the git text. An unknown branch gives
    /// `branch_not_found` with the list `main, work`. A failed checkout
    /// gives `checkout_failed` with the git line. A search path without
    /// git gives `git_unavailable` for the step, and nothing for the
    /// current branch.
    ///
    /// Falsification: give `not_a_git_tree` for every failure of the first
    /// call. The case of the other git text then gives the wrong code, and
    /// the test goes RED.
    #[tokio::test]
    async fn each_refusal_has_its_code_and_detail() {
        let (_dir, root) = root();
        let (bin, calls) = fake_git(&root);
        let git = Git::new(Some(bin.clone().into_os_string()));
        let dir = root.join("tree");
        let checkouts = || {
            calls_of(&calls)
                .iter()
                .filter(|call| call.contains(" checkout "))
                .count()
        };

        std::fs::write(bin.join("plain"), "").expect("the plain mark");
        let plain = git.check_out(&dir, "work").await;
        assert_eq!(plain, Err(GitError::NotAGitTree));
        assert_eq!(GitError::NotAGitTree.code(), "not_a_git_tree");
        assert_eq!(
            calls_of(&calls).len(),
            1,
            "the step stops at the first call"
        );
        std::fs::remove_file(bin.join("plain")).expect("the mark goes");

        std::fs::write(bin.join("bare"), "").expect("the bare mark");
        assert_eq!(
            git.check_out(&dir, "work").await,
            Err(GitError::NotAGitTree),
            "the answer false is no work tree"
        );
        std::fs::remove_file(bin.join("bare")).expect("the mark goes");

        std::fs::write(bin.join("owner"), "").expect("the owner mark");
        let owner = git
            .check_out(&dir, "work")
            .await
            .expect_err("the first call fails");
        assert_eq!(owner.code(), "checkout_failed");
        assert_eq!(
            owner.detail().as_deref(),
            Some("fatal: detected dubious ownership in repository")
        );
        std::fs::remove_file(bin.join("owner")).expect("the mark goes");

        std::fs::write(bin.join("status"), " M a.txt\n").expect("the status");
        let dirty = git.check_out(&dir, "work").await;
        assert_eq!(dirty, Err(GitError::TreeDirty));
        assert_eq!(GitError::TreeDirty.code(), "tree_dirty");
        assert_eq!(checkouts(), 0, "a dirty tree runs no checkout");
        std::fs::remove_file(bin.join("status")).expect("the status goes");

        std::fs::write(bin.join("broken"), "").expect("the broken mark");
        let broken = git
            .check_out(&dir, "work")
            .await
            .expect_err("the status call fails");
        assert_eq!(broken.code(), "checkout_failed");
        assert_eq!(
            broken.detail().as_deref(),
            Some("status: fatal: the index file is corrupt")
        );
        assert_eq!(checkouts(), 0, "a failed status runs no checkout");
        std::fs::remove_file(bin.join("broken")).expect("the mark goes");

        let unknown = git
            .check_out(&dir, "nope")
            .await
            .expect_err("nope is no branch");
        assert_eq!(unknown.code(), "branch_not_found");
        assert_eq!(unknown.detail().as_deref(), Some("main, work"));
        assert_eq!(checkouts(), 0, "an unknown branch runs no checkout");

        std::fs::write(bin.join("refuse"), "").expect("the refuse mark");
        let refused = git
            .check_out(&dir, "work")
            .await
            .expect_err("the checkout fails");
        assert_eq!(refused.code(), "checkout_failed");
        assert_eq!(
            refused.detail().as_deref(),
            Some("error: the checkout would overwrite a.txt")
        );

        let empty = root.join("empty-bin");
        std::fs::create_dir(&empty).expect("the empty folder");
        let absent = Git::new(Some(empty.into_os_string()));
        assert_eq!(
            absent.check_out(&dir, "work").await,
            Err(GitError::Unavailable)
        );
        assert_eq!(GitError::Unavailable.code(), "git_unavailable");
        assert_eq!(GitError::Unavailable.detail(), None);
        assert_eq!(absent.current_branch(&dir).await, None);
    }

    /// The text of an old git for a folder outside a repository gives
    /// `not_a_git_tree` too.
    ///
    /// A git before 2.17 starts the text with a capital letter: "Not a
    /// git repository". The first call of the fake git fails with that
    /// text. The step gives `not_a_git_tree` and runs no later call.
    ///
    /// Falsification: match the text with its case. The step then gives
    /// `checkout_failed` with the git text, and the test goes RED.
    #[tokio::test]
    async fn the_text_of_an_old_git_is_no_git_tree() {
        let (_dir, root) = root();
        let (bin, calls) = fake_git(&root);
        let git = Git::new(Some(bin.clone().into_os_string()));
        std::fs::write(bin.join("plain-old"), "").expect("the mark of the old text");
        assert_eq!(
            git.check_out(&root.join("tree"), "work").await,
            Err(GitError::NotAGitTree)
        );
        assert_eq!(
            calls_of(&calls).len(),
            1,
            "the step stops at the first call"
        );
    }

    /// A branch name that starts with `-` is refused before any call.
    ///
    /// The names are an option of the checkout and a single `-`. Each
    /// gives `branch_not_found` with no detail, and the fake git records
    /// no call. On a real tree the head and the index stay as they were.
    ///
    /// Falsification: drop the check of the first character. The fake git
    /// then records the calls, and the test goes RED.
    #[tokio::test]
    async fn a_branch_name_like_an_option_runs_no_call() {
        let (_dir, root) = root();
        let (bin, calls) = fake_git(&root);
        let fake = Git::new(Some(bin.into_os_string()));
        for name in ["--orphan=evil", "--detach", "-"] {
            let refused = fake
                .check_out(&root.join("tree"), name)
                .await
                .expect_err("the name is refused");
            assert_eq!(refused, GitError::BranchName, "{name}");
            assert_eq!(refused.code(), "branch_not_found");
            assert_eq!(refused.detail(), None);
        }
        assert!(calls_of(&calls).is_empty(), "{:?}", calls_of(&calls));

        let dir = tree(&root, "real");
        let (git_step, real_calls) = recording_git(&root);
        let head = git(&root, &dir, &["rev-parse", "HEAD"]);
        assert_eq!(
            git_step.check_out(&dir, "--orphan=evil").await,
            Err(GitError::BranchName)
        );
        assert!(calls_of(&real_calls).is_empty());
        assert_eq!(git(&root, &dir, &["branch", "--show-current"]), "main");
        assert_eq!(git(&root, &dir, &["rev-parse", "HEAD"]), head);
    }

    /// A call that passes its bound stops with its whole process group.
    ///
    /// The first call of the fake git hangs. It starts two children, and
    /// one of them ignores SIGTERM. The read bound is 300 ms. The step
    /// gives `checkout_failed` with `rev-parse: timeout`, not
    /// `not_a_git_tree`. The fake git got SIGTERM first: it wrote its
    /// line. After the step no process of the call is left, so the group
    /// got SIGKILL too. The step ran no later call.
    ///
    /// Falsification: wait 360 times the bound in `call`. The step then
    /// ends with the fake git after 20 s, and the test goes RED.
    #[tokio::test]
    async fn a_hung_first_call_stops_with_its_children() {
        let (_dir, root) = root();
        let (bin, calls) = fake_git(&root);
        std::fs::write(bin.join("hang"), "rev-parse").expect("the hang mark");
        let git =
            Git::new(Some(bin.clone().into_os_string())).with_bounds(short_bounds(300, 20_000));

        let started = std::time::Instant::now();
        let hung = git
            .check_out(&root.join("tree"), "work")
            .await
            .expect_err("the call hangs");
        let elapsed = started.elapsed();
        assert_eq!(hung.code(), "checkout_failed");
        assert_eq!(hung.detail().as_deref(), Some("rev-parse: timeout"));
        assert!(elapsed >= Duration::from_millis(700), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
        assert_eq!(calls_of(&calls).len(), 1, "no later call ran");
        assert_eq!(
            calls_of(&bin.join("signals")),
            vec!["term".to_string()],
            "git got SIGTERM before SIGKILL"
        );
        let pids = calls_of(&bin.join("pids"));
        assert_eq!(pids.len(), 3, "{pids:?}");
        assert!(all_gone(&pids), "a process of the call is left: {pids:?}");

        assert_eq!(
            git.current_branch(&root.join("tree")).await.as_deref(),
            Some("main"),
            "the next call runs"
        );
    }

    /// The checkout runs under its own bound, and its timeout names the
    /// checkout.
    ///
    /// The checkout of the fake git hangs. The read bound is 200 ms and
    /// the checkout bound is 1500 ms. The four read calls pass. The step
    /// ends after the checkout bound with `checkout: timeout`. That detail
    /// is the one that selects the line of a tree between two branches.
    /// No process of the call is left.
    ///
    /// Falsification: run the checkout under the read bound. The step
    /// then ends before 1500 ms, and the test goes RED.
    #[tokio::test]
    async fn a_hung_checkout_stops_at_the_checkout_bound() {
        let (_dir, root) = root();
        let (bin, calls) = fake_git(&root);
        std::fs::write(bin.join("hang"), "checkout").expect("the hang mark");
        let git =
            Git::new(Some(bin.clone().into_os_string())).with_bounds(short_bounds(200, 1_500));

        let started = std::time::Instant::now();
        let hung = git
            .check_out(&root.join("tree"), "work")
            .await
            .expect_err("the checkout hangs");
        let elapsed = started.elapsed();
        assert_eq!(hung.code(), "checkout_failed");
        assert_eq!(
            hung.detail().as_deref(),
            Some(lptr_ipc::DETAIL_CHECKOUT_TIMEOUT)
        );
        assert_eq!(lptr_ipc::DETAIL_CHECKOUT_TIMEOUT, "checkout: timeout");
        assert!(elapsed >= Duration::from_millis(1_500), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(8), "{elapsed:?}");
        assert_eq!(calls_of(&calls).len(), 5, "{:?}", calls_of(&calls));
        assert_eq!(calls_of(&bin.join("signals")), vec!["term".to_string()]);
        let pids = calls_of(&bin.join("pids"));
        assert_eq!(pids.len(), 3, "{pids:?}");
        assert!(all_gone(&pids), "a process of the call is left: {pids:?}");
    }

    /// A call that is dropped before its end stops its process group
    /// with SIGTERM, and no lock file stays.
    ///
    /// The checkout of the fake git writes a lock file, starts a child,
    /// and waits 300 s. The step runs as a task with the bounds of the
    /// product. The case stops that task after the checkout started, as
    /// a stop of the Service does. The fake git then got SIGTERM: it
    /// wrote its line and removed its lock file. No process of the call
    /// is left. The child got the signal of the group too, and the
    /// runtime reaped the fake git.
    ///
    /// Falsification: drop the guard of the process group in `call`. The
    /// fake git and its child then run on, and the test goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_call_stops_its_process_group() {
        let (_dir, root) = root();
        let (bin, calls) = fake_git(&root);
        std::fs::write(bin.join("lock"), "checkout").expect("the lock mark");
        let git = Git::new(Some(bin.clone().into_os_string()));
        let dir = root.join("tree");
        let task = tokio::spawn(async move { git.check_out(&dir, "work").await });

        let lock = bin.join("index.lock");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let pids = loop {
            let pids = calls_of(&bin.join("pids"));
            if pids.len() == 2 {
                break pids;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the checkout starts: {:?}",
                calls_of(&calls)
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert!(lock.exists(), "the checkout holds its lock file");
        assert!(pids.iter().all(|pid| alive(pid)), "{pids:?}");

        task.abort();
        assert!(task.await.is_err(), "the task is stopped");
        // The runtime reaps the dropped child, so the wait is an async one.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut gone = false;
        while !gone && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
            gone = pids.iter().all(|pid| !alive(pid));
        }
        let signals = calls_of(&bin.join("signals"));
        let locked = lock.exists();
        // A process that is left gets SIGKILL here, so the case leaves none.
        for pid in pids.iter().filter(|pid| alive(pid)) {
            let _ = std::process::Command::new("kill")
                .args(["-KILL", pid])
                .status();
        }
        assert!(gone, "a process of the call is left: {pids:?}");
        assert_eq!(signals, vec!["term".to_string()], "git got SIGTERM");
        assert!(!locked, "the lock file stays");
    }

    /// A smudge filter of the real git that waits. It writes its process
    /// group to the file `group`, starts a child, and waits 300 s. It then
    /// copies its input.
    const SLOW_FILTER: &str = r#"#!/bin/sh
# The search path of the step holds the wrapper folder alone.
PATH=/usr/bin:/bin
here='@HERE@'
ps -o pgid= -p $$ | tr -d ' ' > "$here/group"
sleep 300 &
wait
cat
"#;

    /// The processes of one process group, as `pgrep` lists them.
    fn group_members(group: &str) -> Vec<String> {
        let output = std::process::Command::new("pgrep")
            .args(["-g", group])
            .output()
            .expect("pgrep runs");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// A dropped checkout of the real git leaves no lock file, no
    /// process, and a clean tree.
    ///
    /// The tree has a smudge filter for `b.txt`, a file of the branch
    /// `work` alone. The filter waits 300 s with a child process. The
    /// step to `work` runs as a task with the bounds of the product. The
    /// checkout takes `index.lock` and starts the filter. The case then
    /// stops the task, as a stop of the Service does. The process group
    /// of the call then holds no process: git, the filter, and its child
    /// are gone. Git removed `index.lock`. `git status` prints nothing,
    /// and the tree still reads `main` with no `b.txt`.
    ///
    /// A host without `git` fails the case, as it fails its sibling
    /// cases.
    ///
    /// Falsification: let the git command kill its child at the drop.
    /// Git then gets SIGKILL with the SIGTERM of its group, `index.lock`
    /// stays, and the test goes RED.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_dropped_checkout_of_the_real_git_leaves_a_clean_tree() {
        // A host without git stops here. A return would read as a pass.
        real_git();
        let (_dir, root) = root();
        let dir = tree(&root, "tree");
        let (git_step, calls) = recording_git(&root);
        let here = root.join("filter");
        std::fs::create_dir(&here).expect("the filter folder");
        let filter = here.join("slow");
        write_script(&filter, &SLOW_FILTER.replace("@HERE@", &quoted(&here)));
        git(
            &root,
            &dir,
            &["config", "filter.slow.smudge", &quoted(&filter)],
        );
        std::fs::write(dir.join(".git/info/attributes"), "b.txt filter=slow\n")
            .expect("the attributes");
        assert_eq!(git(&root, &dir, &["status", "--porcelain"]), "");

        let step_dir = dir.clone();
        let task = tokio::spawn(async move { git_step.check_out(&step_dir, "work").await });
        let lock = dir.join(".git/index.lock");
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let group = loop {
            let text = std::fs::read_to_string(here.join("group")).unwrap_or_default();
            if let Some(group) = text.lines().next().filter(|group| !group.is_empty()) {
                break group.to_string();
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the filter starts: {:?}",
                calls_of(&calls)
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        // The filter starts its child a moment after it wrote its group.
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while group_members(&group).len() < 3 {
            assert!(
                std::time::Instant::now() < deadline,
                "git, the filter, and its child run: {:?}",
                group_members(&group)
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(lock.exists(), "the checkout holds index.lock");

        task.abort();
        assert!(task.await.is_err(), "the task is stopped");
        // The runtime reaps the dropped child, so the wait is an async one.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut left = group_members(&group);
        while !left.is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
            left = group_members(&group);
        }
        let locked = lock.exists();
        // A process that is left gets SIGKILL here, so the case leaves none.
        for pid in &left {
            let _ = std::process::Command::new("kill")
                .args(["-KILL", pid])
                .status();
        }
        assert!(left.is_empty(), "the group holds {left:?}");
        assert!(!locked, "index.lock stays");
        assert_eq!(
            git(&root, &dir, &["status", "--porcelain"]),
            "",
            "the tree is clean"
        );
        assert_eq!(git(&root, &dir, &["branch", "--show-current"]), "main");
        assert!(!dir.join("b.txt").exists(), "no file of the branch is out");
    }

    /// The branch step on a real tree checks the branch out, and an
    /// untracked file does not block it.
    ///
    /// The tree has the branches `main` and `work` and a clean `main`. An
    /// untracked file stays in the folder. After the step the tree reads
    /// `work`, and the current branch read names `work`.
    ///
    /// Falsification: drop `--untracked-files=no` from the status call.
    /// The untracked file then reads as a change, and the test goes RED.
    #[tokio::test]
    async fn a_real_tree_checks_the_branch_out() {
        let (_dir, root) = root();
        let dir = tree(&root, "tree");
        let (git_step, calls) = recording_git(&root);
        std::fs::write(dir.join("new.txt"), "untracked\n").expect("new.txt");

        assert_eq!(git_step.check_out(&dir, "work").await, Ok(()));
        assert_eq!(git(&root, &dir, &["branch", "--show-current"]), "work");
        assert!(dir.join("b.txt").exists(), "the work commit is out");
        assert!(dir.join("new.txt").exists(), "the untracked file stays");
        assert_eq!(calls_of(&calls).len(), 5, "{:?}", calls_of(&calls));
        assert_eq!(git_step.current_branch(&dir).await.as_deref(), Some("work"));
    }

    /// The branch step on a real tree refuses a tracked change, an
    /// unknown branch, and a plain folder.
    ///
    /// The change and the branch stay as they were. The unknown branch
    /// lists `main, work`. The plain folder has no `.git`, and its current
    /// branch read gives nothing.
    ///
    /// Falsification: drop the status call. The tracked change then
    /// reaches the checkout, and the test goes RED.
    #[tokio::test]
    async fn a_real_tree_refuses_a_change_an_unknown_branch_and_a_plain_folder() {
        let (_dir, root) = root();
        let dir = tree(&root, "tree");
        let (git_step, calls) = recording_git(&root);

        std::fs::write(dir.join("a.txt"), "changed\n").expect("a.txt");
        let before = git(&root, &dir, &["status", "--porcelain"]);
        assert_eq!(
            git_step.check_out(&dir, "work").await,
            Err(GitError::TreeDirty)
        );
        assert_eq!(git(&root, &dir, &["status", "--porcelain"]), before);
        assert_eq!(git(&root, &dir, &["branch", "--show-current"]), "main");
        assert!(
            !calls_of(&calls)
                .iter()
                .any(|call| call.contains(" checkout ")),
            "no checkout ran"
        );
        git(&root, &dir, &["checkout", "-q", "--", "a.txt"]);

        let unknown = git_step
            .check_out(&dir, "nope")
            .await
            .expect_err("nope is no branch");
        assert_eq!(
            unknown,
            GitError::BranchNotFound {
                branches: vec!["main".to_string(), "work".to_string()]
            }
        );
        assert_eq!(git(&root, &dir, &["branch", "--show-current"]), "main");

        let plain = root.join("plain");
        std::fs::create_dir(&plain).expect("the plain folder");
        assert_eq!(
            git_step.check_out(&plain, "main").await,
            Err(GitError::NotAGitTree)
        );
        assert_eq!(git_step.current_branch(&plain).await, None);
        assert_eq!(git_step.current_branch(&dir).await.as_deref(), Some("main"));
    }

    /// A tag beside a branch of the same name changes nothing.
    ///
    /// The tree has the branch `work` and a tag `work` on another commit.
    /// The branch list holds `main` and `work` alone, so an unknown branch
    /// lists those two names. The step to `work` passes. The head is then
    /// the branch `work`, not a detached head.
    ///
    /// Falsification: list the branches with `%(refname:short)`. The list
    /// then names `heads/work`, the step refuses `work`, and the test goes
    /// RED.
    #[tokio::test]
    async fn a_tag_of_the_same_name_changes_nothing() {
        let (_dir, root) = root();
        let dir = tree(&root, "tree");
        let (git_step, _calls) = recording_git(&root);
        git(&root, &dir, &["tag", "work", "main"]);
        git(&root, &dir, &["tag", "v1", "main"]);

        let unknown = git_step
            .check_out(&dir, "nope")
            .await
            .expect_err("nope is no branch");
        assert_eq!(unknown.detail().as_deref(), Some("main, work"));
        assert_eq!(
            git_step.check_out(&dir, "v1").await,
            Err(GitError::BranchNotFound {
                branches: vec!["main".to_string(), "work".to_string()]
            }),
            "a tag is no branch"
        );

        assert_eq!(git_step.check_out(&dir, "work").await, Ok(()));
        assert_eq!(
            git(&root, &dir, &["symbolic-ref", "HEAD"]),
            "refs/heads/work"
        );
        assert!(
            dir.join("b.txt").exists(),
            "the commit of the branch is out"
        );
    }

    /// A bare repository is no work tree, and a detached head names no
    /// branch.
    ///
    /// The first call of git answers `false` in a bare repository. The
    /// step gives `not_a_git_tree` and runs one call. On a detached head
    /// the current branch read gives nothing, not an empty name. The step
    /// to `work` from the detached head runs the checkout.
    ///
    /// Falsification: take every answer of the first call with exit code
    /// 0. The bare repository then reaches the status call, and the test
    /// goes RED.
    #[tokio::test]
    async fn a_bare_repository_and_a_detached_head() {
        let (_dir, root) = root();
        let (git_step, calls) = recording_git(&root);
        let bare = root.join("bare.git");
        std::fs::create_dir(&bare).expect("the bare folder");
        git(&root, &bare, &["init", "-q", "--bare", "-b", "main"]);
        assert_eq!(
            git_step.check_out(&bare, "main").await,
            Err(GitError::NotAGitTree)
        );
        assert_eq!(calls_of(&calls).len(), 1, "{:?}", calls_of(&calls));

        let dir = tree(&root, "tree");
        git(&root, &dir, &["checkout", "-q", "--detach"]);
        assert_eq!(git(&root, &dir, &["branch", "--show-current"]), "");
        assert_eq!(git_step.current_branch(&dir).await, None);
        assert_eq!(git_step.check_out(&dir, "work").await, Ok(()));
        assert_eq!(git(&root, &dir, &["branch", "--show-current"]), "work");
    }

    /// The calls do not get the git variables of the Service.
    ///
    /// The case runs this test again in a process of its own. That
    /// process holds `GIT_DIR`, `GIT_WORK_TREE`, and `GIT_INDEX_FILE` of
    /// the tree `other`. Its branch step names the tree `repo`. After it
    /// `repo` reads `work`, and `other` still reads `main` with no file of
    /// `work`. The status of `other` is empty: the step did not write its
    /// index.
    ///
    /// Falsification: keep the variables in `command`. The step then
    /// switches `other`, and the test goes RED.
    #[tokio::test]
    async fn the_calls_drop_the_git_variables_of_the_service() {
        let Some(inner_root) = std::env::var_os(INNER_ROOT_VAR) else {
            let (_dir, root) = root();
            let other = tree(&root, "other");
            let repo = tree(&root, "repo");
            let status = std::process::Command::new(
                std::env::current_exe().expect("the path of the test binary"),
            )
            .args([
                "--exact",
                "git::tests::the_calls_drop_the_git_variables_of_the_service",
                "--nocapture",
            ])
            .env(INNER_ROOT_VAR, &root)
            .env("GIT_DIR", other.join(".git"))
            .env("GIT_WORK_TREE", &other)
            .env("GIT_INDEX_FILE", other.join(".git/index"))
            .status()
            .expect("the test binary runs again");
            assert!(status.success(), "the inner run failed");
            assert_eq!(git(&root, &repo, &["branch", "--show-current"]), "work");
            assert!(repo.join("b.txt").exists(), "the work commit is out");
            assert_eq!(git(&root, &other, &["branch", "--show-current"]), "main");
            assert!(!other.join("b.txt").exists(), "the other tree is unchanged");
            assert_eq!(
                git(&root, &other, &["status", "--porcelain"]),
                "",
                "the index of the other tree is unchanged"
            );
            return;
        };
        // The inner run: this process holds the three variables.
        let root = PathBuf::from(inner_root);
        for name in DROPPED_VARIABLES {
            assert!(std::env::var_os(name).is_some(), "{name} is set");
        }
        let repo = root.join("repo");
        let (git_step, _calls) = recording_git(&root);
        assert_eq!(git_step.check_out(&repo, "work").await, Ok(()));
        assert_eq!(
            git_step.current_branch(&repo).await.as_deref(),
            Some("work")
        );
    }
}
