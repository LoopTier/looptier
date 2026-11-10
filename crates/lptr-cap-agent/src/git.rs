//! The git calls of an Agent session: the branch step and the current
//! branch.
//!
//! The Service runs the `git` on its own search path, on the Point of the
//! session. [`Git`] holds that search path. Each call runs under
//! [`GIT_BOUND`], with the null device on stdin. A call that passes the
//! bound ends.
//!
//! The branch step of a start with a branch runs five calls in order:
//!
//! 1. `git -C <dir> rev-parse --is-inside-work-tree`: a failure gives
//!    [`GitError::NotAGitTree`].
//! 2. `git -C <dir> status --porcelain --untracked-files=no`: any output
//!    gives [`GitError::TreeDirty`]. An untracked file does not count.
//! 3. `git -C <dir> branch --list --format=%(refname:short)`: a branch
//!    outside the list gives [`GitError::BranchNotFound`] with the list.
//! 4. `git -C <dir> branch --show-current`: the current branch.
//! 5. `git -C <dir> checkout <branch>`, only when the current branch
//!    differs. A failure gives [`GitError::CheckoutFailed`] with the text
//!    of git.
//!
//! The step makes no branch and no worktree. A `git` that the search path
//! does not hold gives [`GitError::Unavailable`] at the first call.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Output, Stdio};
use std::time::Duration;

/// The bound of one git call.
pub const GIT_BOUND: Duration = Duration::from_secs(10);

/// The name of the git program on the search path.
const GIT_PROGRAM: &str = "git";

/// The detail of a call that passed its bound.
const DETAIL_TIMEOUT: &str = "timeout";

/// The separator of the branch names in an error detail.
const BRANCH_SEPARATOR: &str = ", ";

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
    /// A call after the first one failed. The value is the text of git.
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
            GitError::BranchNotFound { .. } => lptr_ipc::ERR_BRANCH_NOT_FOUND,
            GitError::CheckoutFailed(_) => lptr_ipc::ERR_CHECKOUT_FAILED,
        }
    }

    /// The detail of the refusal, as the wire carries it.
    ///
    /// `branch_not_found` gives the branch list, and `checkout_failed`
    /// gives the text of git. The other codes have no detail. A long
    /// detail ends with `…` at a character boundary.
    pub fn detail(&self) -> Option<String> {
        match self {
            GitError::BranchNotFound { branches } => {
                Some(crate::error::cut_detail(branches.join(BRANCH_SEPARATOR)))
            }
            GitError::CheckoutFailed(text) => Some(crate::error::cut_detail(text.clone())),
            GitError::Unavailable | GitError::NotAGitTree | GitError::TreeDirty => None,
        }
    }
}

/// Why one git call gave no output.
#[derive(Debug)]
enum CallError {
    /// The search path holds no `git`.
    Absent,
    /// The call did not start for another cause, or it passed its bound.
    Failed(String),
}

impl CallError {
    /// The refusal of a call after the first one.
    fn into_checkout_failed(self) -> GitError {
        match self {
            CallError::Absent => GitError::Unavailable,
            CallError::Failed(text) => GitError::CheckoutFailed(text),
        }
    }
}

/// The git of one Service: the search path that finds `git`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Git {
    /// The `PATH` of each call. Nothing keeps the `PATH` of this process.
    path_var: Option<OsString>,
}

impl Git {
    /// The git of a search path. Nothing keeps the `PATH` of this
    /// process.
    pub fn new(path_var: Option<OsString>) -> Self {
        Self { path_var }
    }

    /// The current branch of a directory: `git -C <dir> branch
    /// --show-current`.
    ///
    /// The answer is nothing when git is absent or the directory is no git
    /// tree. It is nothing when the call fails or passes its bound. It is
    /// nothing when git names no branch (a detached head). A start never
    /// fails on it.
    pub async fn current_branch(&self, dir: &Path) -> Option<String> {
        let output = self.call(dir, &["branch", "--show-current"]).await.ok()?;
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
    /// A tree on that branch already runs no checkout. A refused step runs
    /// no later call.
    pub async fn check_out(&self, dir: &Path, branch: &str) -> Result<(), GitError> {
        let inside = self
            .call(dir, &["rev-parse", "--is-inside-work-tree"])
            .await
            .map_err(|error| match error {
                CallError::Absent => GitError::Unavailable,
                CallError::Failed(_) => GitError::NotAGitTree,
            })?;
        if !inside.status.success() || stdout_text(&inside) != "true" {
            return Err(GitError::NotAGitTree);
        }

        let status = self
            .call(dir, &["status", "--porcelain", "--untracked-files=no"])
            .await
            .map_err(CallError::into_checkout_failed)?;
        if !status.status.success() {
            return Err(GitError::CheckoutFailed(failure_text(&status)));
        }
        if !stdout_text(&status).is_empty() {
            return Err(GitError::TreeDirty);
        }

        let listed = self
            .call(dir, &["branch", "--list", "--format=%(refname:short)"])
            .await
            .map_err(CallError::into_checkout_failed)?;
        if !listed.status.success() {
            return Err(GitError::CheckoutFailed(failure_text(&listed)));
        }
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
            .call(dir, &["branch", "--show-current"])
            .await
            .map_err(CallError::into_checkout_failed)?;
        if !current.status.success() {
            return Err(GitError::CheckoutFailed(failure_text(&current)));
        }
        if stdout_text(&current) == branch {
            return Ok(());
        }

        let checkout = self
            .call(dir, &["checkout", branch])
            .await
            .map_err(CallError::into_checkout_failed)?;
        if !checkout.status.success() {
            return Err(GitError::CheckoutFailed(failure_text(&checkout)));
        }
        Ok(())
    }

    /// Run `git -C <dir> <args>` under [`GIT_BOUND`].
    ///
    /// The call ends at the bound: the drop of the child kills it.
    async fn call(&self, dir: &Path, args: &[&str]) -> Result<Output, CallError> {
        let mut command = tokio::process::Command::new(GIT_PROGRAM);
        command
            .arg("-C")
            .arg(dir)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // The `PATH` of the command also finds the program.
        if let Some(path_var) = &self.path_var {
            command.env("PATH", path_var);
        }
        let child = command.spawn().map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => CallError::Absent,
            _ => CallError::Failed(error.to_string()),
        })?;
        match tokio::time::timeout(GIT_BOUND, child.wait_with_output()).await {
            Ok(Ok(output)) => Ok(output),
            Ok(Err(error)) => Err(CallError::Failed(error.to_string())),
            Err(_) => Err(CallError::Failed(DETAIL_TIMEOUT.to_string())),
        }
    }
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
    /// `rev-parse` fails when the file `plain` exists. `status` prints the
    /// file `status`. `branch --list` prints `main` and `work`, and
    /// `branch --show-current` prints `main`. `checkout` fails with one
    /// line when the file `refuse` exists.
    const FAKE_GIT: &str = r#"#!/bin/sh
# The search path of the step holds this folder alone.
PATH=/usr/bin:/bin
here='@HERE@'
printf '%s\n' "$*" >> "$here/calls"
shift 2
case "$1" in
  rev-parse)
    if [ -f "$here/plain" ]; then echo 'fatal: not a git repository' >&2; exit 128; fi
    echo true ;;
  status) cat "$here/status" 2>/dev/null ;;
  branch)
    if [ "$2" = --list ]; then printf 'main\nwork\n'; else echo main; fi ;;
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
    fn fake_git(root: &Path) -> (PathBuf, PathBuf) {
        let bin = root.join("fake-bin");
        std::fs::create_dir(&bin).expect("the fake folder");
        write_script(&bin.join("git"), &FAKE_GIT.replace("@HERE@", &quoted(&bin)));
        let calls = bin.join("calls");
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

    /// The real git of the search path of this process.
    fn real_git() -> PathBuf {
        let path_var = std::env::var_os("PATH").expect("the tests need a PATH");
        std::env::split_paths(&path_var)
            .map(|folder| folder.join(GIT_PROGRAM))
            .find(|candidate| candidate.is_file())
            .expect("the tests need git on the PATH")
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

    /// The branch step runs its five calls in order, and a tree on the
    /// branch runs no checkout.
    ///
    /// The fake git reads `main` as the current branch. A step to `work`
    /// runs `rev-parse`, `status --porcelain --untracked-files=no`,
    /// `branch --list`, `branch --show-current`, and `checkout work`, each
    /// with `-C` and the directory. A step to `main` stops after the
    /// fourth call.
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
                format!("{prefix} branch --list --format=%(refname:short)"),
                format!("{prefix} branch --show-current"),
                format!("{prefix} checkout work"),
            ]
        );

        std::fs::remove_file(&calls).expect("the call file goes");
        assert_eq!(git.check_out(&dir, "main").await, Ok(()));
        let seen = calls_of(&calls);
        assert_eq!(seen.len(), 4, "{seen:?}");
        assert_eq!(seen[3], format!("{prefix} branch --show-current"));
    }

    /// Each refusal of the branch step has its code and its detail, and a
    /// refused step runs no checkout.
    ///
    /// A failed `rev-parse` gives `not_a_git_tree`. A `status` line gives
    /// `tree_dirty`. An unknown branch gives `branch_not_found` with the
    /// list `main, work`. A failed checkout gives `checkout_failed` with
    /// the git line. A search path without git gives `git_unavailable`
    /// for the step, and nothing for the current branch.
    ///
    /// Falsification: give `not_a_git_tree` for a program that does not
    /// start. The search path without git then gives the wrong code, and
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

        std::fs::write(bin.join("status"), " M a.txt\n").expect("the status");
        let dirty = git.check_out(&dir, "work").await;
        assert_eq!(dirty, Err(GitError::TreeDirty));
        assert_eq!(GitError::TreeDirty.code(), "tree_dirty");
        assert_eq!(checkouts(), 0, "a dirty tree runs no checkout");
        std::fs::remove_file(bin.join("status")).expect("the status goes");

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
}
