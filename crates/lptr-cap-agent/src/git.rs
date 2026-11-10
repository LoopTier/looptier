//! The git calls of an Agent session.
//!
//! The Service runs the `git` on its own search path, on the Point of the
//! session. Each call runs under [`GIT_BOUND`], with the null device on
//! stdin. A call that passes the bound ends.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

/// The bound of one git call.
pub const GIT_BOUND: Duration = Duration::from_secs(10);

/// The current branch of a directory: `git -C <dir> branch --show-current`.
///
/// The answer is nothing when git is absent or the directory is no git
/// tree. It is nothing when the call fails or passes its bound. It is
/// nothing when git names no branch (a detached head). A start never
/// fails on it.
pub async fn current_branch(dir: &Path) -> Option<String> {
    let mut command = tokio::process::Command::new("git");
    command
        .arg("-C")
        .arg(dir)
        .args(["branch", "--show-current"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(GIT_BOUND, command.output())
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let branch = String::from_utf8(output.stdout).ok()?;
    let branch = branch.trim();
    (!branch.is_empty()).then(|| branch.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A plain folder has no branch, and a git tree names its branch.
    ///
    /// The folder of the case has no `.git`, so the read gives nothing. A
    /// tree that `git init -b work` made names `work`. A host without git
    /// gives nothing for both, and the case then checks the plain folder
    /// alone.
    ///
    /// Falsification: answer the empty text in place of nothing for a
    /// failed call. The plain folder then gives `Some("")`, and the test
    /// goes RED.
    #[tokio::test]
    async fn the_current_branch_of_a_tree_and_of_a_plain_folder() {
        let dir = tempfile::TempDir::new().expect("a folder");
        // A temporary folder inside a git tree belongs to that tree.
        let inside = std::process::Command::new("git")
            .arg("-C")
            .arg(dir.path())
            .args(["rev-parse", "--is-inside-work-tree"])
            .output()
            .is_ok_and(|output| output.status.success());
        if !inside {
            assert_eq!(current_branch(dir.path()).await, None, "a plain folder");
        }
        let tree = dir.path().join("tree");
        std::fs::create_dir(&tree).expect("the tree folder");
        let made = std::process::Command::new("git")
            .args(["init", "-q", "-b", "work"])
            .current_dir(&tree)
            .status();
        if made.is_ok_and(|status| status.success()) {
            assert_eq!(current_branch(&tree).await.as_deref(), Some("work"));
        }
    }
}
