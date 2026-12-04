//! The work of the build script, as one function of the tree path.
//!
//! The build script includes this file and prints each line of
//! [`script_lines`]. The unit tests of the crate include it too. They
//! call the function with a small git tree of their own.
//!
//! The text comes from the package version, the commit of the core tree,
//! and the state of the tracked files. The variable wins over the git
//! data. A tree with no git data gives the commit word `unknown`, and the
//! build passes.
//!
//! Three triggers run the script again: the `HEAD` file of the tree, the
//! file of the current ref, and the variable. The changed-tree mark is
//! read when the script runs, so a later edit does not change it.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::build_text;

/// The output lines of the build script for the core tree at `tree`.
///
/// `version` is the package version. `variable` is the value of
/// [`build_text::COMMIT_VAR`], when it is set. Each line is one
/// instruction to cargo: a trigger, a variable of the crate, a warning,
/// or the one error line of a bad variable.
pub fn script_lines(tree: &Path, version: &str, variable: Option<&str>) -> Vec<String> {
    let mut lines = vec![format!(
        "cargo::rerun-if-env-changed={}",
        build_text::COMMIT_VAR
    )];
    let git = if variable.is_some() {
        None
    } else {
        git_state(tree, &mut lines)
    };
    match build_text::build_stamp(version, variable, git.as_ref()) {
        Ok(stamp) => {
            lines.push(format!("cargo::rustc-env=LPTR_BUILD_TEXT={}", stamp.text));
            lines.push(format!(
                "cargo::rustc-env=LPTR_BUILD_SHORT_COMMIT={}",
                stamp.commit
            ));
            lines.push(format!("cargo::rustc-env=LPTR_BUILD_DIRTY={}", stamp.dirty));
        }
        Err(message) => lines.push(format!("cargo::error={message}")),
    }
    lines
}

/// The git data of the core tree, when the tree has a `.git` entry and
/// `git` answers.
///
/// The call also adds the trigger lines of the tree to `lines`. Only the
/// `.git` entry of the core tree counts. A copy of the tree inside
/// another repository thus reads no commit of that repository. When the
/// tree has a `.git` entry and `git` fails, the call adds one warning
/// line: the build text then reads `unknown`.
fn git_state(tree: &Path, lines: &mut Vec<String>) -> Option<build_text::GitState> {
    let git_dir = git_dir(&tree.join(".git"))?;
    lines.extend(head_triggers(&git_dir));
    let commit = git_output(tree, &["rev-parse", "HEAD"]);
    // `--no-optional-locks` keeps the status call from a write of the
    // index, so a parallel git command meets no lock file.
    let status = git_output(
        tree,
        &[
            "--no-optional-locks",
            "status",
            "--porcelain",
            "--untracked-files=no",
        ],
    );
    match (commit, status) {
        (Some(commit), Some(status)) => Some(build_text::GitState {
            commit,
            dirty: !status.is_empty(),
        }),
        _ => {
            lines.push(
                "cargo::warning=git gave no commit for the tree; the build text reads unknown"
                    .to_string(),
            );
            None
        }
    }
}

/// The git folder of a `.git` entry.
///
/// A folder is the git folder itself. A file holds the line
/// `gitdir: <path>`, as in a submodule or a linked worktree. A relative
/// path names a folder beside the file.
fn git_dir(entry: &Path) -> Option<PathBuf> {
    if entry.is_dir() {
        return Some(entry.to_path_buf());
    }
    let text = std::fs::read_to_string(entry).ok()?;
    let target = text.lines().next()?.strip_prefix("gitdir:")?.trim();
    let target = PathBuf::from(target);
    if target.is_absolute() {
        Some(target)
    } else {
        Some(entry.parent()?.join(target))
    }
}

/// The trigger lines of the `HEAD` file and of the current ref.
///
/// A linked worktree keeps its refs in the common folder, which the file
/// `commondir` names. A ref with no file of its own lives in
/// `packed-refs`. That file is then a trigger. A commit then writes a new
/// file of the ref and leaves `packed-refs` as it is. The nearest folder
/// of the ref that exists is thus a trigger too. cargo reads each file in
/// a trigger folder, so the new file runs the script again.
///
/// Each trigger exists. cargo runs a script again at each build when a
/// trigger is missing. Each crate that reads the text then compiles
/// again.
fn head_triggers(git_dir: &Path) -> Vec<String> {
    let head = git_dir.join("HEAD");
    let Ok(text) = std::fs::read_to_string(&head) else {
        return Vec::new();
    };
    let mut lines = vec![rerun_line(&head)];
    let Some(name) = text.trim().strip_prefix("ref:") else {
        // A detached `HEAD` holds the commit itself.
        return lines;
    };
    let common = match std::fs::read_to_string(git_dir.join("commondir")) {
        Ok(path) => git_dir.join(path.trim()),
        Err(_) => git_dir.to_path_buf(),
    };
    let loose = common.join(name.trim());
    if loose.is_file() {
        lines.push(rerun_line(&loose));
        return lines;
    }
    let packed = common.join("packed-refs");
    if packed.is_file() {
        lines.push(rerun_line(&packed));
    }
    let folder = loose
        .ancestors()
        .skip(1)
        .take_while(|folder| folder.starts_with(&common))
        .find(|folder| folder.is_dir());
    if let Some(folder) = folder {
        lines.push(rerun_line(folder));
    }
    lines
}

/// The trigger line of one path.
fn rerun_line(path: &Path) -> String {
    format!("cargo::rerun-if-changed={}", path.display())
}

/// The trimmed stdout of one `git` call in `tree`, when it passes.
fn git_output(tree: &Path, args: &[&str]) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(tree)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_string())
}
