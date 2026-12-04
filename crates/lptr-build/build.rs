//! The build script of the build crate: it makes the build text.
//!
//! The text comes from the package version, the commit of the core tree,
//! and the state of the tracked files. The variable `LPTR_BUILD_COMMIT`
//! wins over the git data. A tree with no git data gives the commit word
//! `unknown`, and the build passes.
//!
//! Three triggers run the script again: the `HEAD` file of the tree, the
//! file of the current ref, and the variable. The changed-tree mark is
//! read when the script runs, so a later edit does not change it.

#[path = "build_support/build_text.rs"]
mod build_text;

use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo::rerun-if-env-changed={}", build_text::COMMIT_VAR);
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    let variable =
        std::env::var_os(build_text::COMMIT_VAR).map(|value| value.to_string_lossy().into_owned());
    // The crate lives at `crates/lptr-build` of the core tree.
    let manifest_dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    let tree = manifest_dir.join("..").join("..");
    let git = if variable.is_some() {
        None
    } else {
        git_state(&tree)
    };
    match build_text::build_stamp(&version, variable.as_deref(), git.as_ref()) {
        Ok(stamp) => {
            println!("cargo::rustc-env=LPTR_BUILD_TEXT={}", stamp.text);
            println!("cargo::rustc-env=LPTR_BUILD_SHORT_COMMIT={}", stamp.commit);
            println!("cargo::rustc-env=LPTR_BUILD_DIRTY={}", stamp.dirty);
        }
        Err(message) => {
            println!("cargo::error={message}");
        }
    }
}

/// The git data of the core tree, when the tree has a `.git` entry and
/// `git` answers.
///
/// The call also names the trigger files of the tree. Only the `.git`
/// entry of the core tree counts, so a copy of the tree inside another
/// repository reads no commit of that repository.
fn git_state(tree: &Path) -> Option<build_text::GitState> {
    let git_dir = git_dir(&tree.join(".git"))?;
    watch_head(&git_dir);
    let commit = git_output(tree, &["rev-parse", "HEAD"])?;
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
    )?;
    Some(build_text::GitState {
        commit,
        dirty: !status.is_empty(),
    })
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

/// Name the `HEAD` file and the file of the current ref as triggers.
///
/// A linked worktree keeps its refs in the common folder, which the file
/// `commondir` names. A ref with no file of its own lives in
/// `packed-refs`; that file is then the trigger.
///
/// Each trigger is a file that exists. cargo runs a script again at each
/// build when a trigger file is missing, and each crate that reads the
/// text then compiles again.
fn watch_head(git_dir: &Path) {
    let head = git_dir.join("HEAD");
    let Ok(text) = std::fs::read_to_string(&head) else {
        return;
    };
    println!("cargo::rerun-if-changed={}", head.display());
    let Some(name) = text.trim().strip_prefix("ref:") else {
        // A detached `HEAD` holds the commit itself.
        return;
    };
    let common = match std::fs::read_to_string(git_dir.join("commondir")) {
        Ok(path) => git_dir.join(path.trim()),
        Err(_) => git_dir.to_path_buf(),
    };
    let loose = common.join(name.trim());
    if loose.is_file() {
        println!("cargo::rerun-if-changed={}", loose.display());
    } else {
        let packed = common.join("packed-refs");
        if packed.is_file() {
            println!("cargo::rerun-if-changed={}", packed.display());
        }
    }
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
