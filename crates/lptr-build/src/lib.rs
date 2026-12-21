//! The build text of this build of LoopTier.
//!
//! One text names a build: `<version>+<commit>`, with `.dirty` after a
//! build from a changed tree. `<version>` is the package version of the
//! workspace. `<commit>` is the first nine hex digits of the commit of
//! the core tree, or `unknown` with no git data. The Service, the session
//! holder, and the CLI compare builds by this one text.
//!
//! The build script makes the text. The variable `LPTR_BUILD_COMMIT`
//! names the commit and wins over the git data. A value that is not 9 to
//! 40 hex digits fails the build.

/// The package version of the workspace.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The nine hex digits of the commit of this build, or `unknown`.
pub const COMMIT: &str = env!("LPTR_BUILD_SHORT_COMMIT");

/// True when this build came from a tree where a tracked file differed
/// from the commit.
pub const DIRTY: bool = matches!(env!("LPTR_BUILD_DIRTY").as_bytes(), b"true");

/// The build text of this build: `<version>+<commit>[.dirty]`.
pub const BUILD: &str = env!("LPTR_BUILD_TEXT");

/// The commit word of a build with no git data.
const UNKNOWN_COMMIT: &str = "unknown";

/// The mark of a build from a changed tree.
const DIRTY_MARK: &str = ".dirty";

/// The number of hex digits of the commit in a build text.
const SHORT_COMMIT_LEN: usize = 9;

/// The parts of one build text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildParts<'a> {
    /// The package version.
    pub version: &'a str,
    /// The nine hex digits of the commit. `None` means that the build
    /// had no git data. It also means the bare version of an older build.
    pub commit: Option<&'a str>,
    /// True when the build came from a changed tree.
    pub dirty: bool,
}

/// Split a build text into its parts.
///
/// The text `<version>+<commit>[.dirty]` gives each part. `<commit>` is
/// nine lower-case hex digits, or `unknown` without the mark. A text with
/// no `+` is the bare version of an older build. It gives the version
/// alone. Every other text gives `None`. A version starts
/// with a digit and holds ASCII letters, digits, `.`, and `-` only.
pub fn parse(build: &str) -> Option<BuildParts<'_>> {
    let (version, rest) = match build.split_once('+') {
        Some((version, rest)) => (version, Some(rest)),
        None => (build, None),
    };
    if !is_version(version) {
        return None;
    }
    let Some(rest) = rest else {
        return Some(BuildParts {
            version,
            commit: None,
            dirty: false,
        });
    };
    if rest == UNKNOWN_COMMIT {
        return Some(BuildParts {
            version,
            commit: None,
            dirty: false,
        });
    }
    let (commit, dirty) = match rest.strip_suffix(DIRTY_MARK) {
        Some(commit) => (commit, true),
        None => (rest, false),
    };
    let is_commit = commit.len() == SHORT_COMMIT_LEN
        && commit
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    is_commit.then_some(BuildParts {
        version,
        commit: Some(commit),
        dirty,
    })
}

/// True when `text` is a package version: an ASCII digit first, then
/// ASCII letters, digits, `.`, and `-`.
fn is_version(text: &str) -> bool {
    text.starts_with(|first: char| first.is_ascii_digit())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
}

#[cfg(test)]
#[path = "../build_support/build_text.rs"]
mod build_text;

#[cfg(test)]
#[path = "../build_support/build_script.rs"]
mod build_script;

#[cfg(test)]
mod tests {
    use super::build_text::{BuildStamp, GitState, build_stamp};
    use super::*;
    use lptr_cap_terminal::holder::state::is_build_text;

    /// A commit of 40 hex digits.
    const FULL: &str = "0123456789abcdef0123456789abcdef01234567";

    /// Git data of a tree at commit [`FULL`].
    fn git(dirty: bool) -> GitState {
        GitState {
            commit: FULL.to_string(),
            dirty,
        }
    }

    /// Check one good text against the holder rule, the length bound,
    /// and the parse of this crate.
    fn check_good(stamp: &BuildStamp) {
        assert!(
            is_build_text(&stamp.text),
            "the holder takes the text: {}",
            stamp.text
        );
        assert!(stamp.text.len() <= 64, "the text has 64 bytes or fewer");
        let parts = parse(&stamp.text).expect("the text parses");
        assert_eq!(parts.version, "0.1.0");
        assert_eq!(parts.dirty, stamp.dirty);
    }

    /// A clean tree gives `<version>+<nine hex digits>`.
    ///
    /// Falsification: take ten digits in `short_commit`. The equality
    /// assertion goes RED.
    #[test]
    fn the_text_joins_version_and_commit() {
        let stamp = build_stamp("0.1.0", None, Some(&git(false))).expect("a text");
        assert_eq!(stamp.text, "0.1.0+012345678");
        assert_eq!(stamp.commit, "012345678");
        assert!(!stamp.dirty);
        check_good(&stamp);
        assert_eq!(
            parse(&stamp.text).and_then(|parts| parts.commit),
            Some("012345678")
        );
    }

    /// A changed tree adds the mark `.dirty`.
    ///
    /// Falsification: drop the mark in `build_stamp`. The equality
    /// assertion goes RED.
    #[test]
    fn a_changed_tree_adds_the_mark() {
        let stamp = build_stamp("0.1.0", None, Some(&git(true))).expect("a text");
        assert_eq!(stamp.text, "0.1.0+012345678.dirty");
        assert!(stamp.dirty);
        check_good(&stamp);
    }

    /// No git data and no variable give `<version>+unknown`, and no
    /// error.
    #[test]
    fn no_git_data_reads_unknown() {
        let stamp = build_stamp("0.1.0", None, None).expect("no git data is no error");
        assert_eq!(stamp.text, "0.1.0+unknown");
        assert_eq!(stamp.commit, "unknown");
        check_good(&stamp);
        assert_eq!(parse(&stamp.text).and_then(|parts| parts.commit), None);
    }

    /// The variable names the commit, also with other git data.
    #[test]
    fn the_variable_wins_over_git() {
        let stamp = build_stamp("0.1.0", Some("ABCDEF0123456789"), Some(&git(true)))
            .expect("a good variable");
        assert_eq!(stamp.text, "0.1.0+abcdef012");
        assert!(!stamp.dirty, "the variable wins over the whole git data");
        check_good(&stamp);
        let nine = build_stamp("0.1.0", Some("abcdef012"), None).expect("nine digits");
        assert_eq!(nine.text, "0.1.0+abcdef012");
        let forty = build_stamp("0.1.0", Some(FULL), None).expect("forty digits");
        assert_eq!(forty.text, "0.1.0+012345678");
    }

    /// Each bad value gives an error that names the variable. The bad
    /// values have 8 digits, 41 digits, or a letter that is no hex digit.
    ///
    /// Falsification: let the length check take 8 digits. The first
    /// value then reaches `short_commit`, which panics on eight digits,
    /// and the test goes RED.
    #[test]
    fn a_bad_variable_is_refused() {
        let forty_one = format!("{FULL}0");
        for value in ["01234567", forty_one.as_str(), "0123456789abcdeg"] {
            let error = build_stamp("0.1.0", Some(value), Some(&git(false)))
                .expect_err("a bad value fails the build");
            assert!(
                error.contains("LPTR_BUILD_COMMIT"),
                "the error names the variable: {error}"
            );
        }
        assert!(build_stamp("0.1.0", Some(""), None).is_err());
    }

    /// The refusal of a bad variable is one line, and it holds no byte of
    /// the value.
    ///
    /// Falsification: put the value back into the error text. The line
    /// break of the first value then reaches the error, and the
    /// assertion goes RED.
    #[test]
    fn the_refusal_holds_no_byte_of_the_value() {
        for value in ["0123456789\nabc", "0123456789\u{1b}[2J", "zzzzzzzzzz"] {
            let error = build_stamp("0.1.0", Some(value), None).expect_err("a bad value");
            assert_eq!(
                error, "LPTR_BUILD_COMMIT must hold 9 to 40 hex digits",
                "{value:?}"
            );
        }
    }

    /// A version that makes a text of exactly 64 bytes passes.
    ///
    /// Falsification: let the bound take 63 bytes. This text then fails,
    /// and the assertion goes RED.
    #[test]
    fn a_text_of_64_bytes_passes() {
        let version = "1".repeat(64 - "+unknown".len());
        let stamp = build_stamp(&version, None, None).expect("64 bytes pass");
        assert_eq!(stamp.text.len(), 64);
        assert!(is_build_text(&stamp.text), "the holder takes 64 bytes");
    }

    /// A text of 65 bytes, and a byte outside the holder rule, fail the
    /// build.
    ///
    /// Falsification: let the bound take 65 bytes. The first text then
    /// passes, and the assertion goes RED.
    #[test]
    fn a_text_of_65_bytes_is_refused() {
        let version = "1".repeat(65 - "+unknown".len());
        let error = build_stamp(&version, None, None).expect_err("65 bytes fail");
        assert!(error.contains("longer than 64 bytes"), "{error}");
        assert!(build_stamp("0.1.0_a", None, None).is_err());
    }

    /// The constants of this build agree with each other and with the
    /// holder rule.
    #[test]
    fn the_constants_of_this_build_agree() {
        assert!(is_build_text(BUILD), "{BUILD}");
        let parts = parse(BUILD).expect("the own text parses");
        assert_eq!(parts.version, VERSION);
        assert_eq!(parts.commit.unwrap_or("unknown"), COMMIT);
        assert_eq!(parts.dirty, DIRTY);
    }

    /// The parse takes the three forms and the bare version, and refuses
    /// a bad commit part.
    ///
    /// Falsification: accept any commit part in `parse`. The bad forms
    /// then parse, and the assertion goes RED.
    #[test]
    fn the_parse_refuses_a_bad_commit_part() {
        assert_eq!(
            parse("0.1.0+012345678.dirty"),
            Some(BuildParts {
                version: "0.1.0",
                commit: Some("012345678"),
                dirty: true,
            })
        );
        assert_eq!(
            parse("0.1.0"),
            Some(BuildParts {
                version: "0.1.0",
                commit: None,
                dirty: false,
            })
        );
        for bad in [
            "0.1.0+01234567",
            "0.1.0+0123456789",
            "0.1.0+01234567g",
            "0.1.0+ABCDEF012",
            "0.1.0+unknown.dirty",
            "0.1.0+012345678.dirty.dirty",
            "+012345678",
            "0.1.0+",
            "0.1 0",
            "build-a",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }
}

#[cfg(test)]
mod script_tests {
    use super::build_script::script_lines;
    use std::ffi::OsString;
    use std::path::PathBuf;
    use std::process::Command;

    /// A small git tree in a temporary folder, with one commit on the
    /// branch `trunk`.
    struct GitTree {
        dir: tempfile::TempDir,
    }

    impl GitTree {
        fn new() -> Self {
            let tree = Self {
                dir: tempfile::TempDir::new().expect("a folder"),
            };
            tree.git(&["init", "-q", "-b", "trunk"]);
            std::fs::write(tree.root().join("a.txt"), "one\n").expect("a file");
            tree.git(&["add", "a.txt"]);
            tree.commit("first");
            tree
        }

        /// The folder of the tree, with its links resolved.
        fn root(&self) -> PathBuf {
            std::fs::canonicalize(self.dir.path()).expect("the folder resolves")
        }

        /// The git folder of the tree.
        fn git_dir(&self) -> PathBuf {
            self.root().join(".git")
        }

        /// Run one `git` call in the tree. The call takes no hook and no
        /// signature of the user config. Answer its trimmed stdout.
        fn git(&self, args: &[&str]) -> String {
            self.git_from(args, std::env::vars_os())
        }

        /// Run one `git` call in the tree with a clean git environment.
        ///
        /// The child gets each variable of `inherited` except the
        /// variables whose name starts with `GIT_`. A test can run under a
        /// git hook, and a hook sets `GIT_INDEX_FILE` or `GIT_DIR`. With
        /// these, an `add` would write the index of another tree. The
        /// child reads no global and no system configuration either.
        fn git_from(
            &self,
            args: &[&str],
            inherited: impl IntoIterator<Item = (OsString, OsString)>,
        ) -> String {
            let output = Command::new("git")
                .env_clear()
                .envs(
                    inherited
                        .into_iter()
                        .filter(|(name, _)| !name.as_encoded_bytes().starts_with(b"GIT_")),
                )
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .arg("-C")
                .arg(self.root())
                .args([
                    "-c",
                    "user.name=tester",
                    "-c",
                    "user.email=tester@example.invalid",
                    "-c",
                    "commit.gpgsign=false",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .output()
                .expect("git runs");
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8_lossy(&output.stdout).trim().to_string()
        }

        /// Change a tracked file and commit it.
        fn commit(&self, message: &str) {
            let file = self.root().join("a.txt");
            let text = std::fs::read_to_string(&file).unwrap_or_default();
            std::fs::write(&file, format!("{text}{message}\n")).expect("a change");
            self.git(&["commit", "-q", "-a", "-m", message]);
        }

        /// The first nine digits of the commit of `HEAD`.
        fn head(&self) -> String {
            self.git(&["rev-parse", "HEAD"])[..9].to_string()
        }

        /// The script lines of the tree.
        fn lines(&self, variable: Option<&str>) -> Vec<String> {
            script_lines(&self.root(), "0.1.0", variable)
        }
    }

    /// The value of one crate variable of the script lines.
    fn env_value<'a>(lines: &'a [String], name: &str) -> Option<&'a str> {
        let prefix = format!("cargo::rustc-env={name}=");
        lines.iter().find_map(|line| line.strip_prefix(&prefix))
    }

    /// The trigger paths of the script lines.
    fn triggers(lines: &[String]) -> Vec<PathBuf> {
        lines
            .iter()
            .filter_map(|line| line.strip_prefix("cargo::rerun-if-changed="))
            .map(PathBuf::from)
            .collect()
    }

    /// The warning lines of the script lines.
    fn warnings(lines: &[String]) -> Vec<&String> {
        lines
            .iter()
            .filter(|line| line.starts_with("cargo::warning="))
            .collect()
    }

    /// A `GIT_INDEX_FILE` of the test process does not reach a git call
    /// of the fixture. The `add` writes the index of the fixture tree,
    /// and the other index file stays absent.
    ///
    /// Falsification: let `git_from` keep the `GIT_` variables. The `add`
    /// then writes the other index file, and the first assertion goes RED.
    #[test]
    fn the_fixture_takes_no_git_variable() {
        let tree = GitTree::new();
        let other = tempfile::TempDir::new().expect("a folder");
        let other_index = other.path().join("index");
        std::fs::write(tree.root().join("b.txt"), "two\n").expect("a file");
        let inherited = std::env::vars_os().chain([(
            OsString::from("GIT_INDEX_FILE"),
            other_index.clone().into_os_string(),
        )]);
        tree.git_from(&["add", "b.txt"], inherited);
        assert!(!other_index.exists(), "the other index stays absent");
        assert_eq!(tree.git(&["ls-files", "b.txt"]), "b.txt");
    }

    /// A clean tree gives the commit of `HEAD` and no mark. The triggers
    /// are the variable, the `HEAD` file, and the file of the branch.
    ///
    /// Falsification: let the script read no git data. The text then
    /// reads `unknown`, and the text assertion goes RED.
    #[test]
    fn the_script_reads_the_commit_of_the_tree() {
        let tree = GitTree::new();
        let lines = tree.lines(None);
        let head = tree.head();
        assert_eq!(
            env_value(&lines, "LPTR_BUILD_TEXT"),
            Some(format!("0.1.0+{head}").as_str()),
            "{lines:?}"
        );
        assert_eq!(
            env_value(&lines, "LPTR_BUILD_SHORT_COMMIT"),
            Some(head.as_str())
        );
        assert_eq!(env_value(&lines, "LPTR_BUILD_DIRTY"), Some("false"));
        assert_eq!(lines[0], "cargo::rerun-if-env-changed=LPTR_BUILD_COMMIT");
        assert_eq!(
            triggers(&lines),
            [
                tree.git_dir().join("HEAD"),
                tree.git_dir().join("refs/heads/trunk")
            ]
        );
        assert!(warnings(&lines).is_empty(), "{lines:?}");
    }

    /// A changed tracked file adds the mark. A new file that git does
    /// not track adds none.
    ///
    /// Falsification: let the script set `dirty` to false. The changed
    /// tree then reads clean, and the first assertion goes RED.
    #[test]
    fn the_script_marks_a_changed_tree() {
        let tree = GitTree::new();
        std::fs::write(tree.root().join("new.txt"), "untracked\n").expect("a file");
        assert_eq!(
            env_value(&tree.lines(None), "LPTR_BUILD_DIRTY"),
            Some("false"),
            "an untracked file is no change"
        );
        std::fs::write(tree.root().join("a.txt"), "changed\n").expect("a change");
        let lines = tree.lines(None);
        let head = tree.head();
        assert_eq!(env_value(&lines, "LPTR_BUILD_DIRTY"), Some("true"));
        assert_eq!(
            env_value(&lines, "LPTR_BUILD_TEXT"),
            Some(format!("0.1.0+{head}.dirty").as_str())
        );
    }

    /// The variable wins over a changed tree. The script then reads no
    /// git data and names no trigger file. A bad value gives one error
    /// line and no crate variable.
    ///
    /// Falsification: let the script pass no variable to the build
    /// stamp. The commit of the tree then wins, and the text assertion
    /// goes RED.
    #[test]
    fn the_variable_wins_over_the_tree() {
        let tree = GitTree::new();
        std::fs::write(tree.root().join("a.txt"), "changed\n").expect("a change");
        let lines = tree.lines(Some("ABCDEF0123456789"));
        assert_eq!(
            env_value(&lines, "LPTR_BUILD_TEXT"),
            Some("0.1.0+abcdef012"),
            "{lines:?}"
        );
        assert_eq!(env_value(&lines, "LPTR_BUILD_DIRTY"), Some("false"));
        assert!(triggers(&lines).is_empty(), "{lines:?}");

        let lines = tree.lines(Some("01234567"));
        let errors: Vec<&String> = lines
            .iter()
            .filter(|line| line.starts_with("cargo::error="))
            .collect();
        assert_eq!(
            errors,
            ["cargo::error=LPTR_BUILD_COMMIT must hold 9 to 40 hex digits"]
        );
        assert_eq!(env_value(&lines, "LPTR_BUILD_TEXT"), None);
    }

    /// With the branch in `packed-refs`, the triggers are that file and
    /// the folder of the loose refs. A commit then writes the loose file
    /// of the branch into that folder, so cargo runs the script again.
    /// The next run reads the new commit and watches the loose file.
    ///
    /// Falsification: drop the folder trigger. The trigger list after the
    /// pack then lacks the folder, and that assertion goes RED.
    #[test]
    fn a_commit_on_a_packed_ref_lands_in_a_trigger() {
        let tree = GitTree::new();
        tree.git(&["pack-refs", "--all"]);
        let loose = tree.git_dir().join("refs/heads/trunk");
        assert!(!loose.exists(), "the pack moves the branch");
        let folder = tree.git_dir().join("refs/heads");
        let packed = triggers(&tree.lines(None));
        assert_eq!(
            packed,
            [
                tree.git_dir().join("HEAD"),
                tree.git_dir().join("packed-refs"),
                folder.clone()
            ]
        );

        tree.commit("second");
        assert!(loose.is_file(), "the commit writes a loose file");
        assert!(
            packed.iter().any(|trigger| loose.starts_with(trigger)),
            "a trigger holds the new file: {packed:?}"
        );
        let lines = tree.lines(None);
        let head = tree.head();
        assert_eq!(
            env_value(&lines, "LPTR_BUILD_TEXT"),
            Some(format!("0.1.0+{head}").as_str())
        );
        assert_eq!(
            triggers(&lines),
            [tree.git_dir().join("HEAD"), loose],
            "the next run watches the loose file"
        );
    }

    /// A `.git` entry where git fails gives one warning line and the
    /// commit word `unknown`. A tree with no `.git` entry gives no
    /// warning.
    ///
    /// Falsification: drop the warning line. The first assertion goes
    /// RED.
    #[test]
    fn a_failed_git_call_warns() {
        let dir = tempfile::TempDir::new().expect("a folder");
        std::fs::write(dir.path().join(".git"), "gitdir: /nonexistent/git\n").expect("an entry");
        let lines = script_lines(dir.path(), "0.1.0", None);
        assert_eq!(
            warnings(&lines),
            ["cargo::warning=git gave no commit for the tree; the build text reads unknown"],
            "{lines:?}"
        );
        assert_eq!(env_value(&lines, "LPTR_BUILD_TEXT"), Some("0.1.0+unknown"));

        let bare = tempfile::TempDir::new().expect("a folder");
        let lines = script_lines(bare.path(), "0.1.0", None);
        assert!(warnings(&lines).is_empty(), "{lines:?}");
        assert!(triggers(&lines).is_empty(), "{lines:?}");
        assert_eq!(env_value(&lines, "LPTR_BUILD_TEXT"), Some("0.1.0+unknown"));
    }
}
