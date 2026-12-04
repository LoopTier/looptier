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
    /// value then passes, and the assertion goes RED.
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

    /// A text over 64 bytes and a byte outside the holder rule fail the
    /// build.
    #[test]
    fn a_text_outside_the_holder_rule_is_refused() {
        let long = "1".repeat(64);
        assert!(build_stamp(&long, None, None).is_err());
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
