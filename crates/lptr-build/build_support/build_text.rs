//! The rules of the build text, as pure functions.
//!
//! The build script includes this file. The unit tests of the crate
//! include it too, so the rules have tests of their own.
//!
//! The build text has the form `<version>+<commit>`. `<commit>` is the
//! first nine hex digits of the commit, or `unknown` with no git data. A
//! build from a changed tree adds `.dirty`.

/// The variable that names the commit of a build.
pub const COMMIT_VAR: &str = "LPTR_BUILD_COMMIT";

/// The number of hex digits of the commit in the build text.
pub const SHORT_COMMIT_LEN: usize = 9;

/// The largest number of hex digits that the variable can hold.
pub const FULL_COMMIT_LEN: usize = 40;

/// The commit word of a build with no git data.
pub const UNKNOWN_COMMIT: &str = "unknown";

/// The mark of a build from a changed tree.
pub const DIRTY_MARK: &str = ".dirty";

/// The largest length of a build text, in bytes.
///
/// The session holder takes a build text of this length or less.
pub const MAX_BUILD_BYTES: usize = 64;

/// The git data of a tree at build time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GitState {
    /// The full commit of `HEAD`, as `git rev-parse HEAD` prints it.
    pub commit: String,
    /// True when a tracked file differs from the commit.
    pub dirty: bool,
}

/// The parts of a build text, as the build script gives them to the
/// crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildStamp {
    /// The whole build text.
    pub text: String,
    /// The nine hex digits of the commit, or `unknown`.
    pub commit: String,
    /// True when the build came from a changed tree.
    pub dirty: bool,
}

/// Make the build text from its inputs.
///
/// `variable` is the value of [`COMMIT_VAR`], when it is set. It wins
/// over `git`, and the build then reads no git data. A value that is not
/// 9 to 40 hex digits is an error. The error names the variable, and not
/// the value. With neither
/// input, the commit word is [`UNKNOWN_COMMIT`]. A text that is longer
/// than [`MAX_BUILD_BYTES`], or that holds a byte outside the holder
/// rule, is an error too.
pub fn build_stamp(
    version: &str,
    variable: Option<&str>,
    git: Option<&GitState>,
) -> Result<BuildStamp, String> {
    let (commit, dirty) = match (variable, git) {
        (Some(value), _) => {
            // The line names the variable and not its value. A value
            // can hold a line break or a control byte, and the error is
            // one line.
            if !is_hex_commit(value) {
                return Err(format!(
                    "{COMMIT_VAR} must hold {SHORT_COMMIT_LEN} to {FULL_COMMIT_LEN} hex digits"
                ));
            }
            (short_commit(value), false)
        }
        (None, Some(git)) if is_git_commit(&git.commit) => (short_commit(&git.commit), git.dirty),
        _ => (UNKNOWN_COMMIT.to_string(), false),
    };
    let mark = if dirty { DIRTY_MARK } else { "" };
    let text = format!("{version}+{commit}{mark}");
    if text.len() > MAX_BUILD_BYTES {
        return Err(format!(
            "the build text \"{text}\" is longer than {MAX_BUILD_BYTES} bytes"
        ));
    }
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'+' | b'-'))
    {
        return Err(format!(
            "the build text \"{text}\" holds a byte other than a letter, a digit, '.', '+', or '-'"
        ));
    }
    Ok(BuildStamp {
        text,
        commit,
        dirty,
    })
}

/// True when `value` is 9 to 40 ASCII hex digits.
fn is_hex_commit(value: &str) -> bool {
    (SHORT_COMMIT_LEN..=FULL_COMMIT_LEN).contains(&value.len())
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// True when `value` is a commit that git printed: nine or more ASCII
/// hex digits. A repository of the SHA-256 form prints 64 digits.
fn is_git_commit(value: &str) -> bool {
    value.len() >= SHORT_COMMIT_LEN && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// The first nine digits of a commit, in lower case.
fn short_commit(value: &str) -> String {
    value[..SHORT_COMMIT_LEN].to_ascii_lowercase()
}
