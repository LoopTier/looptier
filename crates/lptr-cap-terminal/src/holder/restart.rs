//! The restart in place of the holder.
//!
//! Before the exec of a new binary, the holder runs the state check. The
//! check runs `<exe> --data-dir <abs> holder formats` as a child with the
//! bound [`STATE_CHECK_BOUND`]. The child prints one line:
//! `state <min>-<max> holder <min>-<max>` (see
//! [`formats_line`](crate::holder::state::formats_line)). The check passes
//! when the state range holds [`STATE_FORMAT`] and the holder range holds
//! [`RESTART_VERSION`]. A child that fails, prints another line, or passes
//! the bound fails the check with [`ERR_STATE_VERSION`].
//!
//! A binary of an earlier build has no `formats` command. Its parser exits
//! with code 2, so a downgrade fails the check.

use std::path::Path;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::process::Command;

use crate::holder::socket::RESTART_VERSION;
use crate::holder::state::STATE_FORMAT;
use crate::session_msg::ERR_STATE_VERSION;

/// The bound of the state check child.
pub const STATE_CHECK_BOUND: Duration = Duration::from_secs(2);

/// The most bytes of the answer of the state check that the holder reads.
const LINE_LIMIT: u64 = 256;

/// Why the state check of a new binary failed.
#[derive(Debug, thiserror::Error)]
pub enum StateCheckError {
    /// The child did not start.
    #[error("the state check did not start: {0}")]
    Start(#[source] std::io::Error),

    /// The child passed the bound of the check.
    #[error("the state check passed its bound of {} ms", STATE_CHECK_BOUND.as_millis())]
    Bound,

    /// The child failed.
    #[error("the state check ended with {0}")]
    Status(ExitStatus),

    /// The child printed another line.
    #[error("the state check printed another line")]
    Line,

    /// The ranges of the new binary do not hold the format of this image
    /// or the restart version.
    #[error("the new binary reads the state formats {state:?} and the holder range {holder:?}")]
    Ranges {
        /// The state formats of the new binary.
        state: (u32, u32),
        /// The holder protocol range of the new binary.
        holder: (u32, u32),
    },
}

impl StateCheckError {
    /// The error code of the session protocol: always
    /// [`ERR_STATE_VERSION`].
    pub fn code(&self) -> &'static str {
        ERR_STATE_VERSION
    }
}

/// Run the state check of the new binary `exe` for `data_dir`.
///
/// The child gets the null device as its input and its error output. The
/// call reads at most [`LINE_LIMIT`] bytes of its output. At the bound the
/// call drops the child, which ends it with SIGKILL.
pub async fn check_state(exe: &Path, data_dir: &Path) -> Result<(), StateCheckError> {
    let mut child = Command::new(exe)
        .arg("--data-dir")
        .arg(data_dir)
        .args(["holder", "formats"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(StateCheckError::Start)?;
    let stdout = child.stdout.take();
    let run = async {
        let mut line = Vec::new();
        if let Some(stdout) = stdout {
            // A failed read leaves a short line, which the parse refuses.
            let _ = stdout.take(LINE_LIMIT).read_to_end(&mut line).await;
        }
        let status = child.wait().await;
        (status, line)
    };
    let (status, line) = tokio::time::timeout(STATE_CHECK_BOUND, run)
        .await
        .map_err(|_| StateCheckError::Bound)?;
    let status = status.map_err(StateCheckError::Start)?;
    if !status.success() {
        return Err(StateCheckError::Status(status));
    }
    let (state, holder) = parse_formats(&line).ok_or(StateCheckError::Line)?;
    let holds = |(min, max): (u32, u32), value: u32| (min..=max).contains(&value);
    if holds(state, STATE_FORMAT) && holds(holder, RESTART_VERSION) {
        Ok(())
    } else {
        Err(StateCheckError::Ranges { state, holder })
    }
}

/// Read the line `state <min>-<max> holder <min>-<max>` and one line end.
fn parse_formats(line: &[u8]) -> Option<((u32, u32), (u32, u32))> {
    let text = std::str::from_utf8(line).ok()?.strip_suffix('\n')?;
    let mut words = text.split(' ');
    let state = match (words.next(), words.next()) {
        (Some("state"), Some(range)) => parse_range(range)?,
        _ => return None,
    };
    let holder = match (words.next(), words.next()) {
        (Some("holder"), Some(range)) => parse_range(range)?,
        _ => return None,
    };
    words.next().is_none().then_some((state, holder))
}

/// Read `<min>-<max>` with `min <= max`.
fn parse_range(range: &str) -> Option<(u32, u32)> {
    let (min, max) = range.split_once('-')?;
    let min: u32 = min.parse().ok()?;
    let max: u32 = max.parse().ok()?;
    (min <= max).then_some((min, max))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::Instant;

    use crate::holder::state::formats_line;

    /// Write an executable script into `dir`.
    fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("the script must write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("the script must be executable");
        path
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
    }

    /// A binary that prints the line of this build passes. A binary of
    /// another state format, or of a holder range below the restart
    /// version, fails with `state_version`. So does a binary that prints
    /// another line.
    ///
    /// Falsification: let the check ignore the state range. The binary of
    /// format 2 then passes, and that assertion goes RED.
    #[test]
    fn the_state_check_refuses_another_format() {
        let dir = tempfile::tempdir().expect("a folder");
        let same = script(dir.path(), "same", &format!("echo '{}'", formats_line()));
        let other = script(dir.path(), "other", "echo 'state 2-2 holder 1-4'");
        let old_range = script(dir.path(), "old-range", "echo 'state 1-1 holder 1-3'");
        let wide = script(dir.path(), "wide", "echo 'state 1-3 holder 1-9'");
        let noise = script(dir.path(), "noise", "echo 'state 1-1 holder 1-4 extra'");
        let data = dir.path().join("data");
        runtime().block_on(async {
            check_state(&same, &data)
                .await
                .expect("the same build passes");
            check_state(&wide, &data)
                .await
                .expect("a wider range passes");
            let refused = check_state(&other, &data).await.expect_err("format 2");
            assert!(
                matches!(refused, StateCheckError::Ranges { state: (2, 2), .. }),
                "{refused}"
            );
            assert_eq!(refused.code(), ERR_STATE_VERSION);
            let refused = check_state(&old_range, &data).await.expect_err("range 1-3");
            assert!(
                matches!(refused, StateCheckError::Ranges { holder: (1, 3), .. }),
                "{refused}"
            );
            let refused = check_state(&noise, &data).await.expect_err("another line");
            assert!(matches!(refused, StateCheckError::Line), "{refused}");
            assert_eq!(refused.code(), ERR_STATE_VERSION);
        });
    }

    /// An older binary has no `formats` command: its parser exits 2 with
    /// a usage line. It fails the check with `state_version`. A binary
    /// that hangs fails at the bound of 2 s; the test allows 3 s.
    ///
    /// Falsification: let the check pass a bound of 10 s in place of
    /// [`STATE_CHECK_BOUND`]. The sleeping binary then fails only after
    /// 5 s, and the time assertion goes RED.
    #[test]
    fn the_state_check_refuses_an_older_binary() {
        let dir = tempfile::tempdir().expect("a folder");
        let older = script(
            dir.path(),
            "older",
            "echo \"error: unrecognized subcommand 'formats'\" >&2\nexit 2",
        );
        let sleeper = script(dir.path(), "sleeper", "exec sleep 5");
        let data = dir.path().join("data");
        runtime().block_on(async {
            let refused = check_state(&older, &data)
                .await
                .expect_err("an older binary");
            assert!(
                matches!(refused, StateCheckError::Status(status) if status.code() == Some(2)),
                "{refused}"
            );
            assert_eq!(refused.code(), ERR_STATE_VERSION);

            let started = Instant::now();
            let refused = check_state(&sleeper, &data)
                .await
                .expect_err("a binary that hangs");
            let waited = started.elapsed();
            assert!(matches!(refused, StateCheckError::Bound), "{refused}");
            assert_eq!(refused.code(), ERR_STATE_VERSION);
            assert!(waited >= STATE_CHECK_BOUND, "the check waited {waited:?}");
            assert!(
                waited < Duration::from_secs(3),
                "the check waited {waited:?}"
            );

            let missing = check_state(&dir.path().join("missing"), &data)
                .await
                .expect_err("no binary");
            assert!(matches!(missing, StateCheckError::Start(_)), "{missing}");
            assert_eq!(missing.code(), ERR_STATE_VERSION);
        });
    }

    #[test]
    fn the_formats_line_parses() {
        assert_eq!(
            parse_formats(b"state 1-1 holder 1-4\n"),
            Some(((1, 1), (1, 4)))
        );
        assert_eq!(parse_formats(b"state 1-1 holder 1-4"), None);
        assert_eq!(parse_formats(b"state 2-1 holder 1-4\n"), None);
        assert_eq!(parse_formats(b"holder 1-4 state 1-1\n"), None);
        assert_eq!(parse_formats(b"state 1-1  holder 1-4\n"), None);
    }
}
