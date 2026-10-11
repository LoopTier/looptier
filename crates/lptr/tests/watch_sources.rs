//! Command-line tests of the `--watch` flag on the state commands.
//!
//! Nine state commands take `--watch`. Every other command refuses the
//! flag with the usage error of clap and exit code 2.

mod common;

use common::lptr_cmd;
use common::services::{Fixture, Guard};
use lptr::i18n::Catalog;
use lptr_daemon::network::NetworkType;
use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// The bound of a snapshot line or an end.
const START_BOUND: Duration = Duration::from_secs(30);

/// The name of a network profile with no running stack.
const DOWN: &str = "et-down";

/// The nine commands that take `--watch`.
const WATCH_ROWS: [&[&str]; 9] = [
    &["status"],
    &["point", "paths"],
    &["process", "list"],
    &["terminal", "list"],
    &["control", "list"],
    &["grant", "list"],
    &["grant", "requests"],
    &["network", "local"],
    &["network", "peers"],
];

/// The three commands that gain `--json`.
const NEW_JSON_ROWS: [&[&str]; 3] = [
    &["grant", "requests"],
    &["network", "local"],
    &["network", "peers"],
];

/// Commands outside the nine, each with `--watch`.
const REFUSED_ROWS: [&[&str]; 5] = [
    &["file", "ls", "a3f9:~", "--watch"],
    &["clipboard", "get", "--watch", "--watch"],
    &["network", "list", "--watch"],
    &["point", "self", "--watch"],
    &["service", "status", "--watch"],
];

/// Run `lptr <row> --help`, require exit 0, and return the stdout.
fn help_of(data_dir: &std::path::Path, row: &[&str]) -> String {
    let output = lptr_cmd(data_dir)
        .args(row)
        .arg("--help")
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("the help must run");
    assert_eq!(output.status.code(), Some(0), "{row:?}: the help exits 0");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// Whether the help holds the option line of one flag.
fn has_option_line(text: &str, flag: &str) -> bool {
    text.lines().any(|line| line.trim_start().starts_with(flag))
}

/// A command outside the nine refuses `--watch` with the usage error and
/// exit code 2. The help of the nine shows `--watch`, and the help of the
/// three new JSON rows shows `--json`.
///
/// Falsification: give the `watch` field of `NetworkAction::Local` in
/// `main.rs` the long name `follow`. The help assertion of `network
/// local` goes RED.
#[test]
fn refused_outside_the_nine() {
    let tmp = TempDir::new().expect("a data directory");
    for row in REFUSED_ROWS {
        let output = lptr_cmd(tmp.path())
            .args(row)
            .timeout(std::time::Duration::from_secs(10))
            .output()
            .expect("the command must run");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{row:?}: exit 2: {stderr}");
        assert!(
            stderr.contains("--watch"),
            "{row:?}: the usage error names the flag: {stderr}"
        );
        assert!(output.stdout.is_empty(), "{row:?}: no output");
    }
    let duplicate = lptr_cmd(tmp.path())
        .args(["clipboard", "get", "--watch", "--watch"])
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .expect("the command must run");
    let stderr = String::from_utf8_lossy(&duplicate.stderr);
    assert!(
        stderr.contains("cannot be used multiple times"),
        "the second run names the duplicate flag: {stderr}"
    );

    for row in WATCH_ROWS {
        let text = help_of(tmp.path(), row);
        assert!(
            has_option_line(&text, "--watch"),
            "{row:?}: the help shows --watch: {text}"
        );
    }
    for row in NEW_JSON_ROWS {
        let text = help_of(tmp.path(), row);
        assert!(
            has_option_line(&text, "--json"),
            "{row:?}: the help shows --json: {text}"
        );
    }
}

/// One `lptr` child with a piped output and a reader of its first line.
///
/// The drop kills and reaps the child, so no watch outlives its case.
struct FirstLine {
    /// The child, until the case reaps it.
    child: Option<Child>,
    /// The lines of the output.
    lines: mpsc::Receiver<String>,
}

impl FirstLine {
    /// Start `lptr <args>` against one data directory.
    fn spawn(data_dir: &std::path::Path, args: &[&str]) -> Self {
        let mut child = Command::new(assert_cmd::cargo::cargo_bin("lptr"))
            .env("LPTR_DATA_DIR", data_dir)
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("the command must start");
        let stdout = child.stdout.take().expect("a piped output");
        let (sender, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { return };
                if sender.send(line).is_err() {
                    return;
                }
            }
        });
        Self {
            child: Some(child),
            lines,
        }
    }

    /// Read the first line inside the bound.
    fn first(&mut self, row: &[&str]) -> String {
        match self.lines.recv_timeout(START_BOUND) {
            Ok(line) => line,
            Err(_) => {
                let stderr = self.end().1;
                panic!("{row:?}: a first line inside {START_BOUND:?}; stderr {stderr}")
            }
        }
    }

    /// Wait for the end inside the bound, or kill the child. Return the
    /// exit code and the error output.
    fn end(&mut self) -> (Option<i32>, String) {
        let Some(mut child) = self.child.take() else {
            return (None, String::new());
        };
        let deadline = Instant::now() + START_BOUND;
        let code = loop {
            if let Ok(Some(status)) = child.try_wait() {
                break status.code();
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        (code, stderr)
    }
}

impl Drop for FirstLine {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The keys of one JSON object, sorted, without `event`.
fn keys_of(value: &serde_json::Value) -> Vec<String> {
    let mut keys: Vec<String> = value
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default();
    keys.retain(|key| key != "event");
    keys.sort();
    keys
}

/// Each of the nine watches opens against a Service. Eight print the
/// snapshot first, with the keys of the one-shot `--json` object.
/// `terminal list --watch` stops with the usage error and the catalog
/// text. Its view of the holder mirror is not built yet. It opens no
/// watch on the Service.
///
/// Falsification: let `terminal list --watch` run the watch runner in
/// `main.rs`. The Service answers `unknown_command`, and the refusal
/// assertion goes RED.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_watch_opens_against_a_service() {
    let fixture = Fixture::start(1).await;
    let controller = &fixture.controllers[0];
    controller
        .daemon()
        .network_registry()
        .lock()
        .expect("the registry lock")
        .add(
            "et-down-id".to_string(),
            NetworkType::Easytier,
            DOWN.to_string(),
            None,
        )
        .expect("the profile must be added");
    let prefix = fixture.target_prefix();
    let rows: [Vec<&str>; 8] = [
        vec!["status"],
        vec!["point", "paths", &prefix],
        vec!["process", "list"],
        vec!["control", "list"],
        vec!["grant", "list"],
        vec!["grant", "requests"],
        vec!["network", "local"],
        vec!["network", "peers", DOWN],
    ];
    for row in &rows {
        let mut one_shot = Fixture::command(controller.dir(), "C");
        one_shot.args(row).arg("--json");
        let output = common::services::wait_for_output(Guard::new(
            one_shot.spawn().expect("the lptr binary must start"),
        ))
        .await;
        assert_eq!(output.code, 0, "{row:?} --json: {}", output.stderr);
        let one_shot: serde_json::Value =
            serde_json::from_str(&output.stdout_text()).expect("one JSON object");

        let mut args = row.clone();
        args.extend(["--watch", "--json"]);
        let mut watch = FirstLine::spawn(controller.dir(), &args);
        let first = watch.first(row);
        let snapshot: serde_json::Value = serde_json::from_str(&first).expect("one JSON line");
        assert_eq!(snapshot["event"], "snapshot", "{row:?}: {first}");
        assert_eq!(
            keys_of(&snapshot),
            keys_of(&one_shot),
            "{row:?}: the snapshot keys equal the one-shot keys"
        );
    }

    // The eight watches end with their killed clients.
    let deadline = Instant::now() + START_BOUND;
    while controller.daemon().changes().open_watches() != 0 {
        assert!(
            Instant::now() < deadline,
            "the Service releases the watches"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let refusal = Catalog::english().get("error-terminal-list-watch-later");
    for args in [
        &["terminal", "list", "--watch"][..],
        &["terminal", "list", "--watch", "--json"][..],
    ] {
        let mut watch = FirstLine::spawn(controller.dir(), args);
        let (code, stderr) = watch.end();
        assert_eq!(code, Some(2), "{args:?}: the usage error: {stderr}");
        assert!(
            stderr.contains(&refusal),
            "{args:?}: the catalog text: {stderr}"
        );
        assert!(
            watch
                .lines
                .recv_timeout(Duration::from_millis(100))
                .is_err(),
            "{args:?}: no output line"
        );
    }
    assert_eq!(
        controller.daemon().changes().open_watches(),
        0,
        "the refusal opens no watch on the Service"
    );
}
