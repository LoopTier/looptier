//! CLI tests of the log sink of `service run`: every line on stderr
//! through one `tracing` subscriber, the `<N>` priority prefix on the
//! journal stream, the three level sources, and the unknown key value.
//!
//! Each case starts a real Service through the harness with blocked
//! discovery and reads its two streams after the stop.

mod common;

use common::ServiceProcess;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// The lines of one captured stream.
fn lines(bytes: &[u8]) -> Vec<String> {
    String::from_utf8_lossy(bytes)
        .lines()
        .map(str::to_string)
        .collect()
}

/// The lines that carry this level word of the sink.
fn at_level<'a>(lines: &'a [String], level: &str) -> Vec<&'a String> {
    let marker = format!(" {level} ");
    lines.iter().filter(|line| line.contains(&marker)).collect()
}

/// True when the line starts with the time of the sink: `YYYY-MM-DDT`.
fn starts_with_time(line: &str) -> bool {
    let bytes = line.as_bytes();
    bytes.len() > 10
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
}

/// The short ID of the ready line of a run.
fn short_id_of(lines: &[String]) -> String {
    let ready = lines
        .iter()
        .find(|line| line.contains("service ready: "))
        .expect("a ready line");
    let rest = &ready[ready.find("service ready: ").unwrap() + "service ready: ".len()..];
    rest.split(' ').next().unwrap().to_string()
}

/// Write `service.toml` with one `log_level` value.
fn write_log_level(data_dir: &Path, value: &str) {
    std::fs::create_dir_all(data_dir).unwrap();
    std::fs::write(
        data_dir.join("service.toml"),
        format!("log_level = \"{value}\"\n"),
    )
    .unwrap();
}

/// Wait until the Service answers `status`, for a run that the harness
/// did not wait for.
fn wait_until_answering(data_dir: &Path) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let ok = Command::new(assert_cmd::cargo::cargo_bin("lptr"))
            .env("LPTR_DATA_DIR", data_dir)
            .arg("status")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false);
        if ok {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the service must answer status within 15 s"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Every line of a run goes through the one sink on stderr; stdout is
/// empty. The started line and the ready line are `info` lines with the
/// time and the level. The discovery line is English under a German
/// locale.
///
/// Falsification: print the ready line with `println!` again. The
/// stdout assertion goes RED.
#[test]
fn every_line_is_a_tracing_line_on_stderr() {
    let tmp = TempDir::new().unwrap();
    let mut svc = ServiceProcess::builder(tmp.path())
        .env("LC_ALL", "de_DE.UTF-8")
        .env("LANG", "de_DE.UTF-8")
        .without_local_discovery()
        .start();
    let port = svc.port;
    let capture = svc.stop_and_collect();

    assert!(
        capture.stdout.is_empty(),
        "stdout carries nothing: {:?}",
        String::from_utf8_lossy(&capture.stdout)
    );
    let stderr = lines(&capture.stderr);
    assert!(!stderr.is_empty(), "stderr holds the log");
    for line in &stderr {
        assert!(
            starts_with_time(line),
            "a sink line with the time: {line:?}"
        );
        assert!(
            line.contains(" INFO ") || line.contains(" WARN ") || line.contains(" ERROR "),
            "a sink line with the level: {line:?}"
        );
    }
    let short_id = short_id_of(&stderr);
    assert_eq!(short_id.len(), 12, "a short ID: {short_id}");
    let started = stderr
        .iter()
        .find(|line| line.contains(&format!("service started: {short_id}")))
        .expect("the started line");
    assert!(started.contains(" INFO "), "{started}");
    assert!(
        !started.contains('('),
        "the started line carries no display name: {started}"
    );
    let ready = stderr
        .iter()
        .find(|line| line.contains(&format!("service ready: {short_id} port {port}")))
        .expect("the ready line");
    assert!(ready.contains(" INFO "), "{ready}");

    // The blocked bus gives a daemon-unavailable detail, and the
    // registration retries in the background. The detail text and the
    // line are English, not the German of the locale.
    let discovery = stderr
        .iter()
        .find(|line| line.contains("the service will retry in the background"))
        .unwrap_or_else(|| panic!("the discovery line in English: {stderr:?}"));
    assert!(discovery.contains(" WARN "), "{discovery}");
    assert!(
        discovery.contains("the DNS-SD daemon is not available: "),
        "the English detail: {discovery}"
    );
    assert!(
        !stderr
            .iter()
            .any(|line| line.contains("DNS-SD-Dienst") || line.contains("Erkennung")),
        "no German text: {stderr:?}"
    );
}

/// A start with blocked discovery retries in the background, and each
/// retry line is a `debug` line. The Service stays up.
#[test]
fn start_without_discovery_retries_at_debug() {
    let tmp = TempDir::new().unwrap();
    let mut svc = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .arg("--log-level")
        .arg("debug")
        .start();
    let retry = svc.wait_for_log_line("DNS-SD registration lost", Duration::from_secs(5));
    let retry = retry.expect("a registration retry line within 5 s");
    assert!(retry.contains(" DEBUG "), "a retry line is debug: {retry}");
    assert!(
        retry.contains("retrying in"),
        "the line names the retry: {retry}"
    );
    assert!(svc.is_alive(), "the service does not exit");
    let capture = svc.stop_and_collect();
    let stderr = lines(&capture.stderr);
    for line in stderr
        .iter()
        .filter(|line| line.contains("registration lost") || line.contains("discovery lost"))
    {
        assert!(
            line.contains(" DEBUG "),
            "every retry line is debug: {line}"
        );
    }
    assert!(
        at_level(&stderr, "WARN")
            .iter()
            .all(|line| !line.contains("retrying in")),
        "no retry line at warn: {stderr:?}"
    );
}

/// The `<N>` prefix appears on every line when stderr is the journal
/// stream, and on no line otherwise.
///
/// The first run gets a pipe whose device and inode are in
/// `JOURNAL_STREAM`. The second run gets `JOURNAL_STREAM=1:1`.
#[cfg(target_os = "linux")]
#[test]
fn prefix_only_when_stderr_is_the_journal_stream() {
    let tmp = TempDir::new().unwrap();
    let mut svc = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .stderr_as_journal_stream()
        .start();
    let capture = svc.stop_and_collect();
    let stderr = lines(&capture.stderr);
    assert!(
        stderr.len() >= 3,
        "the started, the ready, and the discovery lines: {stderr:?}"
    );
    for line in &stderr {
        let prefix = &line[..3];
        assert!(
            ["<3>", "<4>", "<6>", "<7>"].contains(&prefix),
            "a priority prefix: {line:?}"
        );
        assert!(
            starts_with_time(&line[3..]),
            "the plain line follows the prefix: {line:?}"
        );
    }
    let ready = stderr
        .iter()
        .find(|line| line.contains("service ready: "))
        .expect("the ready line");
    assert!(ready.starts_with("<6>"), "info is priority 6: {ready}");
    let discovery = stderr
        .iter()
        .find(|line| line.contains("the service will retry in the background"))
        .unwrap_or_else(|| panic!("the discovery line: {stderr:?}"));
    assert!(
        discovery.starts_with("<4>"),
        "warn is priority 4: {discovery}"
    );

    let tmp = TempDir::new().unwrap();
    let mut svc = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .env("JOURNAL_STREAM", "1:1")
        .start();
    let capture = svc.stop_and_collect();
    let stderr = lines(&capture.stderr);
    assert!(stderr.len() >= 3, "{stderr:?}");
    for line in &stderr {
        assert!(!line.starts_with('<'), "no prefix: {line:?}");
        assert!(starts_with_time(line), "the plain line: {line:?}");
    }
}

/// The three level sources apply in order: the key, then the flag over
/// the key, then `RUST_LOG` over both.
///
/// The key `debug` gives `debug` lines and no `trace` line. The flag
/// `trace` gives `trace` lines. `RUST_LOG=warn` beside both gives no
/// `info` line. At `debug` the display name appears in its own line and
/// in no `info` line.
///
/// Falsification: let the key win over the flag in the selection. The
/// second run then shows no `trace` line and goes RED.
#[test]
fn level_sources_in_order() {
    let tmp = TempDir::new().unwrap();
    write_log_level(tmp.path(), "debug");

    // The key alone.
    let mut svc = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .start();
    let capture = svc.stop_and_collect();
    let stderr = lines(&capture.stderr);
    let debug_lines = at_level(&stderr, "DEBUG");
    assert!(
        !debug_lines.is_empty(),
        "debug lines from the key: {stderr:?}"
    );
    assert!(
        at_level(&stderr, "TRACE").is_empty(),
        "no trace line at debug: {stderr:?}"
    );
    let name_line = debug_lines
        .iter()
        .find(|line| line.contains("display name: "))
        .expect("the display name is a debug line");
    let name = &name_line[name_line.find("display name: ").unwrap() + "display name: ".len()..];
    assert!(!name.is_empty(), "a display name: {name_line}");
    for line in at_level(&stderr, "INFO") {
        assert!(
            !line.contains(name),
            "no info line carries the display name {name:?}: {line}"
        );
    }

    // The flag over the key.
    let mut svc = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .arg("--log-level")
        .arg("trace")
        .start();
    let capture = svc.stop_and_collect();
    let stderr = lines(&capture.stderr);
    let trace_lines = at_level(&stderr, "TRACE");
    assert!(
        !trace_lines.is_empty(),
        "trace lines from the flag: {stderr:?}"
    );
    assert!(
        trace_lines
            .iter()
            .any(|line| line.contains("log sink installed: level trace from --log-level")),
        "the sink names the flag as the source: {trace_lines:?}"
    );

    // RUST_LOG over both.
    let mut svc = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .arg("--log-level")
        .arg("trace")
        .env("RUST_LOG", "warn")
        .without_ready_wait()
        .start();
    wait_until_answering(tmp.path());
    let capture = svc.stop_and_collect();
    let stderr = lines(&capture.stderr);
    assert!(
        at_level(&stderr, "INFO").is_empty(),
        "no info line under RUST_LOG=warn: {stderr:?}"
    );
    assert!(
        at_level(&stderr, "DEBUG").is_empty() && at_level(&stderr, "TRACE").is_empty(),
        "no debug or trace line under RUST_LOG=warn: {stderr:?}"
    );
    assert!(
        at_level(&stderr, "WARN")
            .iter()
            .any(|line| line.contains("the service will retry in the background")),
        "the discovery warning still shows: {stderr:?}"
    );
}

/// An unknown `log_level` value starts the Service at `info` with one
/// warning that names the key and the value. The same value on the flag
/// is a usage error, exit 2.
///
/// Falsification: drop the warning of the unknown value. The warning
/// assertion goes RED.
#[test]
fn unknown_level_falls_back_to_info() {
    let tmp = TempDir::new().unwrap();
    write_log_level(tmp.path(), "loud");
    let mut svc = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .start();
    let capture = svc.stop_and_collect();
    let stderr = lines(&capture.stderr);
    assert!(
        at_level(&stderr, "DEBUG").is_empty(),
        "the level is info: {stderr:?}"
    );
    let warnings: Vec<&String> = stderr
        .iter()
        .filter(|line| line.contains("log_level"))
        .collect();
    assert_eq!(warnings.len(), 1, "one warning: {stderr:?}");
    let warning = warnings[0];
    assert!(warning.contains(" WARN "), "{warning}");
    assert!(
        warning.contains("service.toml") && warning.contains("\"loud\""),
        "the key and the value: {warning}"
    );
    assert!(
        stderr.iter().any(|line| line.contains("service ready: ")),
        "the service started: {stderr:?}"
    );

    let output = Command::new(assert_cmd::cargo::cargo_bin("lptr"))
        .env("LPTR_DATA_DIR", tmp.path())
        .args(["service", "run", "--log-level", "loud"])
        .output()
        .expect("the lptr binary must start");
    assert_eq!(output.status.code(), Some(2), "a usage error");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("loud") && stderr.contains("--log-level"),
        "the usage error names the flag and the value: {stderr}"
    );
}
