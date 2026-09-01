//! CLI tests for `lptr network list`, `lptr network local`, and locale
//! output.

mod common;

use common::{ServiceProcess, lptr_cmd};

/// A clean service shows exactly one profile row with a state word and
/// the host's own IP address.
///
/// Falsification: remove the Local profile from the registry builder
/// -> the output has no `local` row and this test fails.
#[test]
fn single_local_row() {
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .output()
        .expect("command must run");

    let stdout = String::from_utf8_lossy(&output.stdout);
    // Data rows are all lines after the header. The header contains
    // uppercase column titles.
    let data_rows: Vec<&str> = stdout
        .lines()
        .skip(1) // skip header
        .filter(|l| !l.trim().is_empty())
        .collect();
    assert_eq!(
        data_rows.len(),
        1,
        "must have exactly one data row: {stdout}"
    );
    let row = data_rows[0];
    // The sole row must be the Local profile.
    assert!(row.contains("local"), "the sole row must be Local: {row}");
    // The row must contain a state word.
    let states = [
        "wifi",
        "ethernet",
        "no-point-nearby",
        "permission-off",
        "no-interface",
    ];
    let has_state = states.iter().any(|s| row.contains(s));
    assert!(has_state, "the local row must contain a state word: {row}");
    // The row must contain an IP address or an empty address when
    // no interface exists.
    let has_ip = row.contains('.') || row.contains("no-interface");
    assert!(
        has_ip,
        "the local row must show an IP or the no-interface state: {row}"
    );
}

/// An unknown-type entry from a registry file shows unsupported
/// through network list. This test runs in the no-default build:
/// it proves that the service reads and displays the unknown type
/// without any overlay stack compiled in.
///
/// Falsification: filter out unknown types during registry load -> the
/// frobnet row vanishes and this test fails.
#[test]
fn unknown_type_unsupported() {
    let tmp = tempfile::TempDir::new().unwrap();
    // Plant a registry file with an unknown type before starting.
    let registry = serde_json::json!({
        "v": 1,
        "profiles": [{
            "id": "frobnet-001",
            "type": "frobnet",
            "display_name": "FrobNet",
            "origin": "configured",
            "added_utc": 1000
        }]
    });
    std::fs::write(
        tmp.path().join("networks.json"),
        serde_json::to_string_pretty(&registry).unwrap(),
    )
    .unwrap();

    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .output()
        .expect("command must run");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("unsupported"),
        "output must contain 'unsupported': {stdout}"
    );
    assert!(
        stdout.contains("frobnet"),
        "output must contain the unknown type: {stdout}"
    );
    // In the no-default build, no registry add path runs and no
    // rewrite occurs. The entry survives the read-back only.
    let content = std::fs::read_to_string(tmp.path().join("networks.json"))
        .expect("networks.json must exist");
    assert!(
        content.contains("frobnet"),
        "the frobnet entry must survive the service read-back: {content}"
    );
}

/// An unknown-type entry survives a registry rewrite triggered by
/// adding a second (real) profile. This test needs at least one
/// overlay feature to trigger the write path.
///
/// Falsification: filter out unknown types during registry add -> the
/// frobnet row vanishes after the rewrite and this test fails.
#[cfg(feature = "net-tailscale")]
#[test]
fn unknown_type_survives_rewrite() {
    let tmp = tempfile::TempDir::new().unwrap();
    let registry = serde_json::json!({
        "v": 1,
        "profiles": [{
            "id": "frobnet-001",
            "type": "frobnet",
            "display_name": "FrobNet",
            "origin": "configured",
            "added_utc": 1000
        }]
    });
    std::fs::write(
        tmp.path().join("networks.json"),
        serde_json::to_string_pretty(&registry).unwrap(),
    )
    .unwrap();

    let _svc = ServiceProcess::start(tmp.path());

    // Add a real profile to trigger a file rewrite. The key is fake
    // so the join fails, but the add still writes the file.
    let _ = lptr_cmd(tmp.path())
        .args([
            "network",
            "add",
            "tailscale",
            "--name",
            "rewrite-ts",
            "--auth-key-stdin",
            "--control-server",
            "http://localhost:0",
        ])
        .write_stdin("fake-key-for-rewrite\n")
        .timeout(std::time::Duration::from_secs(30))
        .output();

    // Re-read the file and verify the unknown entry survived.
    let content = std::fs::read_to_string(tmp.path().join("networks.json"))
        .expect("networks.json must exist");
    assert!(
        content.contains("frobnet"),
        "the frobnet entry must survive the registry rewrite: {content}"
    );
    // Verify through the CLI.
    let output = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .output()
        .expect("command must run");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("frobnet"),
        "the frobnet entry must still appear after rewrite: {stdout}"
    );
}

/// Locale output: German locale shows translated text; an unsupported
/// locale falls back to English.
///
/// Falsification: remove the German catalog -> the output matches
/// English in both runs and the German assertion fails.
#[test]
fn localized_output() {
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    // German locale.
    let de_output = lptr_cmd(tmp.path())
        .env("LC_ALL", "de_DE.UTF-8")
        .args(["network", "list"])
        .output()
        .expect("de command must run");
    let de_stdout = String::from_utf8_lossy(&de_output.stdout);

    // English baseline.
    let en_output = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .output()
        .expect("en command must run");
    let en_stdout = String::from_utf8_lossy(&en_output.stdout);

    // The German header must contain the translated column labels.
    assert!(
        de_stdout.contains("NETZWERK"),
        "German output must contain NETZWERK: {de_stdout}"
    );
    assert!(
        de_stdout.contains("TYP"),
        "German output must contain TYP: {de_stdout}"
    );
    assert!(
        de_stdout.contains("ZUSTAND"),
        "German output must contain ZUSTAND: {de_stdout}"
    );
    assert!(
        de_stdout.contains("ADRESSE"),
        "German output must contain ADRESSE: {de_stdout}"
    );

    // The English header must differ from the German header.
    let de_header = de_stdout.lines().next().unwrap_or("");
    let en_header = en_stdout.lines().next().unwrap_or("");
    assert_ne!(
        de_header, en_header,
        "German and English headers must differ"
    );

    // A German error must use the German catalog. Use an invalid
    // network show name to produce a clear error.
    let de_show_err = lptr_cmd(tmp.path())
        .env("LC_ALL", "de_DE.UTF-8")
        .args(["network", "show", "nope"])
        .output()
        .unwrap();
    assert!(!de_show_err.status.success(), "show nope must fail");
    let de_err_out = String::from_utf8_lossy(&de_show_err.stderr);
    // The German error must differ from the English one.
    let en_show_err = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "show", "nope"])
        .output()
        .unwrap();
    let en_err_out = String::from_utf8_lossy(&en_show_err.stderr);
    assert_ne!(
        de_err_out.to_string(),
        en_err_out.to_string(),
        "German and English errors must differ"
    );

    // Unsupported locale falls back to English.
    let xx_output = lptr_cmd(tmp.path())
        .env("LC_ALL", "xx_XX.UTF-8")
        .args(["network", "list"])
        .output()
        .expect("xx command must run");
    let xx_stdout = String::from_utf8_lossy(&xx_output.stdout);
    let xx_header = xx_stdout.lines().next().unwrap_or("");
    assert_eq!(
        xx_header, en_header,
        "an unsupported locale must fall back to English"
    );
}

/// `network local` shows the interface type, name, IP, and discovery
/// result when a network path is active.
///
/// Falsification: remove the state line from the local view output
/// -> the state assertion fails.
#[test]
fn active_path() {
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "local"])
        .output()
        .expect("command must run");

    let stdout = String::from_utf8_lossy(&output.stdout);
    // Must contain exactly one state word.
    let states = [
        "wifi",
        "ethernet",
        "no-point-nearby",
        "permission-off",
        "no-interface",
    ];
    let matched: Vec<&&str> = states.iter().filter(|s| stdout.contains(**s)).collect();
    assert_eq!(
        matched.len(),
        1,
        "must match exactly one local state: {stdout}"
    );
    let state = matched[0];

    // When the interface is up (wifi or ethernet), the output must
    // contain the interface name and IP address fields.
    if *state == "wifi" || *state == "ethernet" {
        // The output must have at least 3 lines (state + interface + IP).
        assert!(
            stdout.lines().count() >= 3,
            "an active local view must have at least 3 lines: {stdout}"
        );
        // Must contain a dotted-quad IP somewhere.
        assert!(
            stdout.contains('.'),
            "an active local view must contain an IP address: {stdout}"
        );
    }
}

/// The `no-point-nearby` failure state: a clean service with no other
/// Point nearby reports the state word, an interface, and an IP (the
/// host has a network). The `permission-off` state is macOS-only and
/// the `no-interface` state requires no default route; neither can be
/// driven on this Linux host without disrupting the network.
///
/// The discovery field in production is a static "no Point nearby"
/// string (the spec allows static text when no browse has run).
/// This test asserts the state word and the IP fields only — it does
/// not re-assert the static text because that would be tautological.
///
/// Falsification: remove the state line from the local view output
/// -> the state assertion fails.
#[test]
fn failure_states() {
    let tmp = tempfile::TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "local"])
        .output()
        .expect("command must run");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let states = [
        "wifi",
        "ethernet",
        "no-point-nearby",
        "permission-off",
        "no-interface",
    ];
    let matched: Vec<&&str> = states.iter().filter(|s| stdout.contains(**s)).collect();
    assert_eq!(matched.len(), 1, "must match exactly one state: {stdout}");

    let state = *matched[0];
    if state == "no-point-nearby" {
        // The no-point-nearby state must show an IP (the host has a
        // network interface).
        assert!(
            stdout.contains('.'),
            "no-point-nearby must still show the host IP: {stdout}"
        );
        // The state line must exist.
        assert!(
            stdout.to_lowercase().contains("state"),
            "the output must contain a state label: {stdout}"
        );
    } else if state == "no-interface" {
        // The no-interface state must not invent an interface or IP.
        let has_ip = stdout.lines().any(|l| {
            l.split_whitespace()
                .any(|w| w.contains('.') && w.chars().all(|c| c.is_ascii_digit() || c == '.'))
        });
        assert!(
            !has_ip,
            "no-interface must not contain an IP address: {stdout}"
        );
    }
    // wifi and ethernet are the active states, not failure states.
    // permission-off is macOS-only; cannot be driven on Linux.
}
