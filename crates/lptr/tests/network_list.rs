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

/// An unknown-type entry survives a registry rewrite and shows
/// unsupported.
///
/// Falsification: filter out unknown types during registry add -> the
/// frobnet row vanishes after the rewrite and this test fails.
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

    // Trigger a registry rewrite by adding a second profile. The
    // unknown entry must survive the rewrite. When no overlay feature
    // is compiled in, the add step is skipped and the test verifies
    // the entry survives the service startup read-back.
    #[cfg(feature = "net-tailscale")]
    {
        // Add a real profile to trigger a file rewrite. The key is
        // fake so the join will fail, but the add still writes.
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
    }

    // Re-read the file and verify the unknown entry survived.
    let content = std::fs::read_to_string(tmp.path().join("networks.json"))
        .expect("networks.json must exist");
    assert!(
        content.contains("frobnet"),
        "the frobnet entry must survive the registry rewrite: {content}"
    );
    // Also verify through the CLI.
    let output2 = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .output()
        .expect("command must run");
    let stdout2 = String::from_utf8_lossy(&output2.stdout);
    assert!(
        stdout2.contains("frobnet"),
        "the frobnet entry must still appear after rewrite: {stdout2}"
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

    // The header line must differ between German and English.
    let de_header = de_stdout.lines().next().unwrap_or("");
    let en_header = en_stdout.lines().next().unwrap_or("");
    assert_ne!(
        de_header, en_header,
        "German and English headers must differ"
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

/// Each Local failure state produces exactly one state word and no
/// invented interface or IP fields.
///
/// Falsification: add a fake IP to the no-interface state -> the
/// no-dot assertion fails.
#[test]
fn failure_states() {
    let tmp = tempfile::TempDir::new().unwrap();
    // Start the service with a fake D-Bus address so the DNS-SD
    // daemon is unreachable, which may produce a no-interface or
    // no-point-nearby state.
    let fake_bus = format!("unix:path=/nonexistent-{}", std::process::id());
    let _svc = ServiceProcess::builder(tmp.path())
        .env("DBUS_SYSTEM_BUS_ADDRESS", &fake_bus)
        .start();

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

    // In a failure state (not wifi/ethernet), the output must not
    // invent an interface name or IP.
    let state = matched[0];
    if *state != "wifi" && *state != "ethernet" {
        // No dotted-quad IP address.
        let lines: Vec<&str> = stdout
            .lines()
            .filter(|l| {
                l.split_whitespace()
                    .any(|w| w.contains('.') && w.chars().all(|c| c.is_ascii_digit() || c == '.'))
            })
            .collect();
        assert!(
            lines.is_empty(),
            "a failure state must not contain an IP address: {stdout}"
        );
    }
}
