//! CLI tests for `lptr point ping` and `lptr point paths`.

mod common;

use common::{ServiceProcess, lptr_cmd};
use tempfile::TempDir;

/// `point ping` against an unlinked Point fails with a clear error that
/// names the correct link command: `lptr control request <point>`.
#[test]
fn ping_without_link_error() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", "abcdabcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("no link with the target point"),
        "error must report that no link exists, got: {stderr}"
    );
}

/// `point ping` with an empty argument fails.
#[test]
fn ping_empty_argument() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", ""])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("empty"),
        "error must say the argument is empty, got: {stderr}"
    );
}

/// `point ping` with a non-base32 argument fails cleanly (no panic).
#[test]
fn ping_non_base32() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", "!!!invalid!!!"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("base32"),
        "error must mention base32, got: {stderr}"
    );
}

/// `point ping` with an over-long argument fails cleanly.
#[test]
fn ping_overlong_argument() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    // 60 characters of valid base32.
    let long_arg = "a".repeat(60);
    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", &long_arg])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("too long"),
        "error must say the argument is too long, got: {stderr}"
    );
}

/// `point ping` with a too-short prefix (< 4 characters) fails.
#[test]
fn ping_short_prefix() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", "abc"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("too short"),
        "error must say the prefix is too short, got: {stderr}"
    );
}

/// `point paths` against an unlinked Point fails with a clear error that
/// names the correct link command.
#[test]
fn paths_without_link_error() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "paths", "abcdabcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("no link with the target point"),
        "error must report that no link exists, got: {stderr}"
    );
}

/// `point ping` without a running service fails with a clear no-service
/// message.
#[test]
fn ping_no_service() {
    let tmp = TempDir::new().unwrap();

    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", "abcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("no service") || stderr.contains("lptr service run"),
        "error must tell the user to start the service, got: {stderr}"
    );
}

/// `point paths` without a running service fails with a clear no-service
/// message.
#[test]
fn paths_no_service() {
    let tmp = TempDir::new().unwrap();

    let output = lptr_cmd(tmp.path())
        .args(["point", "paths", "abcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("no service") || stderr.contains("lptr service run"),
        "error must tell the user to start the service, got: {stderr}"
    );
}

/// No session key material appears in ping output, paths output, or service
/// logs.
#[test]
fn no_key_material_in_ping_or_paths_output() {
    use data_encoding::{BASE32_NOPAD, BASE64};
    use std::fs;

    let tmp = TempDir::new().unwrap();
    let svc = ServiceProcess::start(tmp.path());

    let id_path = tmp.path().join("identity").join("identity.toml");
    let content = fs::read_to_string(&id_path).expect("identity file must exist");
    let table: toml::Table = content.parse().expect("valid TOML");
    let secret_b64_field = table["private_key_pkcs8"]
        .as_str()
        .expect("private_key_pkcs8");
    let secret_bytes = BASE64
        .decode(secret_b64_field.as_bytes())
        .expect("base64 decode");
    let pub_bytes = BASE64
        .decode(
            table["public_key_spki"]
                .as_str()
                .expect("public_key_spki")
                .as_bytes(),
        )
        .expect("base64 decode");

    let secret_hex: String = secret_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let pub_hex: String = pub_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let secret_debug = format!("{secret_bytes:?}");
    let pub_debug = format!("{pub_bytes:?}");
    let secret_b64 = BASE64.encode(&secret_bytes);

    let ping_output = lptr_cmd(tmp.path())
        .args(["point", "ping", "abcdabcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let ping_stdout = String::from_utf8_lossy(&ping_output.get_output().stdout);
    let ping_stderr = String::from_utf8_lossy(&ping_output.get_output().stderr);
    let ping_all = format!("{ping_stdout}{ping_stderr}").to_ascii_lowercase();

    let paths_output = lptr_cmd(tmp.path())
        .args(["point", "paths", "abcdabcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let paths_stdout = String::from_utf8_lossy(&paths_output.get_output().stdout);
    let paths_stderr = String::from_utf8_lossy(&paths_output.get_output().stderr);
    let paths_all = format!("{paths_stdout}{paths_stderr}").to_ascii_lowercase();

    let svc_stderr = svc.captured_stderr();
    let svc_stdout = svc.captured_stdout();
    let svc_all =
        format!("{}\n{}", svc_stdout.join("\n"), svc_stderr.join("\n")).to_ascii_lowercase();

    for (label, output) in [
        ("ping", &ping_all),
        ("paths", &paths_all),
        ("service", &svc_all),
    ] {
        assert!(
            !output.contains(&secret_hex),
            "{label} output must not contain the secret key in hex"
        );
        assert!(
            !output.contains(&pub_hex),
            "{label} output must not contain the public key in hex"
        );
        assert!(
            !output.contains(&secret_debug.to_ascii_lowercase()),
            "{label} output must not contain the secret key in decimal debug"
        );
        assert!(
            !output.contains(&pub_debug.to_ascii_lowercase()),
            "{label} output must not contain the public key in decimal debug"
        );
        assert!(
            !output.contains(&secret_b64.to_ascii_lowercase()),
            "{label} output must not contain the secret key in base64"
        );
    }

    let secret_b32 = BASE32_NOPAD.encode(&secret_bytes).to_ascii_lowercase();
    for (label, output) in [
        ("ping", &ping_all),
        ("paths", &paths_all),
        ("service", &svc_all),
    ] {
        assert!(
            !output.contains(&secret_b32),
            "{label} output must not contain the secret key in base32"
        );
    }

    drop(svc);
}

/// The `point ping` command reports the not-linked message on stderr when
/// no link with the target peer exists.
#[test]
fn ping_error_reports_the_no_link_message() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", "abcdabcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);

    assert!(
        stderr.contains("error"),
        "error output must contain the error prefix, got: {stderr}"
    );

    assert!(
        stderr.contains("no link with the target point"),
        "error output must contain the not-linked message, got: {stderr}"
    );
}
