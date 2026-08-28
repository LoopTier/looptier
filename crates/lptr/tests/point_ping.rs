//! CLI tests for `lptr point ping` and `lptr point paths`.

mod common;

use common::{ServiceProcess, lptr_cmd};
use lptr::i18n;
use tempfile::TempDir;

/// Create an identity by starting the service briefly and then stopping it.
fn create_identity(data_dir: &std::path::Path) {
    let _svc = ServiceProcess::start(data_dir);
}

/// `point ping` against an unpaired Point fails with a clear error that
/// names the correct pairing command: `lptr pair request <point>`.
#[test]
fn ping_unpaired_error() {
    let tmp = TempDir::new().unwrap();
    create_identity(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", "abcdabcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    let expected = i18n::render_ipc_error(&lptr_ipc::IpcErrorKind::NotPaired);
    assert!(
        stderr.contains(&expected),
        "error must contain the full not-paired message including \
         `lptr pair request <point>`, got: {stderr}"
    );
}

/// `point ping` with an empty argument fails.
#[test]
fn ping_empty_argument() {
    let tmp = TempDir::new().unwrap();
    create_identity(tmp.path());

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
    create_identity(tmp.path());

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
    create_identity(tmp.path());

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
    create_identity(tmp.path());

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

/// `point paths` against an unpaired Point fails with a clear error that
/// names the correct pairing command.
#[test]
fn paths_unpaired_error() {
    let tmp = TempDir::new().unwrap();
    create_identity(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "paths", "abcdabcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    let expected = i18n::render_ipc_error(&lptr_ipc::IpcErrorKind::NotPaired);
    assert!(
        stderr.contains(&expected),
        "error must contain the full not-paired message including \
         `lptr pair request <point>`, got: {stderr}"
    );
}

/// `point ping` without an identity fails cleanly.
#[test]
fn ping_no_identity() {
    let tmp = TempDir::new().unwrap();

    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", "abcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains(i18n::error_no_identity()),
        "error must tell the user to create an identity, got: {stderr}"
    );
}

/// `point paths` without an identity fails cleanly.
#[test]
fn paths_no_identity() {
    let tmp = TempDir::new().unwrap();

    let output = lptr_cmd(tmp.path())
        .args(["point", "paths", "abcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains(i18n::error_no_identity()),
        "error must tell the user to create an identity, got: {stderr}"
    );
}

/// No session key material appears in ping output, paths output, or service
/// logs. Drives the commands with a running service, captures output, and
/// scans for the known public key bytes in hex and decimal-debug encoding.
#[test]
fn no_key_material_in_ping_or_paths_output() {
    use data_encoding::{BASE32_NOPAD, BASE64};
    use std::fs;

    let tmp = TempDir::new().unwrap();
    let svc = ServiceProcess::start(tmp.path());

    // Read the private and public key bytes from the identity file.
    let id_path = tmp.path().join("identity").join("identity.toml");
    let content = fs::read_to_string(&id_path).expect("identity file must exist");
    let table: toml::Table = content.parse().expect("valid TOML");
    let b64 = table["private_key"].as_str().expect("private_key");
    let secret_bytes = BASE64.decode(b64.as_bytes()).expect("base64 decode");

    // Derive the public key.
    let mut secret_arr = [0u8; 32];
    secret_arr.copy_from_slice(&secret_bytes);
    let static_secret = x25519_dalek::StaticSecret::from(secret_arr);
    let public = x25519_dalek::PublicKey::from(&static_secret);
    let pub_bytes = public.to_bytes();

    // Encode keys in formats that might leak.
    let secret_hex: String = secret_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let pub_hex: String = pub_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let secret_debug = format!("{secret_bytes:?}");
    let pub_debug = format!("{pub_bytes:?}");
    let secret_b64 = BASE64.encode(&secret_bytes);

    // Run `point ping` (will fail with "not paired", but still produces output).
    let ping_output = lptr_cmd(tmp.path())
        .args(["point", "ping", "abcdabcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let ping_stdout = String::from_utf8_lossy(&ping_output.get_output().stdout);
    let ping_stderr = String::from_utf8_lossy(&ping_output.get_output().stderr);
    let ping_all = format!("{ping_stdout}{ping_stderr}").to_ascii_lowercase();

    // Run `point paths` (will fail with "not paired").
    let paths_output = lptr_cmd(tmp.path())
        .args(["point", "paths", "abcdabcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let paths_stdout = String::from_utf8_lossy(&paths_output.get_output().stdout);
    let paths_stderr = String::from_utf8_lossy(&paths_output.get_output().stderr);
    let paths_all = format!("{paths_stdout}{paths_stderr}").to_ascii_lowercase();

    // Capture service logs.
    let svc_stderr = svc.captured_stderr();
    let svc_stdout = svc.captured_stdout();
    let svc_all =
        format!("{}\n{}", svc_stdout.join("\n"), svc_stderr.join("\n")).to_ascii_lowercase();

    // Scan all outputs for key material in hex encoding.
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
        // Decimal-debug format (e.g. "[0, 0, 42, ...]").
        assert!(
            !output.contains(&secret_debug.to_ascii_lowercase()),
            "{label} output must not contain the secret key in decimal debug"
        );
        assert!(
            !output.contains(&pub_debug.to_ascii_lowercase()),
            "{label} output must not contain the public key in decimal debug"
        );
        // Base64 encoding of the secret key.
        assert!(
            !output.contains(&secret_b64.to_ascii_lowercase()),
            "{label} output must not contain the secret key in base64"
        );
    }

    // The public key base32 is expected in the service ready line (as part
    // of the Device ID), but the raw public key bytes in other encodings
    // must not appear. We only check that the secret key never appears in
    // base32 encoding.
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

/// The `point ping` command reports the not-paired message on stderr when
/// the target peer is not paired.
#[test]
fn ping_error_reports_the_not_paired_message() {
    let tmp = TempDir::new().unwrap();
    create_identity(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "ping", "abcdabcdabcd"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);

    // The stderr output must contain the error prefix.
    assert!(
        stderr.contains(i18n::error_prefix()),
        "error output must contain the error prefix, got: {stderr}"
    );

    // The stderr output must contain the not-paired message.
    let expected = i18n::render_ipc_error(&lptr_ipc::IpcErrorKind::NotPaired);
    assert!(
        stderr.contains(&expected),
        "error output must contain the not-paired message, got: {stderr}"
    );
}
