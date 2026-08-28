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
