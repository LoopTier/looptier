//! CLI tests for `lptr service run`.

use assert_cmd::Command;
use data_encoding::{BASE32_NOPAD, BASE64};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use tempfile::TempDir;

/// Build an `lptr` command with LPTR_DATA_DIR set to the given temp directory.
fn lptr_cmd(data_dir: &std::path::Path) -> Command {
    let mut cmd = Command::cargo_bin("lptr").expect("lptr binary must exist");
    cmd.env("LPTR_DATA_DIR", data_dir);
    cmd
}

/// Read the identity file and return the full Device ID derived from the
/// stored private key.
fn read_device_id(data_dir: &std::path::Path) -> String {
    use x25519_dalek::{PublicKey, StaticSecret};
    let path = data_dir.join("identity").join("identity.toml");
    let content = fs::read_to_string(&path).expect("identity file must exist");
    let table: toml::Table = content.parse().expect("must be valid TOML");
    let b64 = table["private_key"]
        .as_str()
        .expect("private_key must be a string");
    let secret_bytes = BASE64
        .decode(b64.as_bytes())
        .expect("private_key base64 must decode");
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&secret_bytes);
    let secret = StaticSecret::from(arr);
    let public = PublicKey::from(&secret);
    let hash = Sha256::digest(public.to_bytes());
    BASE32_NOPAD.encode(&hash).to_ascii_lowercase()
}

/// First start creates the identity file. The display name equals the hostname.
#[test]
fn creates_identity_on_first_start() {
    let tmp = TempDir::new().unwrap();

    lptr_cmd(tmp.path())
        .args(["service", "run"])
        .assert()
        .success();

    // The identity file must exist.
    let id_file = tmp.path().join("identity").join("identity.toml");
    assert!(
        id_file.exists(),
        "identity file must exist after first start"
    );

    // The derived Device ID must be 52 lowercase base32 characters.
    let device_id = read_device_id(tmp.path());
    assert_eq!(device_id.len(), 52, "Device ID must be 52 characters");
    assert_eq!(
        device_id,
        device_id.to_ascii_lowercase(),
        "Device ID must be lowercase"
    );
    assert!(!device_id.contains('='), "Device ID must have no padding");

    // The display name must equal the system hostname.
    let content = fs::read_to_string(&id_file).unwrap();
    let table: toml::Table = content.parse().unwrap();
    let name = table["display_name"].as_str().unwrap();
    let expected_hostname = hostname::get()
        .ok()
        .and_then(|h| h.into_string().ok())
        .expect("test host must have a readable hostname");
    assert_eq!(
        name, expected_hostname,
        "display name must equal the hostname"
    );
}

/// Restart keeps the same Device ID.
#[test]
fn restart_keeps_device_id() {
    let tmp = TempDir::new().unwrap();

    // First start.
    lptr_cmd(tmp.path())
        .args(["service", "run"])
        .assert()
        .success();

    let id_first = read_device_id(tmp.path());

    // Second start.
    lptr_cmd(tmp.path())
        .args(["service", "run"])
        .assert()
        .success();

    let id_second = read_device_id(tmp.path());

    assert_eq!(
        id_first, id_second,
        "Device ID must be the same after restart"
    );
}

/// Missing key file beside trust.json refuses the start.
#[test]
fn refuses_missing_key_with_trust() {
    let tmp = TempDir::new().unwrap();

    // Create trust.json without a key file.
    fs::write(tmp.path().join("trust.json"), "{}").unwrap();

    let output = lptr_cmd(tmp.path())
        .args(["service", "run"])
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("key file is missing"),
        "error must say the key file is missing, got: {stderr}"
    );

    // No new key file must exist.
    let id_file = tmp.path().join("identity").join("identity.toml");
    assert!(
        !id_file.exists(),
        "the service must not create a new key file"
    );
}

/// Corrupt key file refuses the start.
#[test]
fn refuses_corrupt_key() {
    let tmp = TempDir::new().unwrap();

    // Create the identity directory and a corrupt identity file.
    let id_dir = tmp.path().join("identity");
    fs::create_dir_all(&id_dir).unwrap();
    let id_file = id_dir.join("identity.toml");
    fs::write(&id_file, "this is not valid TOML for an identity").unwrap();
    fs::set_permissions(&id_file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::set_permissions(&id_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Create trust.json so the service refuses to create a new key.
    fs::write(tmp.path().join("trust.json"), "{}").unwrap();

    let output = lptr_cmd(tmp.path())
        .args(["service", "run"])
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("is corrupt"),
        "error must indicate corruption, got: {stderr}"
    );

    // The corrupt file must be unchanged.
    let content = fs::read_to_string(&id_file).unwrap();
    assert_eq!(
        content, "this is not valid TOML for an identity",
        "the corrupt file must not be modified"
    );
}

/// Loose key-file permissions refuse the start.
#[test]
fn refuses_loose_permissions() {
    let tmp = TempDir::new().unwrap();

    // Create a valid identity first.
    lptr_cmd(tmp.path())
        .args(["service", "run"])
        .assert()
        .success();

    // Loosen the file permissions.
    let id_file = tmp.path().join("identity").join("identity.toml");
    fs::set_permissions(&id_file, fs::Permissions::from_mode(0o644)).unwrap();

    let output = lptr_cmd(tmp.path())
        .args(["service", "run"])
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("chmod") && stderr.contains("0644"),
        "error must name the mode and the fix, got: {stderr}"
    );
}
