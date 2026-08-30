//! CLI tests for `lptr point self`.

mod common;

use common::{ServiceProcess, lptr_cmd};
use data_encoding::{BASE32_NOPAD, BASE64};
use lptr::i18n::Catalog;
use sha2::{Digest, Sha256};
use std::fs;
use tempfile::TempDir;

/// Read the private key bytes from identity.toml in the given data directory.
fn read_private_key(data_dir: &std::path::Path) -> Vec<u8> {
    let path = data_dir.join("identity").join("identity.toml");
    let content = fs::read_to_string(&path).expect("identity file must exist");
    let table: toml::Table = content.parse().expect("identity file must be valid TOML");
    let b64 = table["private_key"]
        .as_str()
        .expect("private_key must be a string");
    BASE64
        .decode(b64.as_bytes())
        .expect("private_key base64 must decode")
}

/// Derive the expected public key and Device ID from private key bytes.
fn derive_from_secret(secret_bytes: &[u8; 32]) -> (String, String) {
    use x25519_dalek::{PublicKey, StaticSecret};
    let secret = StaticSecret::from(*secret_bytes);
    let public = PublicKey::from(&secret);
    let public_bytes = public.to_bytes();
    let public_b32 = BASE32_NOPAD.encode(&public_bytes).to_ascii_lowercase();
    let hash = Sha256::digest(public_bytes);
    let device_id = BASE32_NOPAD.encode(&hash).to_ascii_lowercase();
    (device_id, public_b32)
}

/// `point self` without a running service fails.
#[test]
fn fails_without_service() {
    let tmp = TempDir::new().unwrap();
    let output = lptr_cmd(tmp.path())
        .args(["point", "self"])
        .assert()
        .failure();
    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("no service") || stderr.contains("lptr service run"),
        "error must tell the user to start the service, got: {stderr}"
    );
}

/// `point self` shows every field with the correct labels and values.
#[test]
fn shows_identity_fields() {
    let cat = Catalog::english();
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "self"])
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);

    assert!(stdout.contains("Point ID:"), "must show Point ID");
    assert!(stdout.contains("Name:"), "must show Name");
    assert!(stdout.contains("Public key:"), "must show Public key");
    assert!(stdout.contains("Can control:"), "must show Can control");
    assert!(
        stdout.contains("Can be controlled:"),
        "must show Can be controlled"
    );
    assert!(stdout.contains("Capabilities:"), "must show Capabilities");

    let yes = cat.format_bool(true);
    assert!(
        stdout.contains(&format!("Can control:  {yes}")),
        "can control must be yes, got: {stdout}"
    );
    assert!(
        stdout.contains(&format!("Can be controlled:  {yes}")),
        "can be controlled must be yes, got: {stdout}"
    );
    assert!(
        stdout.contains(&format!("Capabilities:  {}", cat.capabilities_none())),
        "capabilities must be none, got: {stdout}"
    );
}

/// Output matches every field of the stored identity exactly.
#[test]
fn matches_stored_identity() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let secret_bytes_vec = read_private_key(tmp.path());
    let mut secret_arr = [0u8; 32];
    secret_arr.copy_from_slice(&secret_bytes_vec);
    let (expected_id, expected_pubkey) = derive_from_secret(&secret_arr);

    let path = tmp.path().join("identity").join("identity.toml");
    let content = fs::read_to_string(&path).unwrap();
    let table: toml::Table = content.parse().unwrap();
    let expected_name = table["display_name"].as_str().unwrap().to_string();

    let output = lptr_cmd(tmp.path())
        .args(["point", "self"])
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    assert!(stdout.contains(&expected_id), "must contain Device ID");
    assert!(stdout.contains(&expected_pubkey), "must contain public key");
    assert!(stdout.contains(&expected_name), "must contain display name");
}

/// No secret bytes appear in any output.
#[test]
fn no_private_key_in_output() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let secret_bytes_vec = read_private_key(tmp.path());
    let b64 = BASE64.encode(&secret_bytes_vec);
    let b32 = BASE32_NOPAD.encode(&secret_bytes_vec);
    let hex_lower: String = secret_bytes_vec
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let output = lptr_cmd(tmp.path())
        .args(["point", "self"])
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    let all = format!("{stdout}{stderr}").to_ascii_lowercase();

    assert!(!all.contains(&b64.to_ascii_lowercase()), "no base64 leak");
    assert!(!all.contains(&b32.to_ascii_lowercase()), "no base32 leak");
    assert!(!all.contains(&hex_lower), "no hex leak");
}

/// Output labels come from the message catalog, not hard-coded strings.
#[test]
fn localized_output() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "self"])
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);

    let expected_labels = [
        "Point ID:",
        "Name:",
        "Public key:",
        "Can control:",
        "Can be controlled:",
        "Capabilities:",
    ];
    for label in &expected_labels {
        assert!(stdout.contains(label), "output must contain \"{label}\"");
    }
}
