//! CLI tests for `lptr point self`.

mod common;

use common::{ServiceProcess, lptr_cmd};
use data_encoding::{BASE32_NOPAD, BASE64};
use lptr::i18n::Catalog;
use sha2::{Digest, Sha256};
use std::fs;
use tempfile::TempDir;

/// Read one base64 field of the identity file.
fn read_identity_field(data_dir: &std::path::Path, field: &str) -> Vec<u8> {
    let path = data_dir.join("identity").join("identity.toml");
    let content = fs::read_to_string(&path).expect("identity file must exist");
    let table: toml::Table = content.parse().expect("identity file must be valid TOML");
    let b64 = table[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} must be a string"));
    BASE64
        .decode(b64.as_bytes())
        .unwrap_or_else(|_| panic!("{field} base64 must decode"))
}

/// Read the private key document from identity.toml.
fn read_private_key(data_dir: &std::path::Path) -> Vec<u8> {
    read_identity_field(data_dir, "private_key_pkcs8")
}

/// Derive the expected public key text and Device ID from the identity file.
///
/// The public key field of `point self` carries the SubjectPublicKeyInfo
/// DER as lowercase base32. The Device ID is the hash of the same bytes.
fn derive_from_identity(data_dir: &std::path::Path) -> (String, String) {
    let spki = read_identity_field(data_dir, "public_key_spki");
    let public_b32 = BASE32_NOPAD.encode(&spki).to_ascii_lowercase();
    let hash = Sha256::digest(&spki);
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
    assert!(stdout.contains("Key residency:"), "must show Key residency");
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

/// `point self` shows the key residency of the software signer.
///
/// The service holds its private key in the identity file, so the word is
/// `software`. Both the label and the word come from the message catalog.
///
/// Falsification: send an empty value in `Daemon::self_info`. The word
/// assertion then goes RED.
#[test]
fn shows_key_residency() {
    let cat = Catalog::english();
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "self"])
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    let expected = format!(
        "{}:  {}",
        cat.label_key_residency(),
        cat.residency_word("software")
    );
    assert!(
        stdout.contains(&expected),
        "the output must show \"{expected}\", got: {stdout}"
    );

    // The line follows the public key line.
    let lines: Vec<&str> = stdout.lines().collect();
    let key_line = lines
        .iter()
        .position(|line| line.starts_with(&format!("{}:", cat.label_public_key())))
        .expect("the output must hold the public key line");
    assert!(
        lines[key_line + 1].starts_with(&format!("{}:", cat.label_key_residency())),
        "the residency line must follow the public key line, got: {stdout}"
    );
}

/// Output matches every field of the stored identity exactly.
#[test]
fn matches_stored_identity() {
    let tmp = TempDir::new().unwrap();
    let _svc = ServiceProcess::start(tmp.path());

    let (expected_id, expected_pubkey) = derive_from_identity(tmp.path());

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
        "Key residency:",
        "Can control:",
        "Can be controlled:",
        "Capabilities:",
    ];
    for label in &expected_labels {
        assert!(stdout.contains(label), "output must contain \"{label}\"");
    }
}
