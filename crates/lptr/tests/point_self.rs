//! CLI tests for `lptr point self`.

use assert_cmd::Command;
use data_encoding::{BASE32_NOPAD, BASE64};
use lptr::i18n;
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

/// Create a fresh identity by running `lptr service run` once.
fn create_identity(data_dir: &std::path::Path) {
    lptr_cmd(data_dir)
        .args(["service", "run"])
        .assert()
        .success();
}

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

/// Derive the expected public key, Device ID, and display name from private
/// key bytes and the identity file.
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

/// `point self` on a fresh data directory (no identity) fails and creates
/// nothing on disk.
#[test]
fn fails_without_identity() {
    let tmp = TempDir::new().unwrap();

    let output = lptr_cmd(tmp.path())
        .args(["point", "self"])
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains(i18n::error_no_identity()),
        "error must tell the user how to create an identity, got: {stderr}"
    );

    // The identity directory must not exist.
    let id_dir = tmp.path().join("identity");
    assert!(
        !id_dir.exists(),
        "point self must not create the identity directory"
    );
}

/// `point self` shows every field with the correct labels and values. Both
/// control abilities appear as distinct "yes" values.
#[test]
fn shows_identity_fields() {
    let tmp = TempDir::new().unwrap();
    create_identity(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "self"])
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);

    // Every required field label must appear (from the catalog).
    let label_point_id = format!("{}:", i18n::label_point_id());
    let label_name = format!("{}:", i18n::label_name());
    let label_pubkey = format!("{}:", i18n::label_public_key());
    let label_can_ctrl = format!("{}:", i18n::label_can_control());
    let label_can_be_ctrl = format!("{}:", i18n::label_can_be_controlled());
    let label_caps = format!("{}:", i18n::label_capabilities());

    assert!(
        stdout.contains(&label_point_id),
        "must show {label_point_id}"
    );
    assert!(stdout.contains(&label_name), "must show {label_name}");
    assert!(stdout.contains(&label_pubkey), "must show {label_pubkey}");
    assert!(
        stdout.contains(&label_can_ctrl),
        "must show {label_can_ctrl}"
    );
    assert!(
        stdout.contains(&label_can_be_ctrl),
        "must show {label_can_be_ctrl}"
    );
    assert!(stdout.contains(&label_caps), "must show {label_caps}");

    // Both control abilities are "yes" as distinct fields on macOS and Linux.
    let yes = i18n::format_bool(true);
    let can_ctrl_yes = format!("{}:  {yes}", i18n::label_can_control());
    let can_be_ctrl_yes = format!("{}:  {yes}", i18n::label_can_be_controlled());
    assert!(
        stdout.contains(&can_ctrl_yes),
        "can control must be yes, got: {stdout}"
    );
    assert!(
        stdout.contains(&can_be_ctrl_yes),
        "can be controlled must be yes, got: {stdout}"
    );

    // The capability list is empty and shows the "none" text.
    let caps_none = format!(
        "{}:  {}",
        i18n::label_capabilities(),
        i18n::capabilities_none()
    );
    assert!(
        stdout.contains(&caps_none),
        "capabilities must be none, got: {stdout}"
    );
}

/// Output matches every field of the stored identity exactly.
#[test]
fn matches_stored_identity() {
    let tmp = TempDir::new().unwrap();
    create_identity(tmp.path());

    let secret_bytes_vec = read_private_key(tmp.path());
    let mut secret_arr = [0u8; 32];
    secret_arr.copy_from_slice(&secret_bytes_vec);
    let (expected_id, expected_pubkey) = derive_from_secret(&secret_arr);
    let expected_short = &expected_id[..12];

    // Read the display name from the file.
    let path = tmp.path().join("identity").join("identity.toml");
    let content = fs::read_to_string(&path).unwrap();
    let table: toml::Table = content.parse().unwrap();
    let expected_name = table["display_name"].as_str().unwrap().to_string();

    let output = lptr_cmd(tmp.path())
        .args(["point", "self"])
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);

    // Full Device ID.
    assert!(
        stdout.contains(&expected_id),
        "output must contain the full Device ID: {expected_id}"
    );

    // Public key.
    assert!(
        stdout.contains(&expected_pubkey),
        "output must contain the public key: {expected_pubkey}"
    );

    // Display name.
    assert!(
        stdout.contains(&expected_name),
        "output must contain the display name: {expected_name}"
    );

    // The short ID is a prefix of the full ID (sanity check).
    assert!(
        expected_id.starts_with(expected_short),
        "short ID must be a prefix of the full ID"
    );

    // Control abilities and capabilities.
    let yes = i18n::format_bool(true);
    assert!(
        stdout.contains(&format!("{}:  {yes}", i18n::label_can_control())),
        "can_control must be yes"
    );
    assert!(
        stdout.contains(&format!("{}:  {yes}", i18n::label_can_be_controlled())),
        "can_be_controlled must be yes"
    );
    assert!(
        stdout.contains(&format!(
            "{}:  {}",
            i18n::label_capabilities(),
            i18n::capabilities_none()
        )),
        "capabilities must be none"
    );
}

/// No secret bytes appear in any output (stdout or stderr). Uses
/// case-insensitive comparison and includes uppercase hex.
#[test]
fn no_private_key_in_output() {
    let tmp = TempDir::new().unwrap();
    create_identity(tmp.path());

    let secret_bytes_vec = read_private_key(tmp.path());

    // Encode the secret in every format that might leak.
    let b64 = BASE64.encode(&secret_bytes_vec);
    let b32 = BASE32_NOPAD.encode(&secret_bytes_vec);
    let hex_lower: String = secret_bytes_vec
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let hex_upper: String = secret_bytes_vec
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();

    // Check `point self` output.
    let output = lptr_cmd(tmp.path())
        .args(["point", "self"])
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);
    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    let all = format!("{stdout}{stderr}").to_ascii_lowercase();

    assert!(
        !all.contains(&b64.to_ascii_lowercase()),
        "output must not contain secret key in base64"
    );
    assert!(
        !all.contains(&b32.to_ascii_lowercase()),
        "output must not contain secret key in base32"
    );
    assert!(
        !all.contains(&hex_lower),
        "output must not contain secret key in lowercase hex"
    );
    assert!(
        !all.contains(&hex_upper.to_ascii_lowercase()),
        "output must not contain secret key in uppercase hex"
    );

    // Check `service run` output.
    let output2 = lptr_cmd(tmp.path())
        .args(["service", "run"])
        .assert()
        .success();

    let stdout2 = String::from_utf8_lossy(&output2.get_output().stdout);
    let stderr2 = String::from_utf8_lossy(&output2.get_output().stderr);
    let all2 = format!("{stdout2}{stderr2}").to_ascii_lowercase();

    assert!(
        !all2.contains(&b64.to_ascii_lowercase()),
        "service run output must not contain secret key in base64"
    );
    assert!(
        !all2.contains(&b32.to_ascii_lowercase()),
        "service run output must not contain secret key in base32"
    );
    assert!(
        !all2.contains(&hex_lower),
        "service run output must not contain secret key in lowercase hex"
    );
    assert!(
        !all2.contains(&hex_upper.to_ascii_lowercase()),
        "service run output must not contain secret key in uppercase hex"
    );
}

/// A corrupt identity file must not leak key bytes in the error output.
/// This is the regression test for the TOML-error-echoes-private-key fix.
#[test]
fn corrupt_identity_does_not_leak_key() {
    let tmp = TempDir::new().unwrap();
    create_identity(tmp.path());

    let secret_bytes_vec = read_private_key(tmp.path());
    let b64 = BASE64.encode(&secret_bytes_vec);
    let b32 = BASE32_NOPAD.encode(&secret_bytes_vec);
    let hex_lower: String = secret_bytes_vec
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let hex_upper: String = secret_bytes_vec
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();

    // Corrupt the file: prepend invalid TOML before the valid content.
    // The private_key value is still in the file as base64.
    let id_file = tmp.path().join("identity").join("identity.toml");
    let original = fs::read_to_string(&id_file).unwrap();
    let corrupt = format!("{{{{ bad toml\n{original}");
    fs::write(&id_file, &corrupt).unwrap();
    fs::set_permissions(&id_file, fs::Permissions::from_mode(0o600)).unwrap();

    // The service must fail (corrupt identity).
    let output = lptr_cmd(tmp.path())
        .args(["service", "run"])
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    let stderr_lower = stderr.to_ascii_lowercase();

    assert!(
        !stderr_lower.contains(&b64.to_ascii_lowercase()),
        "error must not contain the private key in base64, got: {stderr}"
    );
    assert!(
        !stderr_lower.contains(&b32.to_ascii_lowercase()),
        "error must not contain the private key in base32, got: {stderr}"
    );
    assert!(
        !stderr_lower.contains(&hex_lower),
        "error must not contain the private key in lowercase hex, got: {stderr}"
    );
    assert!(
        !stderr_lower.contains(&hex_upper.to_ascii_lowercase()),
        "error must not contain the private key in uppercase hex, got: {stderr}"
    );
}

/// Output labels come from the message catalog, not hard-coded strings.
#[test]
fn localized_output() {
    let tmp = TempDir::new().unwrap();
    create_identity(tmp.path());

    let output = lptr_cmd(tmp.path())
        .args(["point", "self"])
        .assert()
        .success();

    let stdout = String::from_utf8_lossy(&output.get_output().stdout);

    // Build expected labels from the catalog.
    let expected_labels = [
        format!("{}:", i18n::label_point_id()),
        format!("{}:", i18n::label_name()),
        format!("{}:", i18n::label_public_key()),
        format!("{}:", i18n::label_can_control()),
        format!("{}:", i18n::label_can_be_controlled()),
        format!("{}:", i18n::label_capabilities()),
    ];

    for label in &expected_labels {
        assert!(
            stdout.contains(label.as_str()),
            "output must contain catalog label \"{label}\""
        );
    }
}
