//! CLI tests for `lptr service run`.

mod common;

use common::{ServiceProcess, lptr_cmd};
use data_encoding::{BASE32_NOPAD, BASE64};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use tempfile::TempDir;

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

/// Read the private key bytes from identity.toml.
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

/// First start creates the identity file. The display name equals the hostname.
#[test]
fn creates_identity_on_first_start() {
    let tmp = TempDir::new().unwrap();

    // Start the long-running service and wait for the ready line.
    let svc = ServiceProcess::start(tmp.path());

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

    // The service must have bound a valid port.
    assert_ne!(svc.port, 0, "bound port must not be 0");

    drop(svc); // kills the service
}

/// Restart keeps the same Device ID.
#[test]
fn restart_keeps_device_id() {
    let tmp = TempDir::new().unwrap();

    // First start.
    {
        let _svc = ServiceProcess::start(tmp.path());
    } // kills the service

    let id_first = read_device_id(tmp.path());

    // Second start.
    {
        let _svc = ServiceProcess::start(tmp.path());
    } // kills the service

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
        .timeout(std::time::Duration::from_secs(10))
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
        .timeout(std::time::Duration::from_secs(10))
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
    {
        let _svc = ServiceProcess::start(tmp.path());
    }

    // Loosen the file permissions.
    let id_file = tmp.path().join("identity").join("identity.toml");
    fs::set_permissions(&id_file, fs::Permissions::from_mode(0o644)).unwrap();

    let output = lptr_cmd(tmp.path())
        .args(["service", "run"])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .failure();

    let stderr = String::from_utf8_lossy(&output.get_output().stderr);
    assert!(
        stderr.contains("chmod") && stderr.contains("0644"),
        "error must name the mode and the fix, got: {stderr}"
    );
}

/// Port fallback: when the default port is taken, the service falls back to
/// an ephemeral port. The advertised port matches the bound port.
///
/// The test binds the default port itself and keeps the listener for the
/// test body. When the bind reports `AddrInUse`, another process already
/// holds the port. The precondition of the fallback path holds in both
/// cases, so the test continues and always asserts. Any other bind error
/// fails the test.
#[test]
fn port_fallback_when_taken() {
    // Take the default port, or accept that another process holds it.
    let blocker = match std::net::TcpListener::bind(("0.0.0.0", lptr_transport::DEFAULT_PORT)) {
        Ok(listener) => {
            let blocked_port = listener.local_addr().unwrap().port();
            assert_eq!(
                blocked_port,
                lptr_transport::DEFAULT_PORT,
                "the blocker must hold the default port"
            );
            Some(listener)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => None,
        Err(e) => panic!(
            "the bind of port {} must succeed or report AddrInUse, got: {e}",
            lptr_transport::DEFAULT_PORT
        ),
    };

    let tmp = TempDir::new().unwrap();
    let svc = ServiceProcess::start(tmp.path());

    // The service must have fallen back to an ephemeral port.
    assert_ne!(
        svc.port,
        lptr_transport::DEFAULT_PORT,
        "service must fall back to an ephemeral port"
    );
    assert_ne!(svc.port, 0, "bound port must not be 0");

    // Browse DNS-SD to verify the advertised port equals the bound port.
    let browser_id = lptr_identity::DeviceId::from_public_key(&[99u8; 32]);
    let found = lptr_transport::dnssd::browse_once(
        &browser_id,
        std::time::Duration::from_secs(lptr_transport::BROWSE_WINDOW_SECS),
    )
    .expect("DNS-SD browse must succeed");

    let service_id = read_device_id(tmp.path());
    let peer = found
        .iter()
        .find(|p| p.device_id.full() == service_id)
        .expect("the service must appear in the browse results");
    assert_eq!(
        peer.port, svc.port,
        "advertised port must equal the bound port"
    );

    drop(blocker);
    drop(svc);
}

/// No secret bytes appear in the service run output (stdout or stderr).
/// Checks base64, base32, lowercase hex, and uppercase hex encodings.
#[test]
fn no_private_key_in_service_output() {
    let tmp = TempDir::new().unwrap();
    let svc = ServiceProcess::start(tmp.path());

    let secret_bytes = read_private_key(tmp.path());

    // Encode the secret in every format that might leak.
    let b64 = BASE64.encode(&secret_bytes);
    let b32 = BASE32_NOPAD.encode(&secret_bytes);
    let hex_lower: String = secret_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let hex_upper: String = secret_bytes.iter().map(|b| format!("{b:02X}")).collect();

    // Capture both stdout and stderr from the running service.
    let stderr_lines = svc.captured_stderr();
    let stdout_lines = svc.captured_stdout();
    let combined =
        format!("{}\n{}", stdout_lines.join("\n"), stderr_lines.join("\n"),).to_ascii_lowercase();

    assert!(
        !combined.contains(&b64.to_ascii_lowercase()),
        "service output must not contain secret key in base64"
    );
    assert!(
        !combined.contains(&b32.to_ascii_lowercase()),
        "service output must not contain secret key in base32"
    );
    assert!(
        !combined.contains(&hex_lower),
        "service output must not contain secret key in lowercase hex"
    );
    assert!(
        !combined.contains(&hex_upper.to_ascii_lowercase()),
        "service output must not contain secret key in uppercase hex"
    );

    drop(svc);
}

/// The service rejects a raw preamble probe (invalid handshake kind) and
/// stays up. This exercises the wired reject path: handle_inbound runs on
/// each accepted connection and returns an error without crashing the
/// service.
#[test]
fn rejects_bad_preamble_and_stays_up() {
    let tmp = TempDir::new().unwrap();
    let svc = ServiceProcess::start(tmp.path());

    // Connect and send a preamble with an invalid handshake kind byte.
    let mut probe =
        std::net::TcpStream::connect(("127.0.0.1", svc.port)).expect("connect must succeed");
    // Valid magic + version + bad kind (0xFF) + reserved zeros.
    let bad_preamble: [u8; 8] = [0x4C, 0x50, 0x54, 0x52, 0x01, 0xFF, 0x00, 0x00];
    use std::io::Write;
    probe.write_all(&bad_preamble).unwrap();
    drop(probe);

    // Wait for the 1-second rejection summary interval to fire.
    std::thread::sleep(std::time::Duration::from_millis(1500));

    // The service must still be alive after the rejection.
    let mut svc = svc;
    assert!(
        svc.is_alive(),
        "the service must stay up after rejecting a bad preamble"
    );

    // The stderr must contain the rate-limited rejection summary.
    let stderr = svc.captured_stderr();
    let joined = stderr.join("\n");
    assert!(
        joined.contains("rejected in the last second"),
        "stderr must log the rejection summary, got: {joined}"
    );

    drop(svc);
}

/// Read the public key bytes from the identity file.
fn read_public_key_bytes(data_dir: &std::path::Path) -> [u8; 32] {
    use x25519_dalek::{PublicKey, StaticSecret};
    let path = data_dir.join("identity").join("identity.toml");
    let content = fs::read_to_string(&path).expect("identity file must exist");
    let table: toml::Table = content.parse().expect("identity file must be valid TOML");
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
    public.to_bytes()
}

/// The service rejects an IK handshake from an unknown static key and
/// stays up. Drives a real IK message 1 so that the responder reaches
/// the known-keys check (EmptyKnownKeys::is_known) and rejects the
/// probe with "unknown static key".
#[test]
fn rejects_unknown_ik_probe_stays_up() {
    let tmp = TempDir::new().unwrap();
    let svc = ServiceProcess::start(tmp.path());

    // Read the service's public key so the IK initiator can target it.
    let service_pub = read_public_key_bytes(tmp.path());

    // Generate a throwaway key pair for the probe. This key is not in
    // the service's known-keys store (EmptyKnownKeys).
    let probe_secret = [42u8; 32];

    // Build the IK preamble.
    let preamble = lptr_proto::build_preamble(lptr_proto::HANDSHAKE_IK);

    // Build the Noise IK initiator and produce message 1.
    let params: snow::params::NoiseParams = lptr_secure::NOISE_IK_PATTERN.parse().unwrap();
    let mut hs = snow::Builder::new(params)
        .local_private_key(&probe_secret)
        .unwrap()
        .remote_public_key(&service_pub)
        .unwrap()
        .prologue(&preamble)
        .unwrap()
        .build_initiator()
        .unwrap();

    let mut msg1_buf = vec![0u8; 4096];
    let msg1_len = hs.write_message(&[], &mut msg1_buf).unwrap();
    msg1_buf.truncate(msg1_len);

    // Connect and send the preamble + length-prefixed IK message 1.
    let mut probe_stream =
        std::net::TcpStream::connect(("127.0.0.1", svc.port)).expect("connect must succeed");
    use std::io::Write;
    probe_stream.write_all(&preamble).unwrap();
    probe_stream
        .write_all(&(msg1_len as u16).to_be_bytes())
        .unwrap();
    probe_stream.write_all(&msg1_buf).unwrap();
    drop(probe_stream);

    // Wait for the 1-second rejection summary interval to fire.
    std::thread::sleep(std::time::Duration::from_millis(1500));

    // The service must still be alive.
    let mut svc = svc;
    assert!(
        svc.is_alive(),
        "the service must stay up after an unknown-key IK probe"
    );

    // The stderr must show the rejection was counted.
    let stderr = svc.captured_stderr();
    let joined = stderr.join("\n");
    assert!(
        joined.contains("rejected in the last second"),
        "stderr must log the rejection summary, got: {joined}"
    );

    drop(svc);
}
