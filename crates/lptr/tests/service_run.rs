//! CLI tests for `lptr service run`.

mod common;

use common::{ServiceProcess, lptr_cmd};
use data_encoding::{BASE32_NOPAD, BASE64};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::PermissionsExt;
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

/// Read the identity file and return the full Device ID.
///
/// The Device ID is the base32 form of the SHA-256 hash over the public key
/// in its SubjectPublicKeyInfo DER form.
fn read_device_id(data_dir: &std::path::Path) -> String {
    let spki = read_identity_field(data_dir, "public_key_spki");
    let hash = Sha256::digest(&spki);
    BASE32_NOPAD.encode(&hash).to_ascii_lowercase()
}

/// Read the private key document from identity.toml.
fn read_private_key(data_dir: &std::path::Path) -> Vec<u8> {
    read_identity_field(data_dir, "private_key_pkcs8")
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
    let browser_id = lptr_identity::DeviceId::from_spki(&[99u8; 32]);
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

/// The service rejects a version 1 preamble and stays up.
///
/// The listener reads the preamble before any TLS byte. A version 1
/// preamble gets the version answer in place of TLS. The listener then
/// closes the connection, and the service counts the refusal. The test
/// waits for the summary line with a bound of 5 seconds. The Service
/// stays away from the discovery daemon, so the case advertises nothing
/// on the local network.
///
/// Falsification: drop the `parse_preamble` check in `accept`
/// (lptr-secure). The listener then waits for TLS bytes that never come.
/// No answer comes, and the read of the answer goes RED.
#[test]
fn rejects_version_one_preamble_and_stays_up() {
    let tmp = TempDir::new().unwrap();
    let svc = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .start();

    // Connect and send the version 1 preamble of the retired channel.
    let mut probe =
        std::net::TcpStream::connect(("127.0.0.1", svc.port)).expect("connect must succeed");
    // Valid magic, the version 1 byte, the kind byte of the retired
    // channel, and the reserved zeros.
    let v1_preamble: [u8; 8] = [0x4C, 0x50, 0x54, 0x52, 0x01, 0x01, 0x00, 0x00];
    use std::io::Write;
    probe.write_all(&v1_preamble).unwrap();

    // The listener sends the version answer in place of any TLS byte.
    // It ends the stream when the dialer closes, or after 2 seconds. The
    // bound stays under the handshake deadline of 10 seconds.
    use std::io::Read;
    probe
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let mut answer = [0u8; lptr_proto::VERSION_ANSWER_LEN];
    probe
        .read_exact(&mut answer)
        .expect("the listener must send the version answer");
    assert_eq!(
        lptr_proto::parse_version_answer(&answer).expect("the answer must parse"),
        lptr_proto::PROTOCOL_VERSION,
        "the answer names the version of the listener"
    );
    let mut rest = [0u8; 1];
    let read = probe.read(&mut rest);
    assert!(
        matches!(read, Ok(0)),
        "the listener must close after the answer, before any TLS byte, got: {read:?}"
    );
    drop(probe);

    // The summary line comes once each second. Wait for it with a bound.
    let summary = svc.wait_for_log_line(
        "rejected in the last second",
        std::time::Duration::from_secs(5),
    );
    assert!(
        summary.is_some(),
        "stderr must log the rejection summary, got: {}",
        svc.captured_stderr().join("\n")
    );

    // The service must still be alive after the rejection.
    let mut svc = svc;
    assert!(
        svc.is_alive(),
        "the service must stay up after rejecting a version 1 preamble"
    );

    drop(svc);
}

/// The service refuses a version 3 preamble and logs the refusal word.
///
/// A device of the earlier release dials with version 3. The listener
/// sends the version answer and closes the connection before any TLS
/// byte. The Service log names the
/// word `protocol_version_required`, and no line names the retired word.
/// The Service stays away from the discovery daemon, so the case
/// advertises nothing on the local network.
///
/// Falsification: set `PROTOCOL_VERSION` back to 3 (lptr-proto). The
/// listener then waits for a ClientHello, no refusal line appears, and
/// the assertion on the word goes RED.
#[test]
fn rejects_version_three_preamble_and_logs_the_word() {
    let tmp = TempDir::new().unwrap();
    let mut svc = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .start();

    let mut probe =
        std::net::TcpStream::connect(("127.0.0.1", svc.port)).expect("connect must succeed");
    // Valid magic, the version 3 byte, the linked dial, and the reserved
    // zeros.
    let v3_preamble: [u8; 8] = [0x4C, 0x50, 0x54, 0x52, 0x03, 0x02, 0x00, 0x00];
    use std::io::Write;
    probe.write_all(&v3_preamble).unwrap();

    // The listener sends the version answer in place of any TLS byte.
    // It ends the stream when the dialer closes, or after 2 seconds. The
    // bound stays under the handshake deadline of 10 seconds.
    use std::io::Read;
    probe
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    let mut answer = [0u8; lptr_proto::VERSION_ANSWER_LEN];
    probe
        .read_exact(&mut answer)
        .expect("the listener must send the version answer");
    assert_eq!(
        lptr_proto::parse_version_answer(&answer).expect("the answer must parse"),
        lptr_proto::PROTOCOL_VERSION,
        "the answer names the version of the listener"
    );
    let mut rest = [0u8; 1];
    let read = probe.read(&mut rest);
    assert!(
        matches!(read, Ok(0)),
        "the listener must close after the answer, before any TLS byte, got: {read:?}"
    );
    drop(probe);

    // The log line comes from the accept task. Wait for it with a bound.
    let wanted = "inbound connection closed: protocol_version_required";
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut log = String::new();
    while std::time::Instant::now() < deadline {
        log = svc.captured_stderr().join("\n");
        if log.contains(wanted) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(log.contains(wanted), "the log must name the word: {log}");
    assert!(
        !log.contains("protocol_v2_required"),
        "the retired word must not appear: {log}"
    );
    assert!(
        svc.is_alive(),
        "the service must stay up after refusing a version 3 preamble"
    );
}

/// The line of a version answer names the address of the dialer.
///
/// A device of version 4 dials the real service from a loopback port.
/// The listener sends the version answer and writes one `warn` line. The
/// line names both versions and the address of that port. The Service
/// stays away from the discovery daemon, so the case advertises nothing
/// on the local network.
///
/// Falsification: call `accept` in place of `accept_from` in the Local
/// accept of `service run`. The line then names the address `unknown`,
/// and the assertion on the address goes RED.
#[test]
fn the_version_answer_line_names_the_dialer_address() {
    let tmp = TempDir::new().unwrap();
    let mut svc = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .start();
    let mut probe =
        std::net::TcpStream::connect(("127.0.0.1", svc.port)).expect("connect must succeed");
    let dialer = probe.local_addr().expect("the probe has a local address");
    probe
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .expect("the read bound must apply");
    use std::io::{Read, Write};
    let mut preamble = lptr_proto::build_preamble(lptr_proto::DialKind::Linked);
    preamble[4] = 4;
    probe
        .write_all(&preamble)
        .expect("the preamble must go out");
    let mut answer = [0u8; lptr_proto::VERSION_ANSWER_LEN];
    probe
        .read_exact(&mut answer)
        .expect("the service must send the version answer");
    drop(probe);

    let line = svc
        .wait_for_log_line(
            "inbound dial of another wire version",
            std::time::Duration::from_secs(10),
        )
        .expect("the service must log the version answer");
    assert!(
        line.contains("ours 5, theirs 4"),
        "the line names both versions: {line}"
    );
    assert!(
        line.contains(&format!("(address {dialer})")),
        "the line names the address {dialer} of the dialer: {line}"
    );
    assert!(svc.is_alive(), "the service keeps serving");
}

/// The service rejects a version 2 preamble and stays up.
///
/// The service advertises through DNS-SD, so the test carries the LAN
/// prefix and joins the serialized group.
///
/// A device of the earlier release names version 2 in its preamble. The
/// listener reads the preamble before any TLS byte. It closes the
/// connection at once and counts the refusal. The person then reads a
/// failed dial on that device. No stream starts with the message set
/// of the earlier release.
///
/// Falsification: accept every version byte in `parse_preamble`
/// (lptr-proto). The listener then runs the TLS handshake, it sends
/// bytes, and the assertion on the silent close goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_rejects_version_two_preamble_and_stays_up() {
    let tmp = TempDir::new().unwrap();
    let svc = ServiceProcess::start(tmp.path());

    let mut probe =
        std::net::TcpStream::connect(("127.0.0.1", svc.port)).expect("connect must succeed");
    // Valid magic, the version 2 byte, the linked dial of that release,
    // and the reserved zeros.
    let v2_preamble: [u8; 8] = [0x4C, 0x50, 0x54, 0x52, 0x02, 0x02, 0x00, 0x00];
    use std::io::Write;
    probe.write_all(&v2_preamble).unwrap();

    // The listener must close the connection at the preamble. The bound
    // stays under the handshake deadline of 10 seconds. A listener that
    // reads the preamble and then waits for a ClientHello holds the
    // connection open past this bound.
    use std::io::Read;
    probe
        .set_read_timeout(Some(std::time::Duration::from_secs(3)))
        .unwrap();
    let mut answer = [0u8; 1];
    let read = probe.read(&mut answer);
    assert!(
        matches!(read, Ok(0)),
        "the listener must close before any TLS byte, got: {read:?}"
    );
    drop(probe);

    // Wait for the 1-second rejection summary interval to fire.
    std::thread::sleep(std::time::Duration::from_millis(1500));

    let mut svc = svc;
    assert!(
        svc.is_alive(),
        "the service must stay up after rejecting a version 2 preamble"
    );

    let stderr = svc.captured_stderr();
    let joined = stderr.join("\n");
    assert!(
        joined.contains("rejected in the last second"),
        "stderr must log the rejection summary, got: {joined}"
    );

    drop(svc);
}

/// The service refuses a broken handshake and stays up.
///
/// The probe sends a valid preamble of the current version and then
/// bytes that are no ClientHello. The listener passes the preamble
/// check, fails the TLS handshake, counts the refusal, and keeps
/// serving. The test waits for the summary line with a bound of 5
/// seconds.
///
/// A dial from an unknown key is no refusal by itself. The link gate
/// admits an unknown key while no cooldown runs. The link flow then asks
/// the user. The handshake tests of the secure crate cover the closed
/// gate.
#[test]
fn rejects_bad_tls_probe_stays_up() {
    let tmp = TempDir::new().unwrap();
    let svc = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .start();

    let mut probe =
        std::net::TcpStream::connect(("127.0.0.1", svc.port)).expect("connect must succeed");
    use std::io::Write;
    probe
        .write_all(&lptr_proto::build_preamble(lptr_proto::DialKind::Linked))
        .expect("the preamble must go out");
    // A record header that names no TLS handshake, then junk.
    probe
        .write_all(&[0x17, 0x03, 0x03, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF])
        .expect("the junk must go out");
    drop(probe);

    // The summary line comes once each second and shows the counted
    // refusal. Wait for it with a bound.
    let summary = svc.wait_for_log_line(
        "rejected in the last second",
        std::time::Duration::from_secs(5),
    );
    assert!(
        summary.is_some(),
        "stderr must log the rejection summary, got: {}",
        svc.captured_stderr().join("\n")
    );

    // The service must still be alive.
    let mut svc = svc;
    assert!(
        svc.is_alive(),
        "the service must stay up after a broken handshake"
    );

    drop(svc);
}

/// The service refuses a version 4 preamble before any TLS byte.
///
/// A device of version 4 dials the real service. The listener reads the
/// preamble, refuses its version with the released word, and closes the
/// connection. It sends the version answer and no TLS byte, and it keeps
/// serving. The Service stays away from the discovery daemon, so the case
/// advertises nothing on the local network.
///
/// Falsification: accept version 4 next to 5 in `parse_preamble`
/// (`lptr-proto`). The listener then waits for a TLS hello, no refusal
/// line comes, and the case goes RED.
#[test]
fn a_version_four_preamble_is_refused() {
    let tmp = TempDir::new().unwrap();
    let mut svc = ServiceProcess::builder(tmp.path())
        .without_local_discovery()
        .start();
    let mut probe =
        std::net::TcpStream::connect(("127.0.0.1", svc.port)).expect("connect must succeed");
    probe
        .set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .expect("the read bound must apply");
    use std::io::{Read, Write};
    let mut preamble = lptr_proto::build_preamble(lptr_proto::DialKind::Linked);
    assert_eq!(preamble[4], 5, "this release speaks version 5");
    preamble[4] = 4;
    probe
        .write_all(&preamble)
        .expect("the preamble must go out");
    let mut answer = [0u8; lptr_proto::VERSION_ANSWER_LEN];
    probe
        .read_exact(&mut answer)
        .expect("the service must send the version answer, not stall");
    assert_eq!(
        lptr_proto::parse_version_answer(&answer).expect("the answer must parse"),
        5,
        "the answer names version 5"
    );
    let mut rest = [0u8; 1];
    let read = probe
        .read(&mut rest)
        .expect("the service must close, not stall");
    assert_eq!(read, 0, "the service sends no TLS byte to a version 4 dial");
    let line = svc.wait_for_log_line(
        "inbound connection closed: protocol_version_required",
        std::time::Duration::from_secs(10),
    );
    assert!(line.is_some(), "the service names the version refusal");
    assert!(svc.is_alive(), "the service keeps serving");
    drop(svc);
}
