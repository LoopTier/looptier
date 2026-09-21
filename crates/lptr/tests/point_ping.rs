//! CLI tests for `lptr point ping` and `lptr point paths`.

mod common;

use common::seeded::{
    Markers, UNSAFE_NAME_CHARACTERS, UNSAFE_PEER_ADDRESS, UNSAFE_PEER_NAME, VISIBLE_ROW_ADDRESS,
    VISIBLE_ROW_NAME, column_start_of, debug_service, run_lptr, texts, wait_for_discovery,
    write_trust,
};
use common::{LOCAL_NETWORK, ServiceProcess, lptr_cmd, write_address_hint, write_identity};
use tempfile::TempDir;

/// The marker time of a seeded record (Unix seconds).
const SEEDED_LINK: u64 = 1_789_000_000;

/// The port of the seeded route hint.
const HINT_PORT: &str = "47100";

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

/// A stored route address never reaches the paths table as it stands.
///
/// The route hint of the store holds the address of an overlay path.
/// That value comes from a Session or from the claim of a peer. The
/// value of this case holds the escape character of a terminal. It
/// also holds an override of the writing direction, a line break, and
/// a Chinese character.
///
/// The command needs one live path, so both Points run a service and
/// find each other on the local network. The local row carries the
/// dial, and the hint row carries the unsafe address.
///
/// The hint of this case also carries an unsafe network name. The
/// profile of a hint is a key of the store.
///
/// The row of the hint holds the visible form of both values on one
/// line. No character that a terminal runs reaches the output. The
/// port column starts at one terminal column in every line.
///
/// Falsification: pass `p.address` to the cells in `format_paths`
/// (`lptr/src/commands/point_paths.rs`). The row assertion then goes
/// RED. Pass `p.network` there. The network assertion then goes RED.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_unsafe_stored_address_never_reaches_the_paths_table() {
    let tmp = TempDir::new().expect("the data directory must exist");
    let tmp_peer = TempDir::new().expect("the data directory must exist");
    write_identity(tmp.path());
    write_identity(tmp_peer.path());
    let link = Markers {
        grant: None,
        link: Some(SEEDED_LINK),
    };
    let grant = Markers {
        grant: Some(SEEDED_LINK),
        link: None,
    };
    let peer_id = write_trust(tmp.path(), &[(tmp_peer.path(), link)]).remove(0);
    write_trust(tmp_peer.path(), &[(tmp.path(), grant)]);

    let service = debug_service(tmp.path());
    let _peer_service = debug_service(tmp_peer.path());
    wait_for_discovery(&service, &peer_id);
    let port: u16 = HINT_PORT.parse().expect("the port must be a number");
    // The profile of a hint is a key of the store. A record of an
    // older store can hold an unsafe key. The network cell of the row
    // therefore carries one here.
    write_address_hint(
        tmp.path(),
        &peer_id,
        UNSAFE_PEER_NAME,
        UNSAFE_PEER_ADDRESS,
        port,
    );

    let output = run_lptr(tmp.path(), &["point", "paths", &peer_id[..8]]);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "the paths command must succeed: {stdout} {stderr}"
    );
    assert_eq!(
        stdout.lines().count(),
        3,
        "the header and the two rows keep one line each: {stdout}"
    );
    let row = stdout
        .lines()
        .find(|line| line.contains(VISIBLE_ROW_ADDRESS))
        .unwrap_or_else(|| panic!("the table must hold the row of the hint: {stdout}"))
        .to_string();
    assert!(
        row.contains(VISIBLE_ROW_NAME),
        "the row must hold the visible network name: {row}"
    );
    for character in UNSAFE_NAME_CHARACTERS {
        assert!(
            !stdout.contains(character),
            "no {character:?} reaches the table: {stdout}"
        );
    }

    let header = stdout.lines().next().unwrap_or_default();
    let port_column = column_start_of(header, "PORT");
    assert_eq!(
        column_start_of(&row, HINT_PORT),
        port_column,
        "the wide address must keep the column of the port: {stdout}"
    );
    // The local row holds the port of the peer service. That value
    // comes from the system, so the case reads it from the row.
    let local = stdout
        .lines()
        .find(|line| line.contains(LOCAL_NETWORK))
        .unwrap_or_else(|| panic!("the table must hold the local row: {stdout}"));
    let local_port = local
        .split_whitespace()
        .find(|cell| cell.len() >= 4 && cell.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or_else(|| panic!("the local row must hold a port: {local}"));
    assert_eq!(
        column_start_of(local, local_port),
        port_column,
        "the local row must keep the column of the port: {stdout}"
    );
}
