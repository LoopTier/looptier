//! Command-line tests of the version 2 identity.
//!
//! Every test runs the real `lptr` binary against a data directory on the
//! local disk. An empty directory gives a fresh identity. A planted file
//! gives one of the two refusal paths.
//!
//! `point_self.rs` covers the labels and the field order of `point self`.
//! This file covers the identity file behind those fields, the two start
//! refusals, and the catalog output of both refusals.

mod common;

#[cfg(feature = "net-tailscale")]
use common::headscale::{HeadscaleFixture, join_one};
use common::link::{Pick, drive_link, self_device_id};
use common::{ServiceProcess, lptr_cmd};
use data_encoding::{BASE32_NOPAD, BASE64};
use lptr_identity::{DeviceSigner, SoftwareSigner};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// The bound on the creation of a fresh identity.
///
/// The service must answer inside this time from the start command.
const FRESH_START_BOUND: Duration = Duration::from_secs(1);

/// The permission mode of the identity directory.
const DIR_MODE: u32 = 0o700;

/// The permission mode of the identity file.
const FILE_MODE: u32 = 0o600;

/// The profile name of the live rejoin case.
#[cfg(feature = "net-tailscale")]
const REJOIN_PROFILE: &str = "ts-kept";

/// How long a profile may take to reach the joined state.
#[cfg(feature = "net-tailscale")]
const JOIN_BOUND: Duration = Duration::from_secs(60);

/// The address range of the fixture tailnet.
#[cfg(feature = "net-tailscale")]
const TAILNET_PREFIX: &str = "100.64.";

// ---------------------------------------------------------------------------
// Files of a data directory
// ---------------------------------------------------------------------------

/// Return the path of the identity directory.
fn identity_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("identity")
}

/// Return the path of the identity file.
fn identity_file(data_dir: &Path) -> PathBuf {
    identity_dir(data_dir).join("identity.toml")
}

/// Read the identity file as a table.
fn identity_table(data_dir: &Path) -> toml::Table {
    let path = identity_file(data_dir);
    let content = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("the identity file {} must exist: {e}", path.display()));
    content
        .parse()
        .unwrap_or_else(|e| panic!("the identity file must be valid TOML: {e}"))
}

/// Read one base64 field of the identity file.
fn identity_bytes(data_dir: &Path, field: &str) -> Vec<u8> {
    let table = identity_table(data_dir);
    let text = table[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} must be a string"));
    BASE64
        .decode(text.as_bytes())
        .unwrap_or_else(|e| panic!("{field} must be base64: {e}"))
}

/// Write a file with the strict mode of the identity directory.
fn write_private(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(FILE_MODE))
        .unwrap_or_else(|e| panic!("set the mode of {}: {e}", path.display()));
}

/// Create the identity directory with the strict mode.
fn make_identity_dir(data_dir: &Path) {
    let dir = identity_dir(data_dir);
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| panic!("create {}: {e}", dir.display()));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(DIR_MODE))
        .unwrap_or_else(|e| panic!("set the mode of {}: {e}", dir.display()));
}

/// Plant an identity file of the retired version 1 form.
///
/// The field names come from the version 1 store. The fields are a schema
/// version, one private key, a display name, and a creation time.
fn plant_v1_identity(data_dir: &Path) {
    make_identity_dir(data_dir);
    let content = format!(
        "schema_version = 1\n\
         private_key = \"{}\"\n\
         display_name = \"retired-point\"\n\
         created_unix = 1000\n",
        BASE64.encode(&[0x11u8; 32])
    );
    write_private(&identity_file(data_dir), &content);
}

/// Plant a trust file of the retired version 1 form.
fn plant_v1_trust(data_dir: &Path) {
    let peer_key = [0x22u8; 91];
    let device_id = BASE32_NOPAD
        .encode(&Sha256::digest(peer_key))
        .to_ascii_lowercase();
    let content = serde_json::json!({
        "schema_version": 1,
        "peers": [{
            "device_id": device_id,
            "public_key": BASE64.encode(&peer_key),
            "display_name": "retired-peer",
            "linked_at": 1000,
            "last_seen": 1000
        }]
    });
    write_private(
        &data_dir.join("trust.json"),
        &serde_json::to_string_pretty(&content).expect("the trust fixture must serialize"),
    );
}

/// Plant a path hint file.
fn plant_paths(data_dir: &Path) {
    let content = serde_json::json!({ "schema_version": 1, "hints": [] });
    write_private(
        &data_dir.join("paths.json"),
        &serde_json::to_string_pretty(&content).expect("the path fixture must serialize"),
    );
}

/// Plant a network registry with one EasyTier profile.
///
/// The profile carries no peer address, so it needs no live node. The
/// EasyTier cases of the network suite cover a profile that joins.
fn plant_networks(data_dir: &Path) {
    let content = serde_json::json!({
        "v": 1,
        "profiles": [{
            "id": "et-kept-001",
            "type": "easytier",
            "display_name": "et-kept",
            "origin": "configured",
            "added_utc": 1000
        }]
    });
    std::fs::write(
        data_dir.join("networks.json"),
        serde_json::to_string_pretty(&content).expect("the registry fixture must serialize"),
    )
    .expect("the registry fixture must be written");
}

/// Plant an identity file of version 2 that names another signer.
///
/// The file holds a real public key and no private key. Only the program
/// that owns that signer can use the identity.
fn plant_other_signer(data_dir: &Path, signer: &str) {
    make_identity_dir(data_dir);
    let key = SoftwareSigner::generate().expect("the fixture key must generate");
    let spki = DeviceSigner::public_key(&key);
    let content = format!(
        "schema_version = 2\n\
         signer = \"{signer}\"\n\
         public_key_spki = \"{}\"\n\
         display_name = \"other-signer-point\"\n\
         created_unix = 1000\n",
        BASE64.encode(spki.as_bytes())
    );
    write_private(&identity_file(data_dir), &content);
}

/// Run `lptr service run` and return its output.
///
/// The call serves the refusal cases: the service ends by itself, so the
/// command returns. A start that succeeds would hold the command, and the
/// bound would end the test.
fn run_service(data_dir: &Path, locale: &str) -> std::process::Output {
    run_service_with(data_dir, locale, &[])
}

/// Run `service run` with extra arguments under a locale, as
/// [`run_service`] does.
fn run_service_with(data_dir: &Path, locale: &str, extra: &[&str]) -> std::process::Output {
    lptr_cmd(data_dir)
        .args(["service", "run"])
        .args(extra)
        .env("LC_ALL", locale)
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .timeout(Duration::from_secs(30))
        .output()
        .expect("service run must return")
}

/// Return the identity files inside the identity directory.
///
/// The list holds the TOML files only. The advisory lock file of the store
/// carries no identity, so the list leaves it out.
fn identity_files(data_dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(identity_dir(data_dir))
        .expect("the identity directory must exist")
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".toml"))
        .collect();
    names.sort();
    names
}

// ---------------------------------------------------------------------------
// The fresh identity
// ---------------------------------------------------------------------------

/// A fresh start creates a version 2 identity and shows its fields.
///
/// The Point ID comes from the public key of the file. It is the base32 form
/// of the SHA-256 hash over the SubjectPublicKeyInfo DER. The test computes
/// that value itself. The service cannot pass with another identifier.
///
/// Falsification: hash the raw public point in `DeviceId::from_spki` instead
/// of the whole SubjectPublicKeyInfo. The identifier assertion then goes RED.
#[test]
fn fresh_start_fields() {
    let tmp = TempDir::new().expect("the data directory must exist");

    let started = Instant::now();
    let _service = ServiceProcess::start(tmp.path());
    let elapsed = started.elapsed();

    let table = identity_table(tmp.path());
    assert_eq!(
        table["schema_version"].as_integer(),
        Some(2),
        "the file must carry the version 2 schema: {table}"
    );
    assert_eq!(
        table["signer"].as_str(),
        Some("software"),
        "a fresh start must use the software signer: {table}"
    );
    assert!(
        table.contains_key("private_key_pkcs8"),
        "the software signer must keep its key in the file: {table}"
    );
    let display_name = table["display_name"]
        .as_str()
        .expect("the file must carry a display name")
        .to_string();

    let spki = identity_bytes(tmp.path(), "public_key_spki");
    let expected_id = BASE32_NOPAD
        .encode(&Sha256::digest(&spki))
        .to_ascii_lowercase();
    assert_eq!(
        expected_id.len(),
        52,
        "the Point ID must hold 52 characters: {expected_id}"
    );
    let expected_key = BASE32_NOPAD.encode(&spki).to_ascii_lowercase();

    let output = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["point", "self"])
        .timeout(Duration::from_secs(20))
        .output()
        .expect("point self must run");
    assert!(output.status.success(), "point self must succeed");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();

    for line in [
        format!("Point ID:  {expected_id}"),
        format!("Name:  {display_name}"),
        format!("Public key:  {expected_key}"),
        "Key residency:  software".to_string(),
    ] {
        assert!(
            stdout.contains(&line),
            "the view must hold the line \"{line}\": {stdout}"
        );
    }

    // The English catalog prints the enclave word with capital letters.
    // The machine values of the file and of the reply do not change.
    let cat = lptr::i18n::Catalog::english();
    assert_eq!(
        cat.residency_word("software"),
        "software",
        "the software word must stay the machine value"
    );
    assert_eq!(
        cat.residency_word("secure-enclave"),
        "Secure Enclave",
        "the English catalog must print the name of the hardware"
    );

    println!("fresh start took {} ms", elapsed.as_millis());
    assert!(
        elapsed < FRESH_START_BOUND,
        "the fresh start took {elapsed:?}, over the {FRESH_START_BOUND:?} bound"
    );
}

// ---------------------------------------------------------------------------
// The refusals
// ---------------------------------------------------------------------------

/// A version 1 identity refuses the start and names the three items.
///
/// The refusal is one English `error` line of the Service log. It names
/// the three items relative to the data folder. A `debug` line carries
/// their absolute paths, so the run uses `--log-level debug`. The
/// service creates no key and converts no key. The old file stays byte
/// for byte as it was.
///
/// Falsification: drop the path of `trust.json` from the `IdentityV1` error
/// of `lptr-identity`, or from the catalog message. The assertion on the
/// three named items then goes RED. Pass the error text to the
/// `SERVICE_STOPPED` line as it is in `log_service_error`. The `error`
/// line then names the absolute folder, and the test goes RED.
#[test]
fn v1_refused() {
    let tmp = TempDir::new().expect("the data directory must exist");
    plant_v1_identity(tmp.path());
    plant_v1_trust(tmp.path());
    plant_paths(tmp.path());

    let before = std::fs::read(identity_file(tmp.path())).expect("the planted file must exist");
    let files_before = identity_files(tmp.path());

    let output = run_service_with(tmp.path(), "C", &["--log-level", "debug"]);
    assert!(
        !output.status.success(),
        "a version 1 identity must refuse the start"
    );
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let errors: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains(" ERROR "))
        .collect();
    assert_eq!(errors.len(), 1, "one error line: {stderr}");
    assert!(
        errors[0].ends_with(
            " ERROR service stopped: the identity is in the retired version 1 form. \
             Move these three items away, then start the service again: \
             identity, trust.json, paths.json. The network profiles stay. \
             Link the devices again after the move."
        ),
        "the English error line names the three items relative to the data folder: {}",
        errors[0]
    );
    let folder = tmp.path().display().to_string();
    assert!(
        !errors[0].contains(&folder),
        "the error line holds no absolute path: {}",
        errors[0]
    );
    let details: Vec<&str> = stderr
        .lines()
        .filter(|line| line.contains(" DEBUG service stopped, full error: "))
        .collect();
    assert_eq!(details.len(), 1, "one detail line: {stderr}");
    for item in [
        identity_dir(tmp.path()),
        tmp.path().join("trust.json"),
        tmp.path().join("paths.json"),
    ] {
        assert!(
            details[0].contains(&item.display().to_string()),
            "the debug line must name {}: {}",
            item.display(),
            details[0]
        );
    }

    let after = std::fs::read(identity_file(tmp.path())).expect("the planted file must stay");
    assert_eq!(before, after, "the refusal must not touch the old file");
    assert_eq!(
        files_before,
        identity_files(tmp.path()),
        "the refusal must create no key file"
    );
}

/// A fresh start after the move keeps the network profile row.
///
/// The user moves the three named items away. The service then creates a
/// version 2 identity. The registry file stays, so the profile is still
/// there.
///
/// The planted profile carries no live peer, so it cannot reach the joined
/// state. This case therefore proves the row alone. The live case
/// `fresh_after_move_rejoins` proves the rejoin on the fixture tailnet.
///
/// Falsification: name `networks.json` in the `IdentityV1` error and remove
/// it with the other three. The profile row then vanishes and the case goes
/// RED.
#[test]
fn fresh_after_move() {
    let tmp = TempDir::new().expect("the data directory must exist");
    plant_v1_identity(tmp.path());
    plant_v1_trust(tmp.path());
    plant_paths(tmp.path());
    plant_networks(tmp.path());

    // The move of the three items, as the refusal asks for it.
    std::fs::rename(identity_dir(tmp.path()), tmp.path().join("identity-moved"))
        .expect("the identity directory must move");
    std::fs::rename(
        tmp.path().join("trust.json"),
        tmp.path().join("trust-moved.json"),
    )
    .expect("the trust file must move");
    std::fs::rename(
        tmp.path().join("paths.json"),
        tmp.path().join("paths-moved.json"),
    )
    .expect("the path file must move");

    let _service = ServiceProcess::start(tmp.path());

    let table = identity_table(tmp.path());
    assert_eq!(
        table["schema_version"].as_integer(),
        Some(2),
        "the start must create a version 2 identity: {table}"
    );
    assert_eq!(table["signer"].as_str(), Some("software"));

    let output = lptr_cmd(tmp.path())
        .env("LC_ALL", "C")
        .args(["network", "list"])
        .timeout(Duration::from_secs(20))
        .output()
        .expect("network list must run");
    assert!(output.status.success(), "network list must succeed");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    assert!(
        stdout
            .lines()
            .any(|line| line.split_whitespace().next() == Some("et-kept-001")),
        "the kept profile must hold its row: {stdout}"
    );
}

/// A fresh start after the move rejoins the saved network profile.
///
/// A first service joins the fixture tailnet and reaches the joined state.
/// The user then meets the version 1 refusal and moves the three named
/// items away. The next start creates a version 2 identity, and the saved
/// profile joins the tailnet again with its own address.
///
/// The rejoin needs a live control server, so this case runs on the
/// headscale fixture. The fast case `fresh_after_move` keeps the row check
/// of the normal suite.
///
/// Falsification: drop the `rejoin_saved_profiles` call from the service
/// start in `lptr/src/main.rs`. The profile then stays in the registry
/// without a stack. The observed failure at the bound is:
/// `the saved profile must join the tailnet again: ... left:
/// Some("joining") right: Some("joined")`.
#[cfg(feature = "net-tailscale")]
#[test]
#[ignore = "requires the headscale fixture; included in the VM acceptance run"]
fn fresh_after_move_rejoins() {
    let fixture = HeadscaleFixture::start();
    let tmp = TempDir::new().expect("the data directory must exist");

    // The first service joins the tailnet and reaches the joined state.
    // Its profile is the one that must come back after the move.
    let first_address = {
        let _service = ServiceProcess::start(tmp.path());
        join_one(
            tmp.path(),
            REJOIN_PROFILE,
            "node-fresh",
            &fixture.url,
            &fixture.key1,
        );
        let view = wait_for_joined(tmp.path(), REJOIN_PROFILE, JOIN_BOUND);
        assert_eq!(
            common::detail_field(&view, "State").as_deref(),
            Some("joined"),
            "the first service must join the fixture tailnet: {view}"
        );
        common::detail_field(&view, "IPs")
            .unwrap_or_else(|| panic!("the joined profile must carry an address: {view}"))
    };
    assert!(
        first_address.contains(TAILNET_PREFIX),
        "the first address must come from the tailnet range: {first_address}"
    );

    // The user meets the version 1 refusal on the next start.
    plant_v1_identity(tmp.path());
    plant_v1_trust(tmp.path());
    plant_paths(tmp.path());
    let refused = run_service(tmp.path(), "C");
    assert!(
        !refused.status.success(),
        "a version 1 identity must refuse the start"
    );

    // The move of the three items, as the refusal asks for it.
    std::fs::rename(identity_dir(tmp.path()), tmp.path().join("identity-moved"))
        .expect("the identity directory must move");
    std::fs::rename(
        tmp.path().join("trust.json"),
        tmp.path().join("trust-moved.json"),
    )
    .expect("the trust file must move");
    std::fs::rename(
        tmp.path().join("paths.json"),
        tmp.path().join("paths-moved.json"),
    )
    .expect("the path file must move");

    // The next start creates a fresh identity and rejoins the profile.
    let _service = ServiceProcess::start(tmp.path());
    let table = identity_table(tmp.path());
    assert_eq!(
        table["schema_version"].as_integer(),
        Some(2),
        "the start must create a version 2 identity: {table}"
    );

    let view = wait_for_joined(tmp.path(), REJOIN_PROFILE, JOIN_BOUND);
    assert_eq!(
        common::detail_field(&view, "State").as_deref(),
        Some("joined"),
        "the saved profile must join the tailnet again: {view}"
    );
    let address = common::detail_field(&view, "IPs")
        .unwrap_or_else(|| panic!("the rejoined profile must carry an address: {view}"));
    assert!(
        address.contains(TAILNET_PREFIX),
        "the rejoined address must come from the tailnet range: {address}"
    );
}

/// Poll `network show` until the profile reports the joined state.
///
/// Returns the last view of the command. The caller reads the state word
/// and the address from it.
#[cfg(feature = "net-tailscale")]
fn wait_for_joined(data_dir: &Path, name: &str, bound: Duration) -> String {
    let deadline = Instant::now() + bound;
    loop {
        let output = lptr_cmd(data_dir)
            .env("LC_ALL", "C")
            .args(["network", "show", name])
            .timeout(Duration::from_secs(20))
            .output()
            .expect("network show must run");
        let view = String::from_utf8_lossy(&output.stdout).into_owned();
        if common::detail_field(&view, "State").as_deref() == Some("joined") {
            return view;
        }
        if Instant::now() >= deadline {
            return view;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// An identity of another signer refuses the start.
///
/// The file names a signer that this program cannot build. The service says
/// that the identity needs the program that created it, and it creates no
/// identity.
///
/// Falsification: fall back to the software signer for an unknown signer
/// name in `FileKeyStore::load`. The start then succeeds and the case goes
/// RED.
#[test]
fn signer_unavailable() {
    let tmp = TempDir::new().expect("the data directory must exist");
    plant_other_signer(tmp.path(), "secure-enclave");

    let before = std::fs::read(identity_file(tmp.path())).expect("the planted file must exist");
    let files_before = identity_files(tmp.path());

    let output = run_service(tmp.path(), "C");
    assert!(
        !output.status.success(),
        "an identity of another signer must refuse the start"
    );
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert!(
        stderr.contains("secure-enclave"),
        "the refusal must name the signer: {stderr}"
    );
    assert!(
        stderr.contains("needs the program that created it"),
        "the refusal must send the user to that program: {stderr}"
    );

    let after = std::fs::read(identity_file(tmp.path())).expect("the planted file must stay");
    assert_eq!(before, after, "the refusal must not touch the file");
    assert_eq!(
        files_before,
        identity_files(tmp.path()),
        "the refusal must create no identity"
    );
    assert!(
        !String::from_utf8_lossy(&after).contains("private_key_pkcs8"),
        "the refusal must write no private key"
    );
}

// ---------------------------------------------------------------------------
// The catalog
// ---------------------------------------------------------------------------

/// The identity messages of the CLI come from the catalog of the locale.
/// The start refusals of the Service are English lines of its log under
/// every locale.
///
/// The German catalog answers `point self` under a German locale. The
/// English catalog answers it under an unsupported locale. The version 1
/// refusal and the signer refusal are each one English `error` line. The
/// case reads them under a German and an unsupported locale.
///
/// Falsification: render the residency word with a fixed English string in
/// `point self`. The German word assertion then goes RED. Resolve an
/// unsupported locale to German in `resolve_locale`. The English fallback
/// assertion then goes RED. Render the
/// refusal with the catalog of the locale in `log_service_error`. The
/// German run then prints German text, and the test goes RED.
#[test]
fn localized() {
    // The residency word of a running service.
    let fresh = TempDir::new().expect("the data directory must exist");
    let _service = ServiceProcess::start(fresh.path());
    let german_self = lptr_cmd(fresh.path())
        .env("LC_ALL", "de_DE.UTF-8")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .args(["point", "self"])
        .timeout(Duration::from_secs(20))
        .output()
        .expect("point self must run");
    let text = String::from_utf8_lossy(&german_self.stdout).into_owned();
    assert!(
        text.contains("Schlüsselresidenz:  Software"),
        "the German view must hold the residency line: {text}"
    );
    // An unsupported locale falls back to the English catalog.
    let fallback_self = lptr_cmd(fresh.path())
        .env("LC_ALL", "fi_FI.UTF-8")
        .env_remove("LC_MESSAGES")
        .env_remove("LANG")
        .args(["point", "self"])
        .timeout(Duration::from_secs(20))
        .output()
        .expect("point self must run");
    let text = String::from_utf8_lossy(&fallback_self.stdout).into_owned();
    assert!(
        fallback_self.status.success(),
        "point self must succeed under fi_FI: {text}"
    );
    assert!(
        text.contains("Key residency:  software") && !text.contains("Schlüsselresidenz"),
        "the unsupported locale must give the English residency line: {text}"
    );

    // The version 1 refusal and the signer refusal.
    let old = TempDir::new().expect("the data directory must exist");
    plant_v1_identity(old.path());
    plant_v1_trust(old.path());
    let other = TempDir::new().expect("the data directory must exist");
    plant_other_signer(other.path(), "secure-enclave");
    let cases = [
        (
            old.path(),
            "ERROR service stopped: the identity is in the retired version 1 form. ",
            "nicht mehr unterstützte Form der Version 1",
        ),
        (
            other.path(),
            "This identity needs the program that created it.",
            "benötigt das Programm, das sie erstellt hat",
        ),
    ];
    for (data_dir, english, german) in cases {
        for locale in ["de_DE.UTF-8", "fi_FI.UTF-8"] {
            let output = run_service(data_dir, locale);
            assert!(!output.status.success(), "{locale}: the start is refused");
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            let errors: Vec<&str> = stderr
                .lines()
                .filter(|line| line.contains(" ERROR service stopped: "))
                .collect();
            assert_eq!(errors.len(), 1, "{locale}: one error line: {stderr}");
            assert!(
                errors[0].contains(english),
                "{locale}: the English refusal line: {}",
                errors[0]
            );
            assert!(
                !stderr.contains(german) && !stderr.contains("Fehler"),
                "{locale}: no German text: {stderr}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// The key never leaves the service
// ---------------------------------------------------------------------------

/// No private key appears in the output, the log, or an answer of the
/// service.
///
/// The case runs `point self`, a full link, and a ping at the debug log
/// level. It reads every line of every command and the whole log of both
/// services. It also reads every byte that the two services sent over their
/// local socket. The private key of neither Device may appear.
///
/// The scan covers five forms of the key. Four forms are written: base64,
/// hexadecimal, base32, and the decimal list. The fifth form is the raw
/// bytes. Every capture stays a byte string. A lossy conversion can drop a
/// raw key byte, and a line reader stops at the first byte that is not
/// UTF-8.
///
/// Both services start on an empty directory, so the creation path of the
/// store is the one under test.
///
/// The case stops both services and joins their reader threads before it
/// reads their logs. The tail of a log arrives only after the process
/// closes its pipe.
///
/// Falsification: write the new PKCS#8 document to the standard error with
/// `stderr().write_all` in `FileKeyStore::create`. The raw scan of the
/// service log then goes RED.
///
/// Falsification of the drain: write the identity file to the standard
/// error at the end of `cmd_service_run`, after `rt.shutdown_timeout`. The
/// key material is then the tail of the stream, and the base64 scan of the
/// service log goes RED.
///
/// Falsification of the poll capture: give the row of the request list the
/// key of the service in `handle_grant_requests`, and write that name to
/// the standard error alone in `print_grant_requests`. The scan of the
/// poll then goes RED, and no other capture of the case holds the name.
#[test]
#[ignore = "requires a running DNS-SD daemon; included in the VM acceptance run"]
fn lan_no_key_leak() {
    let tmp_a = TempDir::new().expect("the data directory must exist");
    let tmp_b = TempDir::new().expect("the data directory must exist");

    let mut service_a = ServiceProcess::builder(tmp_a.path())
        .env("RUST_LOG", "debug")
        .start();
    let mut service_b = ServiceProcess::builder(tmp_b.path())
        .env("RUST_LOG", "debug")
        .start();

    // Every command of the case runs against a proxy. The case then reads
    // the answers of the service as bytes, not only as rendered output.
    let mut proxy_a = IpcProxy::start(tmp_a.path());
    let mut proxy_b = IpcProxy::start(tmp_b.path());

    // Give the discovery of both services time to publish.
    std::thread::sleep(Duration::from_secs(4));

    // Every capture stays a byte string. The scan reads the bytes, and it
    // reads a lossy text of the same bytes for the written forms.
    let mut captures: Vec<(String, Vec<u8>)> = Vec::new();
    for (index, dir) in [proxy_a.dir(), proxy_b.dir()].into_iter().enumerate() {
        let output = lptr_cmd(dir)
            .env("LC_ALL", "C")
            .args(["point", "self"])
            .timeout(Duration::from_secs(20))
            .output()
            .expect("point self must run");
        assert!(output.status.success(), "point self must succeed");
        captures.push((
            format!("the point self output of service {index}"),
            output.stdout,
        ));
        captures.push((
            format!("the point self errors of service {index}"),
            output.stderr,
        ));
    }

    let id_b = self_device_id(proxy_b.dir());
    let run = drive_link(proxy_a.dir(), proxy_b.dir(), &id_b, None, Pick::True);
    assert!(
        run.request.success(),
        "the link must complete: {}",
        run.request.stderr_text()
    );
    assert!(
        run.allow.success(),
        "the target must complete the link: {}",
        run.allow.stderr_text()
    );
    captures.push((
        "the output of control request".to_string(),
        run.request.stdout_bytes.clone(),
    ));
    captures.push((
        "the errors of control request".to_string(),
        run.request.stderr_bytes.clone(),
    ));
    captures.push((
        "the output of grant allow".to_string(),
        run.allow.stdout_bytes.clone(),
    ));
    captures.push((
        "the errors of grant allow".to_string(),
        run.allow.stderr_bytes.clone(),
    ));
    captures.push((
        "the request view of the target".to_string(),
        run.requests_view.clone().into_bytes(),
    ));
    // Every call of the poll for the inbound request, on both streams.
    // The driver keeps the raw bytes of each call. The scan then covers a
    // call that found nothing. It also covers a byte that is not UTF-8.
    captures.extend(run.request_polls);

    let ping = lptr_cmd(proxy_a.dir())
        .env("LC_ALL", "C")
        .args(["point", "ping", &id_b])
        .timeout(Duration::from_secs(60))
        .output()
        .expect("point ping must run");
    assert!(
        ping.status.success(),
        "the ping must succeed: {}",
        String::from_utf8_lossy(&ping.stderr)
    );
    captures.push(("the output of point ping".to_string(), ping.stdout));
    captures.push(("the errors of point ping".to_string(), ping.stderr));

    // The service log of both ends, at the debug level. The proxy adds
    // every byte that each service sent over its local socket.
    //
    // Each service stops before the case reads its log. The stop closes
    // the write end of both pipes, and the reader threads then reach the
    // end of the stream. A read before the stop can miss the tail of the
    // log. The same rule holds for the recorded answers of the proxy.
    for (index, service) in [&mut service_a, &mut service_b].into_iter().enumerate() {
        let capture = service.stop_and_collect();
        captures.push((format!("the log of service {index}"), capture.stdout));
        captures.push((format!("the errors of service {index}"), capture.stderr));
    }
    for (index, proxy) in [&mut proxy_a, &mut proxy_b].into_iter().enumerate() {
        captures.push((
            format!("the answers of service {index}"),
            proxy.stop_and_collect(),
        ));
    }

    let keys = [
        identity_bytes(tmp_a.path(), "private_key_pkcs8"),
        identity_bytes(tmp_b.path(), "private_key_pkcs8"),
    ];
    for key in &keys {
        for (label, capture) in &captures {
            assert_no_key(capture, key, label);
        }
    }
}

/// Assert that a capture holds a key in none of five forms.
///
/// Four forms are written text: base64, base32 without padding,
/// hexadecimal, and the decimal list of `Debug`. The fifth form is the raw
/// bytes. The text forms come from a lossy conversion of the capture. The
/// raw form comes from the bytes themselves, because a lossy conversion can
/// drop a raw key byte.
fn assert_no_key(capture: &[u8], key: &[u8], label: &str) {
    let text = String::from_utf8_lossy(capture);
    let lower = text.to_ascii_lowercase();
    let base64 = BASE64.encode(key);
    let base32 = BASE32_NOPAD.encode(key).to_ascii_lowercase();
    let hex: String = key.iter().map(|byte| format!("{byte:02x}")).collect();
    let decimal = format!("{key:?}");

    assert!(!text.contains(&base64), "{label} must hold no base64 key");
    assert!(!lower.contains(&base32), "{label} must hold no base32 key");
    assert!(
        !lower.contains(&hex),
        "{label} must hold no hexadecimal key"
    );
    assert!(!text.contains(&decimal), "{label} must hold no decimal key");
    assert!(
        !holds_bytes(capture, key),
        "{label} must hold no raw key byte"
    );
}

/// Report whether a byte sequence holds another one.
fn holds_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

// ---------------------------------------------------------------------------
// The recording proxy
// ---------------------------------------------------------------------------

/// A recording proxy in front of the local socket of one service.
///
/// The proxy binds a socket of its own in a directory of its own. A command
/// that runs against that directory reaches the service through the proxy.
/// The proxy keeps every byte that the service sent back.
struct IpcProxy {
    /// The directory that holds the proxy socket.
    dir: TempDir,
    /// Every byte that the service sent to a command.
    replies: Arc<Mutex<Vec<u8>>>,
    /// The stop flag of the accept loop.
    stop: Arc<AtomicBool>,
    /// One recorder thread per accepted connection.
    recorders: Recorders,
    /// The accept loop, until the stop takes it.
    accepter: Option<std::thread::JoinHandle<()>>,
}

/// The recorder threads of one proxy, one per accepted connection.
type Recorders = Arc<Mutex<Vec<std::thread::JoinHandle<()>>>>;

impl IpcProxy {
    /// Start a proxy in front of the socket of one service.
    fn start(service_dir: &Path) -> Self {
        let dir = TempDir::new().expect("the proxy directory must exist");
        let listener =
            UnixListener::bind(dir.path().join("lptr.sock")).expect("the proxy socket must bind");
        listener
            .set_nonblocking(true)
            .expect("the proxy socket must poll");

        let replies = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let recorders: Recorders = Arc::new(Mutex::new(Vec::new()));
        let target = service_dir.join("lptr.sock");
        let thread_replies = Arc::clone(&replies);
        let thread_stop = Arc::clone(&stop);
        let thread_recorders = Arc::clone(&recorders);

        let accepter = std::thread::spawn(move || {
            while !thread_stop.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((client, _)) => {
                        client
                            .set_nonblocking(false)
                            .expect("the accepted socket must block");
                        forward(
                            client,
                            &target,
                            Arc::clone(&thread_replies),
                            &thread_recorders,
                        );
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            dir,
            replies,
            stop,
            recorders,
            accepter: Some(accepter),
        }
    }

    /// The directory that a command uses to reach this proxy.
    fn dir(&self) -> &Path {
        self.dir.path()
    }

    /// Stop the proxy and return every recorded byte of the service.
    ///
    /// The call stops the accept loop and joins every recorder thread.
    /// Each thread ends when the service closes its side of that
    /// connection. A read before the join can miss the tail of an answer.
    fn stop_and_collect(&mut self) -> Vec<u8> {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.accepter.take() {
            common::join_reader(handle, "proxy accept loop");
        }
        let handles: Vec<std::thread::JoinHandle<()>> = self
            .recorders
            .lock()
            .unwrap_or_else(|held| held.into_inner())
            .drain(..)
            .collect();
        for handle in handles {
            common::join_reader(handle, "proxy recorder");
        }
        self.replies
            .lock()
            .unwrap_or_else(|held| held.into_inner())
            .clone()
    }
}

impl Drop for IpcProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Forward one accepted connection to the service and record the answers.
///
/// The recorder thread of the answer direction joins `recorders`. The
/// caller joins it before it reads the recorded bytes.
fn forward(client: UnixStream, target: &Path, replies: Arc<Mutex<Vec<u8>>>, recorders: &Recorders) {
    let Ok(service) = UnixStream::connect(target) else {
        return;
    };
    let (Ok(client_out), Ok(service_out)) = (client.try_clone(), service.try_clone()) else {
        return;
    };

    // The command to the service.
    std::thread::spawn(move || {
        copy_stream(client, service_out, None);
    });
    // The answer of the service to the command.
    let recorder = std::thread::spawn(move || {
        copy_stream(service, client_out, Some(replies));
    });
    if let Ok(mut kept) = recorders.lock() {
        kept.push(recorder);
    }
}

/// Copy one direction of a connection and record it when asked.
fn copy_stream(mut from: UnixStream, mut to: UnixStream, record: Option<Arc<Mutex<Vec<u8>>>>) {
    let mut buffer = [0u8; 8192];
    loop {
        let read = match from.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(count) => count,
        };
        if let Some(sink) = record.as_ref()
            && let Ok(mut kept) = sink.lock()
        {
            kept.extend_from_slice(&buffer[..read]);
        }
        if to.write_all(&buffer[..read]).is_err() {
            break;
        }
    }
    let _ = to.shutdown(std::net::Shutdown::Write);
}
