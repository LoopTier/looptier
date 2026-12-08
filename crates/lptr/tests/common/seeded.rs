//! Helpers of the cases that seed link records and read the list
//! commands.
//!
//! A case writes the trust file of each Point with both direction
//! markers, runs `lptr` in the C locale, and reads the debug records of
//! a service to see a Session open or close.

use super::{ServiceProcess, lptr_cmd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// The bound of one short command of these cases.
#[allow(dead_code)]
pub const COMMAND_BOUND: Duration = Duration::from_secs(90);

/// How long a service may take to see a Point of the local network.
#[allow(dead_code)]
pub const DISCOVERY_BUDGET: Duration = Duration::from_secs(30);

/// The time of the seeded record fields (Unix seconds).
const SEEDED_AT: u64 = 1_789_000_000;

/// The markers of one seeded record.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub struct Markers {
    /// The grant time, when the recorded Point controls this Point.
    pub grant: Option<u64>,
    /// The link time, when this Point controls the recorded Point.
    pub link: Option<u64>,
}

/// Read the full Device ID and the public key of one data directory.
///
/// The value derives from the public key of the identity file. The
/// service reports the same value, because it derives the ID the same
/// way.
#[allow(dead_code)]
pub fn identity_id(data_dir: &Path) -> (String, String) {
    let text = std::fs::read_to_string(data_dir.join("identity").join("identity.toml"))
        .expect("the identity file must exist");
    let table: toml::Table = text.parse().expect("the identity file must be TOML");
    let key = table["public_key_spki"]
        .as_str()
        .expect("the identity file must hold the public key")
        .to_string();
    let spki = data_encoding::BASE64
        .decode(key.as_bytes())
        .expect("the public key must be base64");
    let id = lptr_identity::DeviceId::from_spki(&spki).full();
    (id, key)
}

/// The display name of a seeded record.
#[allow(dead_code)]
pub const SEEDED_NAME: &str = "peer";

/// A display name that no terminal must receive as it stands.
///
/// The name holds the escape character of a terminal. It also holds
/// an override of the writing direction, a line break, and a Chinese
/// character. That Chinese character takes two columns.
///
/// The link flow refuses such a name. A record of an older store can
/// still hold one. No guard reads a record on the way to a table.
#[allow(dead_code)]
pub const UNSAFE_PEER_NAME: &str = "desk\u{1b}[31m\u{202e}A\n名";

/// The visible form of [`UNSAFE_PEER_NAME`] in a row of a table.
///
/// The line break stands as one space, so the row keeps one line.
#[allow(dead_code)]
pub const VISIBLE_ROW_NAME: &str = "desk\\x1b[31m\\u{202e}A 名";

/// The visible form of [`UNSAFE_PEER_NAME`] in a field of a command.
///
/// The line break stands as its escape, so the field keeps one line.
#[allow(dead_code)]
pub const VISIBLE_FIELD_NAME: &str = "desk\\x1b[31m\\u{202e}A\\n名";

/// A route address that no terminal must receive as it stands.
///
/// A route hint of the store holds the address. The hint comes from a
/// Session or from the claim of a peer, so a peer can name it. The
/// value holds the escape character of a terminal. It also holds an
/// override of the writing direction, a line break, and a Chinese
/// character.
#[allow(dead_code)]
pub const UNSAFE_PEER_ADDRESS: &str = "100.64.0.2\u{1b}[31m\u{202e}A\n名";

/// The visible form of [`UNSAFE_PEER_ADDRESS`] in a row of a table.
#[allow(dead_code)]
pub const VISIBLE_ROW_ADDRESS: &str = "100.64.0.2\\x1b[31m\\u{202e}A 名";

/// The visible form of [`UNSAFE_PEER_ADDRESS`] in a field of a command.
#[allow(dead_code)]
pub const VISIBLE_FIELD_ADDRESS: &str = "100.64.0.2\\x1b[31m\\u{202e}A\\n名";

/// The two characters of the unsafe values that a terminal runs.
///
/// The line break of such a value carries its own check: a row that
/// holds it counts as two lines.
#[allow(dead_code)]
pub const UNSAFE_NAME_CHARACTERS: [char; 2] = ['\u{1b}', '\u{202e}'];

/// The width of one text in the columns of a terminal.
#[allow(dead_code)]
pub fn width_of(text: &str) -> usize {
    unicode_width::UnicodeWidthStr::width(text)
}

/// The width of the start of one line before a cell.
///
/// The answer names the column where that cell starts. Two lines of
/// one table answer the same value for the same column.
#[allow(dead_code)]
pub fn column_start_of(line: &str, cell: &str) -> usize {
    let index = line
        .find(cell)
        .unwrap_or_else(|| panic!("the line must hold the cell {cell}: {line}"));
    width_of(&line[..index])
}

/// Write a trust file with one record for each named Point.
///
/// Each entry names the data directory of a Point and the markers of
/// its record. Every record carries the same display name. The file
/// keeps the mode of the store. The call returns the Device ID of each
/// Point in the order of the entries.
#[allow(dead_code)]
pub fn write_trust(data_dir: &Path, entries: &[(&Path, Markers)]) -> Vec<String> {
    let named: Vec<(&Path, Markers, &str)> = entries
        .iter()
        .map(|(dir, markers)| (*dir, *markers, SEEDED_NAME))
        .collect();
    write_trust_named(data_dir, &named)
}

/// Write a trust file whose records carry chosen display names.
///
/// Each entry names the data directory of a Point. It also names the
/// markers and the display name of its record. A name that a peer
/// chose reaches the store this way, and no guard of the link flow
/// reads it.
#[allow(dead_code)]
pub fn write_trust_named(data_dir: &Path, entries: &[(&Path, Markers, &str)]) -> Vec<String> {
    let mut ids = Vec::new();
    let mut peers = Vec::new();
    for (peer_dir, markers, name) in entries {
        let (id, key) = identity_id(peer_dir);
        let mut record = serde_json::json!({
            "device_id": id,
            "public_key_spki": key,
            "display_name": name,
            "linked_at": SEEDED_AT,
            "last_seen": SEEDED_AT,
        });
        if let Some(at) = markers.grant {
            record["control_grant"] = serde_json::json!({
                "controller_id": id,
                "granted_at": at,
                "capabilities": [],
            });
        }
        if let Some(since) = markers.link {
            record["control_link"] = serde_json::json!({ "since": since });
        }
        peers.push(record);
        ids.push(id);
    }
    let file = serde_json::json!({ "schema_version": 3, "peers": peers });
    let path = data_dir.join("trust.json");
    std::fs::write(
        &path,
        serde_json::to_string(&file).expect("the records must serialize"),
    )
    .expect("the trust file must be written");
    let mut mode = std::fs::metadata(&path)
        .expect("the trust file must exist")
        .permissions();
    mode.set_mode(0o600);
    std::fs::set_permissions(&path, mode).expect("the trust file must hold the store mode");
    ids
}

/// Run one `lptr` command in the C locale and return its end.
#[allow(dead_code)]
pub fn run_lptr(data_dir: &Path, args: &[&str]) -> std::process::Output {
    lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .args(args)
        .timeout(COMMAND_BOUND)
        .output()
        .expect("the command must run")
}

/// Return stdout and stderr of a command as text.
#[allow(dead_code)]
pub fn texts(output: &std::process::Output) -> (String, String) {
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Run one `--json` command that must succeed and parse its output.
#[allow(dead_code)]
pub fn run_json(data_dir: &Path, args: &[&str]) -> serde_json::Value {
    let output = run_lptr(data_dir, args);
    let (stdout, stderr) = texts(&output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{args:?} must succeed: {stdout} {stderr}"
    );
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("{args:?} must print JSON: {e}: {stdout}"))
}

/// Return the sorted keys of one JSON object.
#[allow(dead_code)]
pub fn keys_of(value: &serde_json::Value) -> Vec<String> {
    let mut keys: Vec<String> = value
        .as_object()
        .unwrap_or_else(|| panic!("the value must be an object: {value}"))
        .keys()
        .cloned()
        .collect();
    keys.sort();
    keys
}

/// Start a service that writes its debug records.
///
/// The records hold the lines of the Session lifecycle. A case reads
/// them to see a Session open or close.
#[allow(dead_code)]
pub fn debug_service(data_dir: &Path) -> ServiceProcess {
    ServiceProcess::builder(data_dir)
        .env("RUST_LOG", "debug")
        .start()
}

/// Wait until a service reports a Point of the local network.
#[allow(dead_code)]
pub fn wait_for_discovery(service: &ServiceProcess, peer_id: &str) {
    let line = format!(
        "discovered: {}",
        &peer_id[..lptr_identity::device_id::SHORT_LEN]
    );
    assert!(
        service.wait_for_log_line(&line, DISCOVERY_BUDGET).is_some(),
        "the service must see {line} inside {DISCOVERY_BUDGET:?}"
    );
}

/// Return the first log line that holds both texts.
#[allow(dead_code)]
pub fn log_line_with(service: &ServiceProcess, event: &str, peer_id: &str) -> Option<String> {
    let short = &peer_id[..lptr_identity::device_id::SHORT_LEN];
    service
        .captured_stdout()
        .into_iter()
        .chain(service.captured_stderr())
        .find(|line| line.contains(event) && line.contains(short))
}

/// Wait for a log line that holds both texts, up to the bound.
#[allow(dead_code)]
pub fn wait_for_log_with(
    service: &ServiceProcess,
    event: &str,
    peer_id: &str,
    bound: Duration,
) -> Option<String> {
    let deadline = Instant::now() + bound;
    loop {
        if let Some(line) = log_line_with(service, event, peer_id) {
            return Some(line);
        }
        if Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Return the table row of one Point in the output of a list command.
#[allow(dead_code)]
pub fn row_of<'a>(stdout: &'a str, peer_id: &str) -> &'a str {
    let short = &peer_id[..lptr_identity::device_id::SHORT_LEN];
    stdout
        .lines()
        .find(|line| line.starts_with(short))
        .unwrap_or_else(|| panic!("the list must hold a row of {short}: {stdout}"))
}
