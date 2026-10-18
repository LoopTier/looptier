//! The shared EasyTier fixture of the CLI tests.
//!
//! Two or three Services on one host form one EasyTier network over
//! loopback. The seed binds the listener of the lane, and each joiner
//! dials it. The fixture gives the addresses, the seed port of the
//! lane, the add helper, the state poll, and the readers of the
//! command output.

#![allow(dead_code)]

use super::lptr_cmd;
use std::path::Path;
use std::time::Duration;

/// The virtual address of the seed profile.
pub const SEED_ADDR: &str = "198.51.100.1";

/// The virtual address of the joiner profile.
pub const JOIN_ADDR: &str = "198.51.100.2";

/// The virtual address of a second joiner profile.
pub const THIRD_ADDR: &str = "198.51.100.3";

/// The seed port of the embedded stack without a lane port.
///
/// The value matches the listener port of the embedded stack. It is
/// not the EasyTier default port 11010, which a local EasyTier tool
/// can already own on a validation host.
const DEFAULT_SEED_PORT: u16 = 21010;

/// The variable that carries the seed port of a test lane.
///
/// The service process of a test reads the same variable under the
/// `easytier-test-hooks` feature. The runner sets it per lane, so two
/// lanes never share one seed port.
pub const SEED_PORT_VAR: &str = "LPTR_TEST_EASYTIER_SEED_PORT";

/// The seed port of this lane.
///
/// The port comes from [`SEED_PORT_VAR`], else it is 21010. One
/// process owns the port at a time. The test runner gives each case
/// its own process, so no two cases of one binary share the port.
pub fn seed_port() -> u16 {
    std::env::var(SEED_PORT_VAR)
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(DEFAULT_SEED_PORT)
}

/// The dial URL of the seed of this lane.
pub fn seed_url() -> String {
    format!("tcp://127.0.0.1:{}", seed_port())
}

/// Wait until the seed listener of this lane accepts a connection.
///
/// The stack binds the listener after the add command returns, so the
/// check polls once per second.
pub fn wait_for_listener(secs: u64) -> bool {
    for _ in 0..secs {
        if std::net::TcpStream::connect(("127.0.0.1", seed_port())).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}

/// Run `network add easytier` with a peer list and return the output.
///
/// An empty `peers` list makes the profile the seed. The secret goes
/// in over stdin.
pub fn try_add_profile(
    data_dir: &Path,
    name: &str,
    network_id: &str,
    secret: &str,
    address: &str,
    peers: &[&str],
) -> std::process::Output {
    let mut args = vec![
        "network",
        "add",
        "easytier",
        "--name",
        name,
        "--network-id",
        network_id,
        "--secret-stdin",
        "--address",
        address,
    ];
    for url in peers {
        args.push("--peer");
        args.push(url);
    }
    lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .args(&args)
        .write_stdin(format!("{secret}\n"))
        .timeout(Duration::from_secs(60))
        .output()
        .expect("the add must run")
}

/// Run `network add easytier` with a peer list and require success.
pub fn add_profile(
    data_dir: &Path,
    name: &str,
    network_id: &str,
    secret: &str,
    address: &str,
    peers: &[&str],
) {
    let output = try_add_profile(data_dir, name, network_id, secret, address, peers);
    assert!(
        output.status.success(),
        "the join of {name} must succeed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Run one network management command and return its output.
pub fn network_command(data_dir: &Path, args: &[&str]) -> std::process::Output {
    lptr_cmd(data_dir)
        .env("LC_ALL", "C")
        .arg("network")
        .args(args)
        .timeout(Duration::from_secs(60))
        .output()
        .expect("the network command must run")
}

/// Run `network show <name> --json` and return the document.
///
/// The answer is `None` when the command fails or prints no document.
pub fn show_json(data_dir: &Path, name: &str) -> Option<serde_json::Value> {
    let output = network_command(data_dir, &["show", name, "--json"]);
    if !output.status.success() {
        return None;
    }
    serde_json::from_slice(&output.stdout).ok()
}

/// The state word of `network show --json`, or an empty string.
pub fn shown_state(document: &serde_json::Value) -> String {
    document
        .get("state")
        .and_then(|value| value.as_str())
        .unwrap_or_default()
        .to_string()
}

/// Poll `network show --json` until the state is one of `accepted`.
///
/// The poll runs once per second for `secs` seconds, the bound of
/// the spec for a state readback. The answer is the last document.
pub fn wait_for_state(
    data_dir: &Path,
    name: &str,
    accepted: &[&str],
    secs: u64,
) -> Option<serde_json::Value> {
    let mut last = None;
    for _ in 0..secs {
        if let Some(document) = show_json(data_dir, name) {
            let state = shown_state(&document);
            last = Some(document);
            if accepted.contains(&state.as_str()) {
                return last;
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    last
}

/// Read the count of the `sessions closed: <N>` line of an output.
pub fn sessions_closed(stdout: &str) -> Option<u32> {
    stdout
        .lines()
        .find_map(|line| line.trim().strip_prefix("sessions closed:"))
        .and_then(|count| count.trim().parse().ok())
}

/// Read the entry of one profile from `networks.json` by its name.
pub fn registry_entry(data_dir: &Path, name: &str) -> Option<serde_json::Value> {
    let content = std::fs::read_to_string(data_dir.join("networks.json")).ok()?;
    let file: serde_json::Value = serde_json::from_str(&content).ok()?;
    file.get("profiles")?
        .as_array()?
        .iter()
        .find(|entry| entry.get("display_name").and_then(|v| v.as_str()) == Some(name))
        .cloned()
}

/// The peer URLs of one registry entry.
pub fn entry_peers(entry: &serde_json::Value) -> Vec<String> {
    entry
        .pointer("/params/peers")
        .and_then(|value| value.as_array())
        .map(|urls| {
            urls.iter()
                .filter_map(|url| url.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Poll `network peers <name>` until `address` appears, or not.
pub fn wait_for_peer_address(data_dir: &Path, name: &str, address: &str, secs: u64) -> bool {
    for _ in 0..secs {
        let output = network_command(data_dir, &["peers", name]);
        if String::from_utf8_lossy(&output.stdout).contains(address) {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}

/// Poll `network peers <name>` until `address` is gone, or not.
pub fn wait_for_peer_gone(data_dir: &Path, name: &str, address: &str, secs: u64) -> bool {
    for _ in 0..secs {
        let output = network_command(data_dir, &["peers", name]);
        if !String::from_utf8_lossy(&output.stdout).contains(address) {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}
