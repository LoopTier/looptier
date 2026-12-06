//! The key store and the relay source of a Tailcat profile.
//!
//! A Tailcat profile keeps its tunnel keys in `keys.json` in the state
//! folder of the profile. The file holds the node key of the tunnel
//! server, its pre-shared key, its relay region, and the check key. The
//! keys are secrets of the Point: no log line, no error text, and no
//! reply of the Service holds one.
//!
//! The file has mode 0600, and the folder has mode 0700. Each write goes
//! through a temporary file and one rename. A start reads the saved keys
//! and the saved region, so the token of the Point stays the same.

use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

/// The name of the key file in the state folder of a profile.
pub const KEYS_FILE: &str = "keys.json";

/// The version of the key file.
const KEYS_VERSION: u32 = 1;

/// The tunnel keys of one Tailcat profile, as the key file holds them.
///
/// The drop clears each key text. The debug form names no key.
#[derive(Serialize, Deserialize)]
pub struct TailcatKeys {
    /// The version of the file.
    v: u32,
    /// The text of the private node key of the tunnel server.
    node_key: String,
    /// The text of the pre-shared key of the tunnel server.
    psk: String,
    /// The number of the relay region of the tunnel server. It is
    /// absent until the first start picks the region.
    region: Option<i32>,
    /// The text of the private key of the relay check client.
    check_key: String,
}

impl TailcatKeys {
    /// The number of the saved relay region, if any.
    pub fn region(&self) -> Option<i32> {
        self.region
    }

    /// Whether the file form is complete: the version of this build and
    /// a text for each key.
    fn is_complete(&self) -> bool {
        self.v == KEYS_VERSION
            && !self.node_key.is_empty()
            && !self.psk.is_empty()
            && !self.check_key.is_empty()
    }
}

impl Drop for TailcatKeys {
    fn drop(&mut self) {
        self.node_key.zeroize();
        self.psk.zeroize();
        self.check_key.zeroize();
    }
}

impl std::fmt::Debug for TailcatKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailcatKeys")
            .field("v", &self.v)
            .field("region", &self.region)
            .finish_non_exhaustive()
    }
}

/// The relay source of the params of a Tailcat profile.
///
/// The params store the source under `relay`. An entry without the key
/// reads as `public`.
pub fn relay_of(params: Option<&serde_json::Value>) -> String {
    params
        .and_then(|p| p.get("relay"))
        .and_then(|v| v.as_str())
        .unwrap_or(lptr_ipc::RELAY_PUBLIC)
        .to_string()
}

/// Read the key file of the folder `dir`.
///
/// A missing file, a file that does not parse, and an incomplete file
/// each give `None`.
pub fn read_keys(dir: &Path) -> Option<TailcatKeys> {
    let text = Zeroizing::new(std::fs::read_to_string(dir.join(KEYS_FILE)).ok()?);
    let keys: TailcatKeys = serde_json::from_str(&text).ok()?;
    keys.is_complete().then_some(keys)
}

/// Read the saved relay region of the folder `dir`, if any.
pub fn read_region(dir: &Path) -> Option<i32> {
    read_keys(dir).and_then(|keys| keys.region)
}

/// Write the key file of the folder `dir`.
///
/// The file takes mode 0600 at its creation and lands by one rename. A
/// failed write leaves the old file and no temporary file. The error
/// text names no key.
fn write_keys(dir: &Path, keys: &TailcatKeys) -> Result<(), std::io::Error> {
    let text = Zeroizing::new(serde_json::to_string_pretty(keys)?);
    super::hints::replace_file(&dir.join(KEYS_FILE), text.as_bytes())
}

/// Give the folder `dir` mode 0700. The folder must exist.
#[cfg(feature = "net-tailcat")]
fn close_folder(dir: &Path) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Read the keys of the folder `dir`, or make and save new keys.
///
/// The folder must exist: the caller made it. The call gives the folder
/// mode 0700 first. A missing or a broken key file gives new keys with
/// no region.
#[cfg(feature = "net-tailcat")]
pub fn load_or_create(dir: &Path) -> Result<TailcatKeys, std::io::Error> {
    close_folder(dir)?;
    if let Some(keys) = read_keys(dir) {
        return Ok(keys);
    }
    let key_error = |e: lptr_transport::TransportError| std::io::Error::other(e.to_string());
    let (node_key, psk) = lptr_transport::tailcat::new_keys().map_err(key_error)?;
    let (check_key, _) = lptr_transport::tailcat::new_keys().map_err(key_error)?;
    let keys = TailcatKeys {
        v: KEYS_VERSION,
        node_key: node_key.as_str().to_string(),
        psk: psk.as_str().to_string(),
        region: None,
        check_key: check_key.as_str().to_string(),
    };
    write_keys(dir, &keys)?;
    Ok(keys)
}

/// The node configuration of the keys and the relay source.
///
/// The source `public` starts on the saved region, or picks one. Any
/// other source is the host name of a relay server of the user.
#[cfg(feature = "net-tailcat")]
pub fn node_config(keys: &TailcatKeys, relay: &str) -> lptr_transport::tailcat::TailcatConfig {
    use lptr_transport::tailcat::{TailcatConfig, TailcatRelay, host_region};
    let relay = if relay == lptr_ipc::RELAY_PUBLIC {
        TailcatRelay::Public {
            region_id: keys.region,
        }
    } else {
        TailcatRelay::Region(host_region(relay))
    };
    TailcatConfig {
        node_key: Zeroizing::new(keys.node_key.clone()),
        psk: Zeroizing::new(keys.psk.clone()),
        check_key: Zeroizing::new(keys.check_key.clone()),
        relay,
    }
}

/// Save the relay region of a started tunnel server.
///
/// The call writes the file only when the region changed. The write
/// fails when the folder is gone, so a removed profile gets no file.
pub fn save_region(dir: &Path, keys: &mut TailcatKeys, region: i32) -> Result<(), std::io::Error> {
    if keys.region == Some(region) {
        return Ok(());
    }
    keys.region = Some(region);
    write_keys(dir, keys)
}

/// Start the node of a saved profile from its key file.
///
/// The call reads or makes the keys, starts the tunnel server, and saves
/// the region of the server. It blocks up to the bound of the start. The
/// error text names no key.
#[cfg(feature = "net-tailcat")]
pub fn start_saved(
    dir: &Path,
    relay: &str,
) -> Result<lptr_transport::tailcat::TailcatNode, String> {
    let mut keys = load_or_create(dir).map_err(|e| format!("the key file: {e}"))?;
    let node = lptr_transport::tailcat::TailcatNode::start(&node_config(&keys, relay))
        .map_err(|e| e.to_string())?;
    save_region(dir, &mut keys, node.region_id()).map_err(|e| format!("the key file: {e}"))?;
    Ok(node)
}

#[cfg(all(test, feature = "net-tailcat"))]
mod tests {
    use super::*;

    /// The mode bits of a path.
    #[cfg(unix)]
    fn mode_of(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// The first load makes the key file with mode 0600 in a folder of
    /// mode 0700. The file holds the four values, and no temporary file
    /// stays. A second load reads the same keys. A saved region stays.
    ///
    /// Falsification: write the file with `std::fs::write` in
    /// `write_keys`. The file then has the mode of the umask, and the
    /// mode assertion goes RED.
    #[test]
    fn the_key_file_is_private_and_a_second_load_reads_the_same_keys() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("tailcat-01");
        std::fs::create_dir(&dir).unwrap();
        let mut first = load_or_create(&dir).unwrap();
        #[cfg(unix)]
        {
            assert_eq!(mode_of(&dir.join(KEYS_FILE)), 0o600, "the key file");
            assert_eq!(mode_of(&dir), 0o700, "the folder");
        }
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![KEYS_FILE.to_string()], "no temporary file");
        let file: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join(KEYS_FILE)).unwrap()).unwrap();
        for key in ["node_key", "psk", "check_key"] {
            assert!(
                file[key].as_str().is_some_and(|t| !t.is_empty()),
                "{key} holds a text"
            );
        }
        assert!(file["region"].is_null(), "no region before the first start");
        assert_ne!(first.node_key, first.check_key, "two separate keys");

        save_region(&dir, &mut first, 902).unwrap();
        let second = load_or_create(&dir).unwrap();
        assert_eq!(second.node_key, first.node_key);
        assert_eq!(second.psk, first.psk);
        assert_eq!(second.check_key, first.check_key);
        assert_eq!(second.region(), Some(902));
        assert_eq!(read_region(&dir), Some(902));
    }

    /// A broken key file gives new keys. The debug form names no key.
    #[test]
    fn a_broken_key_file_gives_new_keys_and_the_debug_form_names_no_key() {
        let tmp = tempfile::TempDir::new().unwrap();
        std::fs::write(tmp.path().join(KEYS_FILE), "{ not json").unwrap();
        let keys = load_or_create(tmp.path()).unwrap();
        assert!(keys.is_complete());
        let debug = format!("{keys:?}");
        assert!(!debug.contains(&keys.node_key), "{debug}");
        assert!(!debug.contains(&keys.psk), "{debug}");
        assert!(!debug.contains(&keys.check_key), "{debug}");
    }

    /// A relay source of the params reads as stored. An entry without
    /// the key reads as `public`.
    #[test]
    fn the_relay_source_defaults_to_public() {
        let host = serde_json::json!({ "relay": "relay.example.org" });
        assert_eq!(relay_of(Some(&host)), "relay.example.org");
        assert_eq!(relay_of(Some(&serde_json::json!({}))), "public");
        assert_eq!(relay_of(None), "public");
    }
}
