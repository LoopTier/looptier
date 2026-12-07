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
//!
//! Each buffer that holds a key clears its bytes before its release: the
//! write buffer, the bytes of a read, and each key field, also after a
//! failed decode. The read refuses each file form that would make the
//! decode copy a key into a plain buffer or into an error text.
//!
//! An enabled profile whose node did not start tries again by itself
//! ([`retry`]). The first wait is 5 s. Each later wait is twice the last
//! one, up to 60 s.

use std::path::Path;
#[cfg(feature = "net-tailcat")]
use std::time::Duration;

mod number;
mod offer;

pub use number::{NUMBER_FILE, PathNumbers};
pub(crate) use offer::SessionSenders;
pub use offer::{
    CAUSE_RELAY_DIFFERS, EXCHANGE_BOUND, OfferFault, PEERS_DIR, PathOffers, PeerFile, RelayNode,
    RelaySource, TailcatPaths, check_offer, client_key_bytes, client_key_text, load_peer,
    offer_mark, peer_path, peers_dir, saved_peers, token_form,
};
#[cfg(any(test, feature = "test-util"))]
pub use offer::{HOLD_BOUND, PathHold, PathStop};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

/// The name of the key file in the state folder of a profile.
pub const KEYS_FILE: &str = "keys.json";

/// The version of the key file.
const KEYS_VERSION: u32 = 1;

/// The size of the buffer of one key file write.
///
/// A key file of this build holds about 300 bytes. The serializer writes
/// into this fixed buffer and never grows it, so it frees no copy of a
/// key. A longer file fails the write.
const KEYS_TEXT_BYTES: usize = 1024;

/// The tunnel keys of one Tailcat profile, as the key file holds them.
///
/// Each key field clears its text at its drop. The decode reads each key
/// into such a field when the key arrives. A failed decode thus frees no
/// plain copy. The debug form names no key.
#[derive(Serialize, Deserialize)]
pub struct TailcatKeys {
    /// The version of the file.
    #[serde(deserialize_with = "version_number")]
    v: u32,
    /// The text of the private node key of the tunnel server.
    #[serde(serialize_with = "key_text", deserialize_with = "wiped_key")]
    node_key: Zeroizing<String>,
    /// The text of the pre-shared key of the tunnel server.
    #[serde(serialize_with = "key_text", deserialize_with = "wiped_key")]
    psk: Zeroizing<String>,
    /// The number of the relay region of the tunnel server. It is
    /// absent until the first start picks the region.
    #[serde(default, deserialize_with = "region_number")]
    region: Option<i32>,
    /// The text of the private key of the relay check client.
    #[serde(serialize_with = "key_text", deserialize_with = "wiped_key")]
    check_key: Zeroizing<String>,
}

/// Write one key field as its text.
fn key_text<S: Serializer>(text: &Zeroizing<String>, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(text)
}

/// Read one key field into an owner that clears it at its drop.
///
/// The decoded text moves into the owner without a copy.
fn wiped_key<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}

/// The error of a number field of the key file that holds no number.
///
/// The text is fixed. The default error of serde quotes a text value,
/// and that value can be a key.
const NOT_A_NUMBER: &str = "the field holds no number";

/// Read a number field of the key file. A null reads as `None`.
///
/// A text in the field fails with [`NOT_A_NUMBER`], so the error holds
/// no part of the file.
fn plain_number<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<i64>, D::Error> {
    use serde::de::{Error, Visitor};

    /// The visitor of a number field.
    struct Number;

    impl<'de> Visitor<'de> for Number {
        type Value = Option<i64>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a number")
        }

        fn visit_i64<E: Error>(self, v: i64) -> Result<Option<i64>, E> {
            Ok(Some(v))
        }

        fn visit_u64<E: Error>(self, v: u64) -> Result<Option<i64>, E> {
            i64::try_from(v)
                .map(Some)
                .map_err(|_| E::custom(NOT_A_NUMBER))
        }

        fn visit_str<E: Error>(self, _: &str) -> Result<Option<i64>, E> {
            Err(E::custom(NOT_A_NUMBER))
        }

        fn visit_unit<E: Error>(self) -> Result<Option<i64>, E> {
            Ok(None)
        }

        fn visit_none<E: Error>(self) -> Result<Option<i64>, E> {
            Ok(None)
        }

        fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Option<i64>, D::Error> {
            d.deserialize_any(self)
        }
    }

    deserializer.deserialize_option(Number)
}

/// Read the version field of the key file.
fn version_number<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    use serde::de::Error;
    plain_number(deserializer)?
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| D::Error::custom(NOT_A_NUMBER))
}

/// Read the region field of the key file.
fn region_number<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<i32>, D::Error> {
    use serde::de::Error;
    plain_number(deserializer)?
        .map(|n| i32::try_from(n).map_err(|_| D::Error::custom(NOT_A_NUMBER)))
        .transpose()
}

impl TailcatKeys {
    /// The number of the saved relay region, if any.
    pub fn region(&self) -> Option<i32> {
        self.region
    }

    /// Whether the file form is usable: the version of this build and a
    /// valid text for each key.
    fn is_valid(&self) -> bool {
        self.v == KEYS_VERSION && keys_parse(&self.node_key, &self.psk, &self.check_key)
    }
}

/// Whether the start of a node takes the three key texts.
///
/// The check runs the parse of the start on each text.
#[cfg(feature = "net-tailcat")]
fn keys_parse(node_key: &str, psk: &str, check_key: &str) -> bool {
    lptr_transport::tailcat::keys_are_valid(node_key, psk, check_key)
}

/// Whether each key text is present. A build without the Tailcat type
/// starts no node, so it has no parse of the start.
#[cfg(not(feature = "net-tailcat"))]
fn keys_parse(node_key: &str, psk: &str, check_key: &str) -> bool {
    !node_key.is_empty() && !psk.is_empty() && !check_key.is_empty()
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

/// Read the bytes of the key file of the folder `dir`.
///
/// The bytes go into one buffer that clears them at its drop. The buffer
/// has its full size before the read, so it never grows and frees no
/// copy. It holds one byte more than the write buffer. A file that fills
/// it is thus longer than any file of a write.
fn read_bytes(dir: &Path) -> Result<Zeroizing<Vec<u8>>, std::io::Error> {
    use std::io::Read;
    let mut file = std::fs::File::open(dir.join(KEYS_FILE))?;
    let mut bytes = Zeroizing::new(vec![0u8; KEYS_TEXT_BYTES + 1]);
    let mut len = 0;
    while len < bytes.len() {
        match file.read(&mut bytes[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    bytes.truncate(len);
    Ok(bytes)
}

/// The keys of the bytes of a key file.
///
/// The write of this build makes no file that is longer than the write
/// buffer. Its file holds no backslash, starts with `{`, and is UTF-8.
/// A file without these marks is damaged and gives `None`. The check
/// reads the bytes alone, before the decode. The decode of such a
/// file could copy a key into a plain buffer or into its error text.
///
/// A text that does not parse, an incomplete file, and a value that is
/// no key also give `None`.
fn parse_keys(bytes: &[u8]) -> Option<TailcatKeys> {
    if bytes.len() > KEYS_TEXT_BYTES
        || bytes.contains(&b'\\')
        || bytes.trim_ascii_start().first() != Some(&b'{')
    {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let keys: TailcatKeys = serde_json::from_str(text).ok()?;
    keys.is_valid().then_some(keys)
}

/// Read the key file of the folder `dir`.
///
/// A missing file, a file that does not parse, and an incomplete file
/// each give `None`. So does a value that is no key.
pub fn read_keys(dir: &Path) -> Option<TailcatKeys> {
    parse_keys(&read_bytes(dir).ok()?)
}

/// Read the saved relay region of the folder `dir`, if any.
pub fn read_region(dir: &Path) -> Option<i32> {
    read_keys(dir).and_then(|keys| keys.region)
}

/// Forget the saved relay region of the folder `dir`.
///
/// A new relay source starts with no saved region, so a start of the
/// public source picks a region again. A folder without a complete key
/// file changes nothing.
pub fn clear_region(dir: &Path) -> Result<(), std::io::Error> {
    match read_keys(dir) {
        Some(mut keys) if keys.region.is_some() => {
            keys.region = None;
            write_keys(dir, &keys)
        }
        _ => Ok(()),
    }
}

/// Write the key file of the folder `dir`.
///
/// The file takes mode 0600 at its creation and lands by one rename. A
/// failed write leaves the old file and no temporary file. The error
/// text names no key.
fn write_keys(dir: &Path, keys: &TailcatKeys) -> Result<(), std::io::Error> {
    let mut buffer = Zeroizing::new(vec![0u8; KEYS_TEXT_BYTES]);
    let mut rest: &mut [u8] = &mut buffer[..];
    serde_json::to_writer_pretty(&mut rest, keys)?;
    let len = KEYS_TEXT_BYTES - rest.len();
    super::hints::replace_file(&dir.join(KEYS_FILE), &buffer[..len])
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
/// The call makes the folder when it is missing, and it gives the folder
/// mode 0700 first. A missing or a broken key file gives new keys with
/// no region. A read error other than a missing file also gives new
/// keys. The Service then logs the kind of that error.
#[cfg(feature = "net-tailcat")]
pub fn load_or_create(dir: &Path) -> Result<TailcatKeys, std::io::Error> {
    std::fs::create_dir_all(dir)?;
    close_folder(dir)?;
    match read_bytes(dir) {
        Ok(bytes) => {
            if let Some(keys) = parse_keys(&bytes) {
                return Ok(keys);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            // The line names the profile and the kind of the error, and
            // no path, key, or file content.
            let profile = dir
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default();
            lptr_log::emit!(
                lptr_log::catalog::PROFILE_SECRET_READ_FAILED,
                profile = profile,
                error = e.kind()
            );
        }
    }
    let key_error = |e: lptr_transport::TransportError| std::io::Error::other(e.to_string());
    let (node_key, psk) = lptr_transport::tailcat::new_keys().map_err(key_error)?;
    let (check_key, _) = lptr_transport::tailcat::new_keys().map_err(key_error)?;
    let keys = TailcatKeys {
        v: KEYS_VERSION,
        node_key,
        psk,
        region: None,
        check_key,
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
        node_key: keys.node_key.clone(),
        psk: keys.psk.clone(),
        check_key: keys.check_key.clone(),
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

/// The cause of a failed start of a node, from the error text.
///
/// A failed fetch of the relay map gives `relay_map_failed`. Another
/// failure gives its own text.
pub fn start_cause(error: &str) -> String {
    #[cfg(feature = "net-tailcat")]
    if error.contains(lptr_transport::tailcat::CAUSE_MAP_FAILED) {
        return lptr_transport::tailcat::CAUSE_MAP_FAILED.to_string();
    }
    error.to_string()
}

/// The first wait of the retry of a profile that is not joined.
#[cfg(feature = "net-tailcat")]
pub const RETRY_FIRST_WAIT: Duration = Duration::from_secs(5);

/// The longest wait of the retry.
#[cfg(feature = "net-tailcat")]
pub const RETRY_WAIT_LIMIT: Duration = Duration::from_secs(60);

/// The waits of one retry: [`RETRY_FIRST_WAIT`], then twice the last
/// wait, up to [`RETRY_WAIT_LIMIT`].
#[cfg(feature = "net-tailcat")]
#[derive(Debug, Default)]
pub struct RetryWaits {
    /// The last wait, after the first one.
    last: Option<Duration>,
}

#[cfg(feature = "net-tailcat")]
impl RetryWaits {
    /// The next wait of the retry.
    pub fn next_wait(&mut self) -> Duration {
        let wait = match self.last {
            None => RETRY_FIRST_WAIT,
            Some(last) => last.saturating_mul(2).min(RETRY_WAIT_LIMIT),
        };
        self.last = Some(wait);
        wait
    }
}

/// The result of one try of the retry.
#[cfg(feature = "net-tailcat")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Try {
    /// The node of the profile runs. The retry ends.
    Running,
    /// The start failed. The retry waits and tries again.
    Failed,
    /// The profile is stopped, removed, or started by a command, or the
    /// Service stops. The retry ends.
    Ended,
}

/// Try again after each wait of [`RetryWaits`], until a try gives
/// [`Try::Running`] or [`Try::Ended`].
///
/// The first try comes after the first wait. A later retry of the same
/// profile starts again with the first wait.
#[cfg(feature = "net-tailcat")]
pub async fn retry<F, Fut>(mut attempt: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Try>,
{
    let mut waits = RetryWaits::default();
    loop {
        tokio::time::sleep(waits.next_wait()).await;
        match attempt().await {
            Try::Failed => {}
            Try::Running | Try::Ended => return,
        }
    }
}

#[cfg(all(test, feature = "net-tailcat"))]
mod tests {
    use super::offer::{ExchangeEnd, OwnSide, PathStream, ProfileLife};
    use super::*;
    use std::path::PathBuf;
    use std::sync::Arc;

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
        assert!(keys.is_valid());
        let debug = format!("{keys:?}");
        assert!(!debug.contains(keys.node_key.as_str()), "{debug}");
        assert!(!debug.contains(keys.psk.as_str()), "{debug}");
        assert!(!debug.contains(keys.check_key.as_str()), "{debug}");
    }

    /// A key file that parses but holds a value that is no key gives new
    /// keys. This holds for each of the three keys. The new file holds
    /// valid keys.
    ///
    /// Falsification: let `is_valid` skip the parse of the keys. The
    /// damaged file then reads as keys, and the first assertion goes RED.
    #[test]
    fn a_damaged_key_value_gives_new_keys() {
        for field in ["node_key", "psk", "check_key"] {
            let tmp = tempfile::TempDir::new().unwrap();
            let dir = tmp.path().join("tailcat-01");
            let first = load_or_create(&dir).unwrap();
            let path = dir.join(KEYS_FILE);
            let mut file: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            file[field] = serde_json::Value::from("damaged");
            std::fs::write(&path, file.to_string()).unwrap();
            assert!(
                read_keys(&dir).is_none(),
                "{field}: the damaged file reads as no keys"
            );
            let second = load_or_create(&dir).unwrap();
            assert!(second.is_valid(), "{field}: new keys");
            assert_ne!(second.node_key, first.node_key, "{field}: a new node key");
            let saved = read_keys(&dir).expect("the new file holds valid keys");
            assert_eq!(saved.node_key, second.node_key, "{field}: the new file");
        }
    }

    /// A key file with an empty key value gives new keys. This holds for
    /// each of the three keys. No log line of the load holds a key of the
    /// damaged file.
    ///
    /// Falsification: let `is_valid` take an empty key value. The damaged
    /// file then reads as keys, and the first assertion goes RED. Let the
    /// load log the bytes of a damaged file. The line then holds a key,
    /// and the line assertion goes RED.
    #[test]
    fn an_empty_key_value_gives_new_keys_and_no_line_holds_the_file() {
        for field in ["node_key", "psk", "check_key"] {
            let tmp = tempfile::TempDir::new().unwrap();
            let dir = tmp.path().join("tailcat-01");
            let first = load_or_create(&dir).unwrap();
            let path = dir.join(KEYS_FILE);
            let mut file: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            file[field] = serde_json::Value::from("");
            std::fs::write(&path, file.to_string()).unwrap();
            assert!(
                read_keys(&dir).is_none(),
                "{field}: an empty value reads as no keys"
            );
            let (second, lines) = lptr_log::capture::lines(|| load_or_create(&dir).unwrap());
            assert!(second.is_valid(), "{field}: new keys");
            assert_ne!(second.node_key, first.node_key, "{field}: a new node key");
            for (_, line) in &lines {
                for key in [&first.node_key, &first.psk, &first.check_key] {
                    assert!(!line.contains(key.as_str()), "{field}: no key: {line}");
                }
            }
        }
    }

    /// A missing folder of a saved profile does not stop the load. The
    /// load makes the folder with mode 0700 and a new key file.
    ///
    /// Falsification: drop the folder creation of `load_or_create`. The
    /// mode change of the folder then fails, and the load goes RED.
    #[test]
    fn a_missing_folder_gets_made_with_new_keys() {
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("net").join("tailcat-01");
        let keys = load_or_create(&dir).unwrap();
        #[cfg(unix)]
        assert_eq!(mode_of(&dir), 0o700, "the folder");
        let saved = read_keys(&dir).expect("a new key file");
        assert_eq!(saved.node_key, keys.node_key);
    }

    /// A key file that cannot be read gives new keys and one warning
    /// line. The line names the profile and the kind of the error. It
    /// holds no key and no file content.
    ///
    /// Falsification: drop the line from `load_or_create`. The line
    /// count then goes RED.
    #[cfg(unix)]
    #[test]
    fn a_read_error_gives_new_keys_and_one_warning() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("tailcat-0011223344556677");
        let first = load_or_create(&dir).unwrap();
        let path = dir.join(KEYS_FILE);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        let (second, lines) = lptr_log::capture::lines(|| load_or_create(&dir).unwrap());
        assert_ne!(second.node_key, first.node_key, "new keys");
        let warnings: Vec<&String> = lines
            .iter()
            .filter(|(level, _)| *level == tracing::Level::WARN)
            .map(|(_, line)| line)
            .collect();
        assert_eq!(warnings.len(), 1, "one warning: {lines:?}");
        let line = warnings[0];
        assert!(
            line.contains("tailcat-0011223344556677"),
            "the profile: {line}"
        );
        assert!(line.contains("permission denied"), "the kind: {line}");
        for key in [&first.node_key, &first.psk, &first.check_key] {
            assert!(!line.contains(key.as_str()), "no key: {line}");
        }
        assert!(!line.contains(KEYS_FILE), "no path: {line}");
    }

    /// A failed write keeps the old bytes of the key file and leaves no
    /// temporary file.
    ///
    /// The folder has mode 0500, so the temporary file cannot be made.
    /// The key file itself stays writable for its owner.
    ///
    /// Falsification: write the key file in place in `write_keys`. The
    /// write then passes and changes the bytes, and the test goes RED.
    #[cfg(unix)]
    #[test]
    fn a_failed_key_write_keeps_the_old_bytes_and_leaves_no_temporary_file() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("tailcat-01");
        let mut keys = load_or_create(&dir).unwrap();
        let before = std::fs::read(dir.join(KEYS_FILE)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let result = save_region(&dir, &mut keys, 902);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(result.is_err(), "the write fails");
        assert_eq!(
            std::fs::read(dir.join(KEYS_FILE)).unwrap(),
            before,
            "the old bytes stay"
        );
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec![KEYS_FILE.to_string()], "no temporary file");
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

    /// One retry of a list of try results. Give the waits before each
    /// try and whether the retry ended inside one hour.
    async fn waits_of(results: Vec<Try>) -> (Vec<Duration>, bool) {
        let tries = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = std::sync::Arc::clone(&tries);
        let mut results = results.into_iter();
        let task = tokio::spawn(retry(move || {
            seen.lock().unwrap().push(tokio::time::Instant::now());
            // Past the list, each try reads as running.
            let result = results.next().unwrap_or(Try::Running);
            async move { result }
        }));
        let start = tokio::time::Instant::now();
        let ended = tokio::time::timeout(Duration::from_secs(3600), task)
            .await
            .is_ok();
        let mut last = start;
        let waits = tries
            .lock()
            .unwrap()
            .iter()
            .map(|&at| {
                let wait = at - last;
                last = at;
                wait
            })
            .collect();
        (waits, ended)
    }

    /// The retry waits 5 s, then twice the last wait, to the limit of
    /// 60 s. A running node ends the retry. A new retry starts again at
    /// 5 s.
    ///
    /// The clock of the test runtime moves only when each task waits, so
    /// the test has no real wait.
    ///
    /// Falsification: let `RetryWaits::next_wait` keep the first wait.
    /// The second wait then reads 5 s, and the first assertion goes RED.
    #[tokio::test(start_paused = true)]
    async fn the_retry_waits_double_to_the_limit() {
        let secs = |list: &[u64]| -> Vec<Duration> {
            list.iter().map(|&s| Duration::from_secs(s)).collect()
        };
        let mut results = vec![Try::Failed; 6];
        results.push(Try::Running);
        let (waits, ended) = waits_of(results).await;
        assert_eq!(
            waits[..5],
            secs(&[5, 10, 20, 40, 60])[..],
            "the waits of five failed starts"
        );
        assert_eq!(
            waits[5..],
            secs(&[60, 60])[..],
            "the limit holds, and a running node ends the retry"
        );
        assert!(ended, "the retry ends after the node runs");

        let (waits, ended) = waits_of(vec![Try::Failed, Try::Ended]).await;
        assert_eq!(waits, secs(&[5, 10]), "a new retry starts at 5 s");
        assert!(ended, "an ended profile ends the retry");
    }

    // -- The offer state --

    /// The host of the relay server of the user in the offer tests.
    const OWN_HOST: &str = "relay.example.com";

    /// The relay node of the user in the offer tests. It holds the host,
    /// both addresses, the port, and the name of the certificate.
    fn own_node() -> serde_json::Value {
        serde_json::json!({
            "HostName": OWN_HOST,
            "IPv4": "192.0.2.10",
            "IPv6": "2001:db8::10",
            "DERPPort": 8443,
            "CertName": format!("sha256-raw:{}", "ab".repeat(32)),
        })
    }

    /// The node `node` with one field set to `value`.
    fn with(
        mut node: serde_json::Value,
        field: &str,
        value: impl Into<serde_json::Value>,
    ) -> serde_json::Value {
        node[field] = value.into();
        node
    }

    /// A token of the library with new keys that holds the relay node
    /// `node` and no region number.
    fn node_token(node: serde_json::Value) -> String {
        let token = lptr_transport::tailcat::test_token(0, &serde_json::json!([node]))
            .expect("the library makes the token");
        token.as_str().to_string()
    }

    /// A token of the library with new keys. It names the region
    /// `region` of the public relay map and holds no relay node.
    fn region_token(region: i64) -> String {
        let token = lptr_transport::tailcat::test_token(region, &serde_json::json!([]))
            .expect("the library makes the token");
        token.as_str().to_string()
    }

    /// The relay source of a profile on the relay server of the user.
    fn own_source() -> RelaySource {
        RelaySource::of_token(&node_token(own_node()))
    }

    /// What the far end of a fake stream does after its messages.
    #[derive(Clone, Copy)]
    enum Tail {
        /// The far end closes the stream, or its Session ends.
        Close,
        /// The far end stays silent. The close of this end still ends
        /// the stream.
        Silent,
        /// The stream stays silent also after the close of this end.
        Hang,
    }

    /// One fake stream of a path exchange.
    ///
    /// The stream gives its messages in order, then its tail. It records
    /// each sent body and its own close.
    struct FakeStream {
        inbound: std::collections::VecDeque<Vec<u8>>,
        tail: Tail,
        sent: Vec<Vec<u8>>,
        closed: bool,
        /// A path that each send looks for.
        watch: Option<PathBuf>,
        /// Whether the watched path existed at each send.
        seen_at_send: Vec<bool>,
    }

    impl FakeStream {
        fn new(inbound: Vec<Vec<u8>>) -> Self {
            Self::with_tail(inbound, Tail::Close)
        }

        fn with_tail(inbound: Vec<Vec<u8>>, tail: Tail) -> Self {
            Self {
                inbound: inbound.into(),
                tail,
                sent: Vec::new(),
                closed: false,
                watch: None,
                seen_at_send: Vec::new(),
            }
        }
    }

    impl PathStream for FakeStream {
        async fn recv(&mut self) -> Option<Zeroizing<Vec<u8>>> {
            if let Some(body) = self.inbound.pop_front() {
                return Some(Zeroizing::new(body));
            }
            match self.tail {
                Tail::Close => None,
                Tail::Silent if self.closed => None,
                Tail::Silent | Tail::Hang => std::future::pending().await,
            }
        }

        async fn send(&mut self, body: Zeroizing<Vec<u8>>) -> bool {
            if let Some(path) = &self.watch {
                self.seen_at_send.push(path.exists());
            }
            self.sent.push(body.to_vec());
            true
        }

        async fn close(&mut self) {
            self.closed = true;
        }
    }

    /// The body of an offer of `network` with `token`.
    fn offer_body(network: &str, token: &str) -> Vec<u8> {
        lptr_proto::encode_path_msg(&lptr_proto::PathMsg::Offer {
            network: network.to_string(),
            token: Zeroizing::new(token.to_string()),
            client_key: [9u8; lptr_proto::PATH_CLIENT_KEY_BYTES],
        })
        .unwrap()
        .to_vec()
    }

    /// The own side of an exchange. It holds a profile folder and a
    /// token of the library on the relay server of the user.
    fn own_side(dir: &Path) -> OwnSide {
        OwnSide {
            token: Zeroizing::new(node_token(own_node())),
            source: own_source(),
            dir: dir.to_path_buf(),
            life: ProfileLife::new(),
        }
    }

    /// The Device of the peer of the offer tests.
    fn peer() -> lptr_identity::DeviceId {
        lptr_identity::DeviceId::from_spki(b"the peer of the offer tests")
    }

    /// Run the Target side of one exchange with a fake stream. Give the
    /// end, the stream, and the lines of the log.
    fn answer_with(
        offers: &PathOffers,
        own: &OwnSide,
        inbound: Vec<Vec<u8>>,
    ) -> (ExchangeEnd, FakeStream, Vec<String>) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let mut stream = FakeStream::new(inbound);
        let (end, lines) = lptr_log::capture::lines(|| {
            runtime.block_on(offers.answer(&mut stream, Some(own), &peer()))
        });
        let lines = lines.into_iter().map(|(_, line)| line).collect();
        (end, stream, lines)
    }

    /// Run one future on a runtime with the paused clock. Give its output
    /// and the time on that clock. An outer bound ends a future that
    /// would wait for ever.
    fn run_paused<F: std::future::Future>(future: F) -> (F::Output, Duration) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap();
        runtime.block_on(async {
            let start = tokio::time::Instant::now();
            let output = tokio::time::timeout(Duration::from_secs(600), future)
                .await
                .expect("the exchange ends inside the outer bound");
            (output, start.elapsed())
        })
    }

    /// Run the opener side of one exchange with a fake stream. Give the
    /// end, the stream, and the time on the paused clock.
    fn open_with(
        offers: &PathOffers,
        own: &OwnSide,
        mut stream: FakeStream,
    ) -> (ExchangeEnd, FakeStream, Duration) {
        let (end, time) = run_paused(offers.open(&mut stream, own, &peer()));
        (end, stream, time)
    }

    /// Assert that an offer with `token` is not saved and that each line
    /// holds no part of the token. Give the lines.
    fn assert_not_saved(token: &str, end: ExchangeEnd, dir: &Path, lines: &[String]) {
        assert!(
            matches!(end, ExchangeEnd::Refused(_) | ExchangeEnd::Broken),
            "{end:?}"
        );
        assert!(load_peer(dir, &peer()).is_none(), "the offer is not saved");
        assert!(
            !peers_dir(dir)
                .join(format!("{}.json", peer().full()))
                .exists()
        );
        let part = &token[token.len().saturating_sub(24)..];
        for line in lines {
            assert!(!line.contains(part), "no token in a line: {line}");
        }
    }

    /// A valid offer lands in the peer file with mode 0600, in a folder
    /// of mode 0700. The file holds the token and the client key of the
    /// peer. It also holds an own client key and the mark of the sent
    /// offer. The
    /// answer is the own offer with the same client key. The peer then
    /// confirmed the current own offer.
    ///
    /// Falsification: save the mark of the token alone in `take_offer`.
    /// The mark assertion then goes RED.
    #[test]
    fn a_valid_offer_is_saved_with_the_confirmed_mark() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = PathOffers::new();
        let token = node_token(own_node());
        let (end, stream, lines) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Saved, "{lines:?}");
        assert!(stream.closed, "the Target closes the stream");
        assert_eq!(stream.sent.len(), 1, "one answer");
        let Ok(lptr_proto::PathMsg::Offer {
            network,
            token: sent_token,
            client_key,
        }) = lptr_proto::decode_path_msg(&stream.sent[0])
        else {
            panic!("the answer is the own offer");
        };
        assert_eq!(network, "tailcat");
        assert_eq!(*sent_token, *own.token);
        let file = load_peer(tmp.path(), &peer()).expect("the peer file");
        assert_eq!(**file.peer_token(), token);
        assert_eq!(file.peer_client_key(), client_key_text(&[9u8; 32]));
        let own_public = lptr_transport::tailcat::client_public_key(file.own_client_key()).unwrap();
        assert_eq!(client_key_bytes(&own_public), Some(client_key));
        assert_eq!(
            file.confirmed_offer(),
            Some(offer_mark(&own.token, &own_public).as_str())
        );
        assert!(offers.confirmed(&own, &peer()));
        #[cfg(unix)]
        {
            assert_eq!(mode_of(&peer_path(tmp.path(), &peer())), 0o600, "the file");
            assert_eq!(mode_of(&peers_dir(tmp.path())), 0o700, "the folder");
        }
        let debug = format!("{file:?}");
        assert!(!debug.contains(&token[2..20]), "{debug}");
    }

    /// An offer whose token does not start with `tc` is not saved. The
    /// line names the cause and holds no token.
    ///
    /// Falsification: let `token_form` take any prefix. The form
    /// assertion then goes RED. The library refuses the token too, so
    /// the end stays the same.
    #[test]
    fn a_token_of_another_form_is_not_saved() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = PathOffers::new();
        let good = node_token(own_node());
        let token = format!("xx{}", &good[2..]);
        assert!(token_form(&good), "the hand token has the form");
        assert!(!token_form(&token), "the form check refuses the token");
        assert!(!token_form(&format!("{good}=")), "the form has no padding");
        let (end, _, lines) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::Form));
        assert_not_saved(&token, end, tmp.path(), &lines);
        assert!(
            lines.iter().any(|line| line.contains("token_form")),
            "the line names the cause: {lines:?}"
        );
        assert_eq!(offers.cause_of(&peer()), None, "no relay cause");
    }

    /// An offer with a token of 1025 bytes is not saved. The stream
    /// closes, the line names the cause, and it holds no token.
    ///
    /// Falsification: let `refused_body` give `Broken` for a token over
    /// its bound. The end then reads `Broken`, and the first assertion
    /// goes RED.
    #[test]
    fn a_token_over_the_bound_is_not_saved() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = PathOffers::new();
        let token = format!("tc{}", "A".repeat(lptr_proto::PATH_TOKEN_MAX_BYTES - 1));
        assert_eq!(token.len(), lptr_proto::PATH_TOKEN_MAX_BYTES + 1);
        // The encode refuses the value, so the body comes from the CBOR
        // form of the message.
        let body = {
            use ciborium::Value;
            let map = Value::Map(vec![
                (Value::Text("type".into()), Value::Text("path_offer".into())),
                (Value::Text("network".into()), Value::Text("tailcat".into())),
                (Value::Text("token".into()), Value::Text(token.clone())),
                (
                    Value::Text("client_key".into()),
                    Value::Bytes(vec![9u8; 32]),
                ),
            ]);
            let mut bytes = Vec::new();
            ciborium::into_writer(&map, &mut bytes).unwrap();
            bytes
        };
        let (end, stream, lines) = answer_with(&offers, &own, vec![body]);
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::Bound));
        assert!(stream.closed, "the stream closes");
        assert!(stream.sent.is_empty(), "no answer");
        assert_not_saved(&token, end, tmp.path(), &lines);
        assert!(
            lines.iter().any(|line| line.contains("token_bound")),
            "the line names the cause: {lines:?}"
        );
        assert_eq!(check_offer(&token, &own.source), Err(OfferFault::Bound));
    }

    /// An offer whose token names another relay host is not saved. The
    /// cause `relay_differs` stands for that Point. The line names the
    /// cause and holds no token. A later valid offer clears the cause.
    ///
    /// Falsification: let check two of `check_offer` pass each host. The
    /// offer is then saved, and the test goes RED.
    #[test]
    fn a_relay_outside_the_own_source_reads_relay_differs() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = PathOffers::new();
        let token = node_token(with(own_node(), "HostName", "relay.example.org"));
        let (end, stream, lines) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));
        assert_not_saved(&token, end, tmp.path(), &lines);
        assert_eq!(offers.cause_of(&peer()), Some(CAUSE_RELAY_DIFFERS));
        assert!(
            lines.iter().any(|line| line.contains(CAUSE_RELAY_DIFFERS)),
            "the line names the cause: {lines:?}"
        );
        assert_eq!(stream.sent.len(), 1, "the Target still sends its offer");

        let good = node_token(with(own_node(), "HostName", OWN_HOST.to_ascii_uppercase()));
        let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &good)]);
        assert_eq!(end, ExchangeEnd::Saved);
        assert_eq!(
            offers.cause_of(&peer()),
            None,
            "a saved offer clears the cause"
        );
    }

    /// A token that names the own relay host with another address,
    /// another port, or another certificate name is not saved. So is a
    /// token that names a region of the public map. Each one sets the
    /// cause `relay_differs`. The own host in another letter case passes.
    ///
    /// Falsification: drop the comparison of the IPv4 address in
    /// `RelayNode::same_server`. The token with another IPv4 address is
    /// then saved, and the test goes RED.
    #[test]
    fn an_own_relay_node_with_another_address_or_certificate_reads_relay_differs() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = PathOffers::new();
        let with_region = lptr_transport::tailcat::test_token(2, &serde_json::json!([own_node()]))
            .expect("the library makes the token");
        let cases = [
            (
                "another IPv4 address",
                node_token(with(own_node(), "IPv4", "198.51.100.7")),
            ),
            (
                "another IPv6 address",
                node_token(with(own_node(), "IPv6", "2001:db8::99")),
            ),
            (
                "another port",
                node_token(with(own_node(), "DERPPort", 443)),
            ),
            (
                "another certificate name",
                node_token(with(own_node(), "CertName", "relay.example.org")),
            ),
            ("a region number only", region_token(2)),
            (
                "a region number and the own node",
                with_region.as_str().to_string(),
            ),
        ];
        for (what, token) in cases {
            assert_eq!(
                check_offer(&token, &own.source),
                Err(OfferFault::RelayDiffers),
                "{what}"
            );
            let (end, _, lines) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
            assert_eq!(
                end,
                ExchangeEnd::Refused(OfferFault::RelayDiffers),
                "{what}"
            );
            assert_not_saved(&token, end, tmp.path(), &lines);
            assert_eq!(
                offers.cause_of(&peer()),
                Some(CAUSE_RELAY_DIFFERS),
                "{what}"
            );
        }
        let unread = RelaySource::of_token("not a token");
        assert_eq!(
            check_offer(&node_token(own_node()), &unread),
            Err(OfferFault::RelayDiffers),
            "an own token that the library does not read takes no offer"
        );

        let upper = node_token(with(own_node(), "HostName", OWN_HOST.to_ascii_uppercase()));
        assert_eq!(check_offer(&upper, &own.source), Ok(()));
        let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &upper)]);
        assert_eq!(end, ExchangeEnd::Saved);
        let file = load_peer(tmp.path(), &peer()).expect("the peer file");
        assert_eq!(**file.peer_token(), upper);
    }

    /// The relay node of one region of the test relay map. It has the
    /// host `host`, its own addresses, and its certificate name.
    fn map_node(host: &str, last: u8) -> RelayNode {
        RelayNode {
            host: host.to_string(),
            ipv4: format!("192.0.2.{last}"),
            ipv6: format!("2001:db8::{last}"),
            port: 443,
            cert_name: format!("{host}.cert"),
        }
    }

    /// The JSON form of a relay node, as a token holds it.
    fn node_json(node: &RelayNode) -> serde_json::Value {
        serde_json::json!({
            "HostName": node.host,
            "IPv4": node.ipv4,
            "IPv6": node.ipv6,
            "DERPPort": node.port,
            "CertName": node.cert_name,
        })
    }

    /// The relay source is `public`, and the test relay map holds two
    /// regions. A token of the other region passes and is saved. A token
    /// with a node outside the map is refused with `relay_differs`. A
    /// token with a host of the map and another address is refused too.
    /// So are another certificate name and a token with no relay node.
    ///
    /// Falsification: let `RelaySource::takes` take a token whose nodes
    /// are all outside the list. The token with a node outside the map is
    /// then saved, and the test goes RED.
    #[test]
    fn the_public_source_takes_a_node_of_the_relay_map() {
        let tmp = tempfile::TempDir::new().unwrap();
        let first = map_node("relay-a.example.net", 1);
        let second = map_node("relay-b.example.net", 2);
        let own = OwnSide {
            token: Zeroizing::new(node_token(node_json(&first))),
            source: RelaySource::of_nodes(vec![first.clone(), second.clone()]),
            dir: tmp.path().to_path_buf(),
            life: ProfileLife::new(),
        };
        let offers = PathOffers::new();
        let cases = [
            (
                "a node outside the map",
                node_token(node_json(&map_node("relay-c.example.net", 3))),
            ),
            (
                "a host of the map with another IPv4 address",
                node_token(with(node_json(&second), "IPv4", "198.51.100.7")),
            ),
            (
                "a host of the map with another certificate name",
                node_token(with(node_json(&second), "CertName", "relay-c.example.net")),
            ),
            ("no relay node", region_token(2)),
        ];
        for (what, token) in cases {
            assert_eq!(
                check_offer(&token, &own.source),
                Err(OfferFault::RelayDiffers),
                "{what}"
            );
            let (end, _, lines) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
            assert_eq!(
                end,
                ExchangeEnd::Refused(OfferFault::RelayDiffers),
                "{what}"
            );
            assert_not_saved(&token, end, tmp.path(), &lines);
            assert_eq!(
                offers.cause_of(&peer()),
                Some(CAUSE_RELAY_DIFFERS),
                "{what}"
            );
        }
        assert_eq!(
            check_offer(&region_token(1), &RelaySource::of_nodes(Vec::new())),
            Err(OfferFault::RelayDiffers),
            "an empty list takes no token"
        );

        let token = node_token(node_json(&second));
        let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Saved, "a token of the other region");
        let file = load_peer(tmp.path(), &peer()).expect("the peer file");
        assert_eq!(**file.peer_token(), token);
        assert_eq!(offers.cause_of(&peer()), None, "the save clears the cause");
    }

    /// An offer whose token turns the certificate check off is refused.
    /// The line names the cause and holds no token.
    ///
    /// Falsification: drop check three of `check_offer`. The offer is
    /// then saved, and the test goes RED.
    #[test]
    fn a_token_without_the_certificate_check_is_refused() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = PathOffers::new();
        let token = node_token(with(own_node(), "InsecureForTests", true));
        let (end, _, lines) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::Insecure));
        assert_not_saved(&token, end, tmp.path(), &lines);
        assert!(
            lines.iter().any(|line| line.contains("relay_insecure")),
            "the line names the cause: {lines:?}"
        );
        assert_eq!(offers.cause_of(&peer()), None, "no relay cause");
    }

    /// A second message on one stream closes the stream. The Target saved
    /// the first offer before its answer, and that save stays. A body that
    /// does not parse closes the stream with no answer and no save. The
    /// exchange reports no violation of the Session.
    ///
    /// Falsification: let `PathOffers::answer` drop the save at a second
    /// message. The peer file is then missing, and the test goes RED.
    #[test]
    fn a_second_message_closes_the_stream() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = PathOffers::new();
        let token = node_token(own_node());
        let (end, stream, lines) = answer_with(
            &offers,
            &own,
            vec![offer_body("tailcat", &token), offer_body("tailcat", &token)],
        );
        assert_eq!(end, ExchangeEnd::Saved, "{lines:?}");
        assert!(stream.closed, "the stream closes");
        assert_eq!(stream.sent.len(), 1, "one answer");
        let file = load_peer(tmp.path(), &peer()).expect("the save stays");
        assert_eq!(**file.peer_token(), token);
        assert!(
            lines.iter().any(|line| line.contains("broke its order")),
            "the line names the broken order: {lines:?}"
        );
        std::fs::remove_file(peer_path(tmp.path(), &peer())).unwrap();

        let (end, stream, lines) = answer_with(&offers, &own, vec![b"{".to_vec()]);
        assert_eq!(end, ExchangeEnd::Broken);
        assert!(stream.closed, "the stream closes");
        assert!(
            stream.sent.is_empty(),
            "no answer to a body that does not parse"
        );
        assert!(load_peer(tmp.path(), &peer()).is_none());
        assert!(
            lines.iter().any(|line| line.contains("message_form")),
            "the line names the cause: {lines:?}"
        );
    }

    /// The opener reads one answer and closes the stream. A second
    /// answer in its queue breaks the order, and the opener saves
    /// nothing. One answer alone is saved, also when the Session of the
    /// stream ends after it.
    ///
    /// Falsification: let `PathOffers::open` skip the read of the queue
    /// after its close. The second answer then stays unread, the offer is
    /// saved, and the test goes RED.
    #[test]
    fn the_opener_saves_nothing_with_a_second_answer() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = PathOffers::new();
        let token = node_token(own_node());
        let answer = offer_body("tailcat", &token);
        let (end, stream, _) = open_with(
            &offers,
            &own,
            FakeStream::new(vec![answer.clone(), answer.clone()]),
        );
        assert_eq!(end, ExchangeEnd::Broken);
        assert!(stream.closed, "the opener closes the stream");
        assert_eq!(stream.sent.len(), 1, "the opener sends one offer");
        assert!(load_peer(tmp.path(), &peer()).is_none(), "nothing saved");

        // One answer, then the end of the Session: the opener saves.
        let (end, _, _) = open_with(&offers, &own, FakeStream::new(vec![answer]));
        assert_eq!(end, ExchangeEnd::Saved);
        let file = load_peer(tmp.path(), &peer()).expect("the peer file");
        assert_eq!(**file.peer_token(), token);
    }

    /// The Target saves a valid offer before it sends its answer. The
    /// Target then ends before the close of the opener: the test drops it
    /// after the answer. The peer file holds the token of the peer and the
    /// confirmed mark.
    ///
    /// Falsification: let `PathOffers::answer` send its answer before the
    /// save. The file is then missing at the send, and the test goes RED.
    #[test]
    fn the_target_saves_before_its_answer() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = PathOffers::new();
        let token = node_token(own_node());
        let mut stream = FakeStream::with_tail(vec![offer_body("tailcat", &token)], Tail::Hang);
        stream.watch = Some(peer_path(tmp.path(), &peer()));
        let (end, time) = run_paused(async {
            tokio::time::timeout(
                Duration::from_secs(1),
                offers.answer(&mut stream, Some(&own), &peer()),
            )
            .await
        });
        assert!(end.is_err(), "the Target still waits for the close");
        assert_eq!(time, Duration::from_secs(1), "the test drops the Target");
        assert_eq!(stream.sent.len(), 1, "one answer");
        assert_eq!(stream.seen_at_send, [true], "the file exists at the answer");
        let file = load_peer(tmp.path(), &peer()).expect("the peer file");
        assert_eq!(**file.peer_token(), token);
        assert!(offers.confirmed(&own, &peer()), "the Target holds its mark");
    }

    /// The opener waits for the answer up to its bound. A far end that
    /// stays silent leaves nothing saved, and the opener closes the
    /// stream.
    ///
    /// Falsification: let `PathOffers::open` save its own offer as the
    /// answer at the bound. A peer file then exists, and the test goes
    /// RED.
    #[test]
    fn the_opener_saves_nothing_when_no_answer_comes() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = PathOffers::new();
        let (end, stream, time) =
            open_with(&offers, &own, FakeStream::with_tail(vec![], Tail::Silent));
        assert_eq!(end, ExchangeEnd::Broken);
        assert!(time >= EXCHANGE_BOUND, "the wait holds its bound: {time:?}");
        assert!(time < 2 * EXCHANGE_BOUND, "one bound: {time:?}");
        assert!(stream.closed, "the opener closes the stream");
        assert!(load_peer(tmp.path(), &peer()).is_none(), "nothing saved");
    }

    /// The Target waits for the first message up to its bound. A silent
    /// opener gets no answer, and the Target saves nothing.
    ///
    /// Falsification: drop the bound of the first read in
    /// `PathOffers::answer`. The read then waits for ever, the outer
    /// bound ends the test, and it goes RED.
    #[test]
    fn the_target_answers_nothing_when_no_offer_comes() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = PathOffers::new();
        let mut stream = FakeStream::with_tail(vec![], Tail::Silent);
        let (end, time) = run_paused(offers.answer(&mut stream, Some(&own), &peer()));
        assert_eq!(end, ExchangeEnd::Broken);
        assert!(time >= EXCHANGE_BOUND, "the wait holds its bound: {time:?}");
        assert!(time < 2 * EXCHANGE_BOUND, "one bound: {time:?}");
        assert!(stream.sent.is_empty(), "no answer");
        assert!(stream.closed, "the Target closes the stream");
        assert!(load_peer(tmp.path(), &peer()).is_none(), "nothing saved");
    }

    /// The read of the queue after the close of the opener holds its
    /// bound. A stream that stays silent after the close ends at the
    /// bound, and the opener saves the one answer.
    ///
    /// Falsification: let `PathOffers::open` read the queue with no bound.
    /// The read then waits for ever, the outer bound ends the test, and
    /// it goes RED.
    #[test]
    fn the_opener_saves_at_the_end_of_its_bound() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = PathOffers::new();
        let token = node_token(own_node());
        let (end, _, time) = open_with(
            &offers,
            &own,
            FakeStream::with_tail(vec![offer_body("tailcat", &token)], Tail::Hang),
        );
        assert_eq!(end, ExchangeEnd::Saved);
        assert!(time >= EXCHANGE_BOUND, "the read holds its bound: {time:?}");
        assert!(time < 2 * EXCHANGE_BOUND, "one bound: {time:?}");
        let file = load_peer(tmp.path(), &peer()).expect("the peer file");
        assert_eq!(**file.peer_token(), token);
    }

    /// One end of two fake streams that carry the messages of each other.
    ///
    /// The close of this end waits for `close_delay` first. The close
    /// then ends the stream at both ends. The far end reads the end of
    /// its queue. This end reads the rest of its own queue.
    struct LinkEnd {
        tx: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
        rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        close_delay: Duration,
        /// The end stops after its first send, as a process that ends.
        /// The far end then reads the end of its queue, and this end
        /// reads nothing more.
        cut_after_send: bool,
    }

    /// Two ends of one fake stream. The first end closes after `delay`.
    fn link(delay: Duration) -> (LinkEnd, LinkEnd) {
        let (a_tx, b_rx) = tokio::sync::mpsc::unbounded_channel();
        let (b_tx, a_rx) = tokio::sync::mpsc::unbounded_channel();
        let a = LinkEnd {
            tx: Some(a_tx),
            rx: a_rx,
            close_delay: delay,
            cut_after_send: false,
        };
        let b = LinkEnd {
            tx: Some(b_tx),
            rx: b_rx,
            close_delay: Duration::ZERO,
            cut_after_send: false,
        };
        (a, b)
    }

    impl PathStream for LinkEnd {
        async fn recv(&mut self) -> Option<Zeroizing<Vec<u8>>> {
            if self.cut_after_send && self.tx.is_none() {
                return std::future::pending().await;
            }
            self.rx.recv().await.map(Zeroizing::new)
        }

        async fn send(&mut self, body: Zeroizing<Vec<u8>>) -> bool {
            let sent = self
                .tx
                .as_ref()
                .is_some_and(|tx| tx.send(body.to_vec()).is_ok());
            if self.cut_after_send {
                self.tx = None;
            }
            sent
        }

        async fn close(&mut self) {
            if self.tx.is_some() {
                tokio::time::sleep(self.close_delay).await;
            }
            self.tx = None;
            self.rx.close();
        }
    }

    /// A holds a new token. The close of A comes after the bound of B. B
    /// then holds the new token of A, and A holds the token of B.
    ///
    /// Falsification: let `PathOffers::answer` give `Broken` at the end of
    /// its wait bound. B then keeps the old token of A, and the test goes
    /// RED.
    #[test]
    fn a_late_close_still_gives_the_new_token_to_the_target() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the link test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the link test");
        let (a_offers, b_offers) = (PathOffers::new(), PathOffers::new());
        let b_own = OwnSide {
            token: Zeroizing::new(node_token(own_node())),
            source: own_source(),
            dir: b_dir.path().to_path_buf(),
            life: ProfileLife::new(),
        };
        let exchange = |a_own: &OwnSide, delay: Duration| {
            let (mut a_end, mut b_end) = link(delay);
            run_paused(async {
                tokio::join!(
                    a_offers.open(&mut a_end, a_own, &b_id),
                    b_offers.answer(&mut b_end, Some(&b_own), &a_id)
                )
            })
        };

        let old = OwnSide {
            token: Zeroizing::new(node_token(own_node())),
            source: own_source(),
            dir: a_dir.path().to_path_buf(),
            life: ProfileLife::new(),
        };
        let ((a_end, b_end), _) = exchange(&old, Duration::ZERO);
        assert_eq!((a_end, b_end), (ExchangeEnd::Saved, ExchangeEnd::Saved));
        let held = load_peer(b_dir.path(), &a_id).expect("the file of B");
        assert_eq!(**held.peer_token(), *old.token);

        let new = OwnSide {
            token: Zeroizing::new(node_token(own_node())),
            ..old
        };
        let late = EXCHANGE_BOUND + Duration::from_secs(5);
        let ((a_end, b_end), time) = exchange(&new, late);
        assert!(time >= late, "the close of A comes late: {time:?}");
        assert_eq!((a_end, b_end), (ExchangeEnd::Saved, ExchangeEnd::Saved));
        let held = load_peer(b_dir.path(), &a_id).expect("the file of B");
        assert_eq!(**held.peer_token(), *new.token, "B holds the new token");
        let held = load_peer(a_dir.path(), &b_id).expect("the file of A");
        assert_eq!(**held.peer_token(), *b_own.token, "A holds the token of B");
        assert!(a_offers.confirmed(&new, &b_id), "A holds the mark");
        assert!(b_offers.confirmed(&b_own, &a_id), "B holds the mark");
    }

    /// One fault of an exchange in which A opens and B answers.
    #[derive(Clone, Copy, Debug)]
    enum Fault {
        /// No fault.
        None,
        /// B ends after its answer, before the close of A.
        TargetEndsAfterAnswer,
        /// The answer of B never reaches A.
        AnswerLost,
        /// The save of B fails.
        TargetWriteFails,
        /// The close of A comes after the wait bound of B.
        LateClose,
        /// The save of A fails.
        OpenerWriteFails,
    }

    /// The own side of a Point with `token` and the folder `dir`.
    fn side(token: &str, dir: &Path) -> OwnSide {
        OwnSide {
            token: Zeroizing::new(token.to_string()),
            source: own_source(),
            dir: dir.to_path_buf(),
            life: ProfileLife::new(),
        }
    }

    /// Run one exchange: the opener `open` and the Target `answer`, with
    /// the fault `fault`. Give both ends.
    fn exchange_with(
        open: (&PathOffers, &OwnSide, &lptr_identity::DeviceId),
        answer: (&PathOffers, &OwnSide, &lptr_identity::DeviceId),
        fault: Fault,
    ) -> (ExchangeEnd, Option<ExchangeEnd>) {
        let delay = match fault {
            Fault::LateClose => EXCHANGE_BOUND + Duration::from_secs(5),
            _ => Duration::ZERO,
        };
        let (mut a_end, mut b_end) = link(delay);
        match fault {
            Fault::TargetEndsAfterAnswer => b_end.cut_after_send = true,
            Fault::AnswerLost => b_end.tx = None,
            _ => {}
        }
        let (ends, _) = run_paused(async {
            tokio::join!(open.0.open(&mut a_end, open.1, answer.2), async {
                let target = answer.0.answer(&mut b_end, Some(answer.1), open.2);
                match fault {
                    Fault::TargetEndsAfterAnswer => {
                        tokio::time::timeout(Duration::from_secs(1), target)
                            .await
                            .ok()
                    }
                    _ => Some(target.await),
                }
            })
        });
        ends
    }

    /// Whether the mark of X is true. X holds no mark, or Y holds the
    /// current token of X. Y then also holds the client key of the file
    /// of X.
    fn mark_is_true(
        x: (&PathOffers, &OwnSide, &lptr_identity::DeviceId),
        y: (&Path, &lptr_identity::DeviceId),
    ) -> bool {
        if !x.0.confirmed(x.1, y.1) {
            return true;
        }
        let (Some(x_file), Some(y_file)) = (load_peer(&x.1.dir, y.1), load_peer(y.0, x.2)) else {
            return false;
        };
        let x_public = lptr_transport::tailcat::client_public_key(x_file.own_client_key()).unwrap();
        **y_file.peer_token() == *x.1.token && y_file.peer_client_key() == x_public
    }

    /// The marks stay true. A holds a new token, and an exchange of A
    /// with B meets one fault of the list. The mark of the opener A is
    /// then true. The end with no mark then opens one more exchange.
    /// After it, each end holds the current token of the other end, and
    /// both marks are true.
    ///
    /// Falsification: let `PathOffers::answer` send its answer before the
    /// save. A failed save of B then leaves the mark of A, and the test
    /// goes RED.
    #[test]
    fn one_more_exchange_repairs_each_fault_order() {
        let faults = [
            Fault::TargetEndsAfterAnswer,
            Fault::AnswerLost,
            Fault::TargetWriteFails,
            Fault::LateClose,
            Fault::OpenerWriteFails,
        ];
        for fault in faults {
            let a_dir = tempfile::TempDir::new().unwrap();
            let b_dir = tempfile::TempDir::new().unwrap();
            let bad = tempfile::NamedTempFile::new().unwrap();
            let a_id = lptr_identity::DeviceId::from_spki(b"point a of the fault test");
            let b_id = lptr_identity::DeviceId::from_spki(b"point b of the fault test");
            let (a_offers, b_offers) = (PathOffers::new(), PathOffers::new());
            let b_own = side(&node_token(own_node()), b_dir.path());
            let old = side(&node_token(own_node()), a_dir.path());
            let ends = exchange_with(
                (&a_offers, &old, &a_id),
                (&b_offers, &b_own, &b_id),
                Fault::None,
            );
            assert_eq!(ends, (ExchangeEnd::Saved, Some(ExchangeEnd::Saved)));

            let new_token = node_token(own_node());
            let a_new = side(&new_token, a_dir.path());
            let a_fault = match fault {
                Fault::OpenerWriteFails => side(&new_token, bad.path()),
                _ => side(&new_token, a_dir.path()),
            };
            let b_fault = match fault {
                Fault::TargetWriteFails => side(&b_own.token, bad.path()),
                _ => side(&b_own.token, b_dir.path()),
            };
            exchange_with(
                (&a_offers, &a_fault, &a_id),
                (&b_offers, &b_fault, &b_id),
                fault,
            );
            assert!(
                mark_is_true((&a_offers, &a_new, &a_id), (b_dir.path(), &b_id)),
                "{fault:?}: the mark of the opener is true"
            );

            if !a_offers.confirmed(&a_new, &b_id) {
                exchange_with(
                    (&a_offers, &a_new, &a_id),
                    (&b_offers, &b_own, &b_id),
                    Fault::None,
                );
            } else if !b_offers.confirmed(&b_own, &a_id) {
                exchange_with(
                    (&b_offers, &b_own, &b_id),
                    (&a_offers, &a_new, &a_id),
                    Fault::None,
                );
            }
            let a_file = load_peer(a_dir.path(), &b_id).expect("the file of A");
            let b_file = load_peer(b_dir.path(), &a_id).expect("the file of B");
            assert_eq!(**a_file.peer_token(), *b_own.token, "{fault:?}: A");
            assert_eq!(**b_file.peer_token(), new_token, "{fault:?}: B");
            assert!(
                a_offers.confirmed(&a_new, &b_id),
                "{fault:?}: A holds the mark"
            );
            assert!(
                b_offers.confirmed(&b_own, &a_id),
                "{fault:?}: B holds the mark"
            );
            assert!(mark_is_true(
                (&a_offers, &a_new, &a_id),
                (b_dir.path(), &b_id)
            ));
            assert!(mark_is_true(
                (&b_offers, &b_own, &b_id),
                (a_dir.path(), &a_id)
            ));
        }
    }

    /// A failed save of the Target sends no answer, and the opener then
    /// holds no mark. The opener opens the next exchange, and both ends
    /// then hold the token of each other.
    ///
    /// Falsification: let `PathOffers::answer` send its answer before the
    /// save. The opener then saves with the mark, and the test goes RED.
    #[test]
    fn a_failed_save_sends_no_answer() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let bad = tempfile::NamedTempFile::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the write test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the write test");
        let (a_offers, b_offers) = (PathOffers::new(), PathOffers::new());
        let a_own = side(&node_token(own_node()), a_dir.path());
        let b_token = node_token(own_node());
        let ends = exchange_with(
            (&a_offers, &a_own, &a_id),
            (&b_offers, &side(&b_token, bad.path()), &b_id),
            Fault::None,
        );
        assert_eq!(ends, (ExchangeEnd::Nothing, Some(ExchangeEnd::WriteFailed)));
        assert!(load_peer(a_dir.path(), &b_id).is_none(), "A saves nothing");
        assert!(!a_offers.confirmed(&a_own, &b_id), "A holds no mark");

        let b_own = side(&b_token, b_dir.path());
        let ends = exchange_with(
            (&a_offers, &a_own, &a_id),
            (&b_offers, &b_own, &b_id),
            Fault::None,
        );
        assert_eq!(ends, (ExchangeEnd::Saved, Some(ExchangeEnd::Saved)));
        let a_file = load_peer(a_dir.path(), &b_id).expect("the file of A");
        assert_eq!(**a_file.peer_token(), b_token, "A holds the token of B");
        assert!(a_offers.confirmed(&a_own, &b_id), "A holds the mark");
    }

    /// A profile that ended takes no file. Its folder still exists, and
    /// the offer passes each check. The Target saves nothing, sends no
    /// answer, and closes the stream.
    ///
    /// Falsification: let `PathOffers::take_offer` skip the check of the
    /// life of the profile. The file is then saved, and the test goes RED.
    #[test]
    fn a_profile_that_ended_takes_no_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        own.life.end();
        let offers = PathOffers::new();
        let token = node_token(own_node());
        let (end, stream, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::WriteFailed);
        assert!(stream.sent.is_empty(), "no answer");
        assert!(stream.closed, "the stream closes");
        assert!(!peers_dir(tmp.path()).exists(), "no peer folder");
    }

    /// A save makes the peer folder only. A profile folder that is gone
    /// stays gone, and the Target sends no answer.
    ///
    /// Falsification: let `write_peer` make each missing folder. The
    /// profile folder then comes back, and the test goes RED.
    #[test]
    fn a_save_never_makes_the_profile_folder() {
        let tmp = tempfile::TempDir::new().unwrap();
        let gone = tmp.path().join("gone");
        let own = own_side(&gone);
        let offers = PathOffers::new();
        let token = node_token(own_node());
        let (end, stream, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::WriteFailed);
        assert!(stream.sent.is_empty(), "no answer");
        assert!(!gone.exists(), "no profile folder");
    }

    /// Run one exchange on a runtime with the real clock. The close of the
    /// opener waits for `delay`.
    fn exchange_in_real_time(
        open: (&PathOffers, &OwnSide, &lptr_identity::DeviceId),
        answer: (&PathOffers, &OwnSide, &lptr_identity::DeviceId),
        delay: Duration,
    ) -> (ExchangeEnd, ExchangeEnd) {
        let (mut a_end, mut b_end) = link(delay);
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                tokio::join!(
                    open.0.open(&mut a_end, open.1, answer.2),
                    answer.0.answer(&mut b_end, Some(answer.1), open.2)
                )
            })
    }

    /// Two exchanges of A with one peer B run at one time, one from each
    /// end. In the exchange of A, the lookup of the own client key stops
    /// after its read of the peer file. The exchange of B then runs, and
    /// B saves last. The keys of both peer files then fit each other.
    /// The own client key of each file is the client key of the other
    /// file.
    ///
    /// Falsification: let `own_client_key` take the lock of the keys
    /// after its read of the peer file. A then sends two keys, and the
    /// test goes RED.
    #[test]
    fn two_exchanges_with_one_peer_keep_one_client_key() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the key test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the key test");
        let (a_offers, b_offers) = (PathOffers::new(), PathOffers::new());
        let a_own = side(&node_token(own_node()), a_dir.path());
        let b_own = side(&node_token(own_node()), b_dir.path());
        let hold = a_offers.hold_for_test(super::PathStop::KeyLookup);
        std::thread::scope(|scope| {
            let a_opens = scope.spawn(|| {
                exchange_in_real_time(
                    (&a_offers, &a_own, &a_id),
                    (&b_offers, &b_own, &b_id),
                    Duration::ZERO,
                )
            });
            let clock = std::time::Instant::now();
            while !hold.is_reached() && clock.elapsed() < Duration::from_secs(10) {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(hold.is_reached(), "the lookup of A stops");
            let b_opens = scope.spawn(|| {
                exchange_in_real_time(
                    (&b_offers, &b_own, &b_id),
                    (&a_offers, &a_own, &a_id),
                    Duration::from_secs(2),
                )
            });
            // The save of A in the exchange of B comes first, when the
            // lookup of A holds no lock. The bound covers the other case.
            let clock = std::time::Instant::now();
            while !peer_path(a_dir.path(), &b_id).exists()
                && clock.elapsed() < Duration::from_secs(3)
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            hold.release();
            a_opens.join().unwrap();
            b_opens.join().unwrap();
        });
        let a_file = load_peer(a_dir.path(), &b_id).expect("the file of A");
        let b_file = load_peer(b_dir.path(), &a_id).expect("the file of B");
        let public = |file: &PeerFile| {
            lptr_transport::tailcat::client_public_key(file.own_client_key()).unwrap()
        };
        assert_eq!(
            public(&a_file),
            b_file.peer_client_key(),
            "B holds the key of A"
        );
        assert_eq!(
            public(&b_file),
            a_file.peer_client_key(),
            "A holds the key of B"
        );
    }

    /// A opens an exchange with B, and B answers with its first token. The
    /// save of A stops. B then starts again with a new token and opens an
    /// exchange with A. A saves the new token as the Target. The older save
    /// of A then goes on, and A refuses it. A holds the new token of B, and
    /// both marks are true.
    ///
    /// Falsification: drop the order check of `PathOffers::take_offer`. The
    /// older save then writes the first token of B over the new one, and
    /// the test goes RED.
    #[test]
    fn an_older_exchange_never_replaces_a_newer_save() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the order test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the order test");
        let (a_offers, b_offers) = (PathOffers::new(), PathOffers::new());
        // Both exchanges of A run in one life of its profile.
        let a_own = side(&node_token(own_node()), a_dir.path());
        let b_first = side(&node_token(own_node()), b_dir.path());
        let b_token = node_token(own_node());
        let (b_again, b_new) = (PathOffers::new(), side(&b_token, b_dir.path()));
        let hold = a_offers.hold_for_test(super::PathStop::Save);
        let (older, newer) = std::thread::scope(|scope| {
            let older = scope.spawn(|| {
                exchange_in_real_time(
                    (&a_offers, &a_own, &a_id),
                    (&b_offers, &b_first, &b_id),
                    Duration::ZERO,
                )
            });
            let clock = std::time::Instant::now();
            while !hold.is_reached() && clock.elapsed() < Duration::from_secs(10) {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(hold.is_reached(), "the older save of A stops");
            let newer = exchange_in_real_time(
                (&b_again, &b_new, &b_id),
                (&a_offers, &a_own, &a_id),
                Duration::ZERO,
            );
            hold.release();
            (older.join().unwrap(), newer)
        });
        let a_file = load_peer(a_dir.path(), &b_id).expect("the file of A");
        assert!(
            **a_file.peer_token() == b_token,
            "A holds the new token of B"
        );
        assert_eq!(newer, (ExchangeEnd::Saved, ExchangeEnd::Saved));
        assert_eq!(older.0, ExchangeEnd::Older, "A refuses its older save");
        assert!(a_offers.confirmed(&a_own, &b_id), "A holds the mark");
        assert!(b_again.confirmed(&b_new, &a_id), "B holds the mark");
        assert!(mark_is_true(
            (&a_offers, &a_own, &a_id),
            (b_dir.path(), &b_id)
        ));
        assert!(mark_is_true(
            (&b_again, &b_new, &b_id),
            (a_dir.path(), &a_id)
        ));
    }

    /// A is the Target of an exchange that B opens with its first token.
    /// The save of A stops. B comes back with a new token and opens a new
    /// exchange. A saves the new token as the Target. The older save of A
    /// then goes on. A refuses it and sends no answer, so the old opener of
    /// B saves nothing. One more exchange then leaves both ends with the
    /// current token of each other.
    ///
    /// Falsification: drop the order check of `PathOffers::take_offer`. The
    /// older save then writes the first token of B over the new one, and
    /// the test goes RED.
    #[test]
    fn a_target_refuses_an_older_save_after_the_peer_came_back() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the target order test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the target order test");
        let (a_offers, b_offers) = (PathOffers::new(), PathOffers::new());
        let a_own = side(&node_token(own_node()), a_dir.path());
        let b_first = side(&node_token(own_node()), b_dir.path());
        let b_token = node_token(own_node());
        let (b_again, b_new) = (PathOffers::new(), side(&b_token, b_dir.path()));
        let hold = a_offers.hold_for_test(super::PathStop::Save);
        let (older, newer) = std::thread::scope(|scope| {
            let older = scope.spawn(|| {
                exchange_in_real_time(
                    (&b_offers, &b_first, &b_id),
                    (&a_offers, &a_own, &a_id),
                    Duration::ZERO,
                )
            });
            let clock = std::time::Instant::now();
            while !hold.is_reached() && clock.elapsed() < Duration::from_secs(10) {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(hold.is_reached(), "the Target save of A stops");
            let newer = exchange_in_real_time(
                (&b_again, &b_new, &b_id),
                (&a_offers, &a_own, &a_id),
                Duration::ZERO,
            );
            hold.release();
            (older.join().unwrap(), newer)
        });
        let a_file = load_peer(a_dir.path(), &b_id).expect("the file of A");
        assert!(
            **a_file.peer_token() == b_token,
            "A holds the new token of B"
        );
        assert_eq!(newer, (ExchangeEnd::Saved, ExchangeEnd::Saved));
        assert_eq!(older.1, ExchangeEnd::Older, "A refuses its older save");
        assert_eq!(
            older.0,
            ExchangeEnd::Nothing,
            "the old opener gets no answer"
        );

        let ends = exchange_with(
            (&a_offers, &a_own, &a_id),
            (&b_again, &b_new, &b_id),
            Fault::None,
        );
        assert!(
            matches!(ends.0, ExchangeEnd::Saved | ExchangeEnd::Kept),
            "{ends:?}"
        );
        let a_file = load_peer(a_dir.path(), &b_id).expect("the file of A");
        let b_file = load_peer(b_dir.path(), &a_id).expect("the file of B");
        assert!(
            **a_file.peer_token() == b_token,
            "A holds the current token of B"
        );
        assert!(
            **b_file.peer_token() == *a_own.token,
            "B holds the current token of A"
        );
        assert!(a_offers.confirmed(&a_own, &b_id), "A holds the mark");
        assert!(b_again.confirmed(&b_new, &a_id), "B holds the mark");
    }

    /// The end of a node and the start of a new node each end the life of
    /// the old node. The profile folder and its peer folder stay, so only
    /// the life refuses the save.
    ///
    /// Falsification: let `TailcatPaths::clear_node` or `set_node` skip the
    /// end of the life. The save then lands, and the test goes RED.
    #[test]
    fn lan_tailcat_the_end_of_a_node_ends_its_life() {
        let tmp = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(peers_dir(tmp.path())).unwrap();
        let store_dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(std::sync::Mutex::new(
            lptr_trust::store::TrustStore::load(store_dir.path().to_path_buf()).unwrap(),
        ));
        let paths = Arc::new(TailcatPaths::new(store));
        let (stack, node) = start_closed_node();
        let token = lptr_transport::tailcat::test_token(0, &serde_json::json!([node]))
            .unwrap()
            .as_str()
            .to_string();
        let save = |own: &OwnSide| {
            let mut stream = FakeStream::new(vec![offer_body("tailcat", &token)]);
            tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
                .block_on(paths.offers().answer(&mut stream, Some(own), &peer()))
        };
        paths.set_node("cat", tmp.path(), &stack);
        let first = paths.own_side().expect("the node runs");
        paths.set_node("cat", tmp.path(), &stack);
        assert_eq!(
            save(&first),
            ExchangeEnd::WriteFailed,
            "a new node ends the old life"
        );
        assert!(load_peer(tmp.path(), &peer()).is_none());
        let second = paths.own_side().expect("the node runs");
        paths.clear_node("cat");
        assert_eq!(
            save(&second),
            ExchangeEnd::WriteFailed,
            "the end of the node ends its life"
        );
        assert!(load_peer(tmp.path(), &peer()).is_none(), "no file");
        assert!(peers_dir(tmp.path()).is_dir(), "the peer folder stays");
    }

    /// An older save of the Target sends no answer and closes the stream.
    /// The opener then saves nothing and holds no mark.
    ///
    /// Falsification: let `PathOffers::answer` send its answer after an
    /// `Older` end. The opener then saves, and the test goes RED.
    #[test]
    fn an_older_save_of_the_target_sends_no_answer() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the answer order test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the answer order test");
        let (a_offers, b_offers) = (PathOffers::new(), PathOffers::new());
        let a_own = side(&node_token(own_node()), a_dir.path());
        let b_own = side(&node_token(own_node()), b_dir.path());
        let hold = b_offers.hold_for_test(super::PathStop::Save);
        let (older, newer) = std::thread::scope(|scope| {
            let older = scope.spawn(|| {
                exchange_in_real_time(
                    (&a_offers, &a_own, &a_id),
                    (&b_offers, &b_own, &b_id),
                    Duration::ZERO,
                )
            });
            let clock = std::time::Instant::now();
            while !hold.is_reached() && clock.elapsed() < Duration::from_secs(10) {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(hold.is_reached(), "the Target save of B stops");
            let newer = exchange_in_real_time(
                (&b_offers, &b_own, &b_id),
                (&a_offers, &a_own, &a_id),
                Duration::ZERO,
            );
            hold.release();
            (older.join().unwrap(), newer)
        });
        assert_eq!(newer, (ExchangeEnd::Saved, ExchangeEnd::Saved));
        assert_eq!(older.1, ExchangeEnd::Older, "B refuses its older save");
        assert_eq!(older.0, ExchangeEnd::Nothing, "A gets no answer");
        assert!(a_offers.confirmed(&a_own, &b_id), "A holds the mark");
        assert!(mark_is_true(
            (&a_offers, &a_own, &a_id),
            (b_dir.path(), &b_id)
        ));
        assert!(mark_is_true(
            (&b_offers, &b_own, &b_id),
            (a_dir.path(), &a_id)
        ));
    }

    /// Start a node on a relay region of a closed loopback port. The node
    /// reaches no relay server and no other host.
    fn start_closed_node() -> (
        Arc<dyn lptr_transport::stack::NetworkStack>,
        serde_json::Value,
    ) {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|socket| socket.local_addr())
            .map(|address| address.port())
            .unwrap();
        let node = serde_json::json!({
            "Name": "1",
            "RegionID": 900,
            "HostName": "127.0.0.1",
            "IPv4": "127.0.0.1",
            "DERPPort": port,
            "STUNPort": -1,
        });
        let region = serde_json::json!({ "RegionID": 900, "RegionCode": "own", "Nodes": [node] });
        let (node_key, psk) = lptr_transport::tailcat::new_keys().unwrap();
        let (check_key, _) = lptr_transport::tailcat::new_keys().unwrap();
        let config = lptr_transport::tailcat::TailcatConfig {
            node_key,
            psk,
            check_key,
            relay: lptr_transport::tailcat::TailcatRelay::Region(region.to_string()),
        };
        let stack = lptr_transport::tailcat::TailcatNode::start(&config).unwrap();
        (Arc::new(stack), node)
    }

    /// Two calls of the peer list run at one time. The first one stops
    /// after its read of the saved peers, with one peer. A second peer is
    /// then saved, and its call of the peer list runs. The first call
    /// goes on. The node then holds both peers.
    ///
    /// Falsification: let `TailcatPaths::apply_peers` read the saved peers
    /// before it takes the life of the profile. The older list then lands
    /// last, and the test goes RED.
    #[test]
    fn lan_tailcat_the_newest_peer_list_wins() {
        let tmp = tempfile::TempDir::new().unwrap();
        let store_dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(std::sync::Mutex::new(
            lptr_trust::store::TrustStore::load(store_dir.path().to_path_buf()).unwrap(),
        ));
        let record = |name: &str, seed: u8| {
            let key = lptr_identity::SpkiDer::from(vec![seed; 91]);
            let id = lptr_identity::DeviceId::from_spki(key.as_bytes());
            store
                .lock()
                .unwrap()
                .insert(lptr_trust::store::PeerRecord {
                    device_id: id.clone(),
                    public_key_spki: key,
                    display_name: name.to_string(),
                    linked_at: 1000,
                    last_seen: 1000,
                    control_grant: None,
                    control_link: Some(lptr_trust::store::ControlLink { since: 1000 }),
                })
                .unwrap();
            id
        };
        let first = record("first", 41);
        let second = record("second", 42);
        let paths = Arc::new(TailcatPaths::new(Arc::clone(&store)));
        let (stack, node) = start_closed_node();
        paths.set_node("cat", tmp.path(), &stack);
        let own = paths.own_side().expect("the node runs");
        let save = |peer: &lptr_identity::DeviceId| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            let token = lptr_transport::tailcat::test_token(0, &serde_json::json!([node]))
                .unwrap()
                .as_str()
                .to_string();
            let mut stream = FakeStream::new(vec![offer_body("tailcat", &token)]);
            runtime.block_on(paths.offers().answer(&mut stream, Some(&own), peer))
        };
        assert_eq!(save(&first), ExchangeEnd::Saved);
        assert!(paths.apply_peers(), "the node takes the first list");
        let hold = paths.offers().hold_for_test(super::PathStop::PeerList);
        std::thread::scope(|scope| {
            let older = scope.spawn(|| paths.apply_peers());
            let clock = std::time::Instant::now();
            while !hold.is_reached() && clock.elapsed() < Duration::from_secs(10) {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(hold.is_reached(), "the first call stops");
            let newer = scope.spawn(|| (save(&second), paths.apply_peers()));
            let clock = std::time::Instant::now();
            while !newer.is_finished() && clock.elapsed() < Duration::from_secs(2) {
                std::thread::sleep(Duration::from_millis(5));
            }
            hold.release();
            assert!(older.join().unwrap(), "the older call ends");
            assert_eq!(newer.join().unwrap(), (ExchangeEnd::Saved, true));
        });
        let mut names: Vec<String> = stack
            .peers_sync()
            .into_iter()
            .map(|peer| peer.name)
            .collect();
        names.sort();
        assert_eq!(names, ["first", "second"], "the node holds both peers");
    }

    /// The peer file already holds the same token, the same client key,
    /// and the same mark. A second exchange with the same offer then
    /// writes no file: the file keeps its inode and its bytes. The answer
    /// stays the own offer.
    ///
    /// Falsification: let `PathOffers::take_offer` write an equal file.
    /// The rename then gives the file a new inode, and the test goes RED.
    #[cfg(unix)]
    #[test]
    fn an_equal_offer_writes_nothing() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = PathOffers::new();
        let token = node_token(own_node());
        let (end, first, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Saved);
        let path = peer_path(tmp.path(), &peer());
        let (inode, bytes) = (
            std::fs::metadata(&path).unwrap().ino(),
            std::fs::read(&path).unwrap(),
        );
        let (end, second, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Kept, "the save writes nothing");
        assert_eq!(second.sent, first.sent, "the same answer");
        assert_eq!(
            std::fs::metadata(&path).unwrap().ino(),
            inode,
            "no new file"
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "the same bytes");

        let other = node_token(own_node());
        let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &other)]);
        assert_eq!(end, ExchangeEnd::Saved, "a new token is saved");
        assert_ne!(std::fs::metadata(&path).unwrap().ino(), inode, "a new file");
    }

    /// The peer file holds the same offer, but the file has mode 0644 and
    /// its folder mode 0755. The same offer then writes the file again, and
    /// both modes are private again.
    ///
    /// Falsification: let `PathOffers::take_offer` skip the compare of the
    /// modes. The offer is then kept, and the test goes RED.
    #[cfg(unix)]
    #[test]
    fn an_equal_offer_repairs_the_file_modes() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = PathOffers::new();
        let token = node_token(own_node());
        let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Saved);
        let path = peer_path(tmp.path(), &peer());
        let set = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        set(&path, 0o644);
        set(&peers_dir(tmp.path()), 0o755);
        let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Saved, "a wrong mode is no equal file");
        assert_eq!(mode_of(&path), 0o600);
        assert_eq!(mode_of(&peers_dir(tmp.path())), 0o700);
        let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Kept, "the repaired file is kept");
    }

    /// The client key of the own offer in one answer.
    fn sent_client_key(stream: &FakeStream) -> [u8; lptr_proto::PATH_CLIENT_KEY_BYTES] {
        match lptr_proto::decode_path_msg(&stream.sent[0]) {
            Ok(lptr_proto::PathMsg::Offer { client_key, .. }) => client_key,
            other => panic!("the answer is an own offer: {other:?}"),
        }
    }

    /// A refused offer leaves a client key of the profile in the cache.
    /// Another profile then makes its own key for the same peer. The end of
    /// the first profile clears its keys: a new life of it makes a new key
    /// too.
    ///
    /// Falsification: let the cache of the client keys take the Device ID
    /// alone as its key. The second profile then sends the key of the
    /// first, and the test goes RED.
    #[test]
    fn a_cached_client_key_stays_with_its_profile() {
        let first_dir = tempfile::TempDir::new().unwrap();
        let other_dir = tempfile::TempDir::new().unwrap();
        let offers = PathOffers::new();
        let refused = node_token(with(own_node(), "HostName", "relay.example.org"));
        let first = own_side(first_dir.path());
        let (end, stream, _) = answer_with(&offers, &first, vec![offer_body("tailcat", &refused)]);
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));
        let cached = sent_client_key(&stream);
        let (end, stream, _) = answer_with(&offers, &first, vec![offer_body("tailcat", &refused)]);
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));
        assert!(
            sent_client_key(&stream) == cached,
            "one profile keeps its key"
        );

        let other = own_side(other_dir.path());
        let (_, stream, _) = answer_with(&offers, &other, vec![offer_body("tailcat", &refused)]);
        assert!(
            sent_client_key(&stream) != cached,
            "another profile gets its own key"
        );

        first.life.end();
        offers.forget_profile(first_dir.path());
        assert_eq!(offers.cause_of(&peer()), None, "the end clears the causes");
        let again = own_side(first_dir.path());
        let (_, stream, _) = answer_with(&offers, &again, vec![offer_body("tailcat", &refused)]);
        assert!(
            sent_client_key(&stream) != cached,
            "the end clears the keys"
        );
    }

    /// The mark of an offer is the SHA-256 digest of the token, a line
    /// break, and the public client key. Fixed inputs give a fixed mark.
    ///
    /// Falsification: leave the token or the client key out of
    /// `offer_mark`. The digest then changes, and the test goes RED.
    #[test]
    fn the_offer_mark_has_a_fixed_value() {
        let key = format!("nodekey:{}", "00".repeat(32));
        assert_eq!(
            offer_mark("tcAAAA", &key),
            "5c936d59f54f934aaf7f26cf6b8592426ab1c91ab5f64bbb91ec698ed2a4769b"
        );
    }

    /// A refused offer leaves the saved file of the peer as it was. The
    /// file keeps its bytes, so it also keeps its mark.
    ///
    /// Falsification: let a refused offer write the mark of the own offer
    /// into the old file. The bytes then change, and the test goes RED.
    #[test]
    fn a_refused_offer_leaves_the_saved_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        let offers = PathOffers::new();
        let token = node_token(own_node());
        let (end, _, _) = answer_with(
            &offers,
            &own_side(tmp.path()),
            vec![offer_body("tailcat", &token)],
        );
        assert_eq!(end, ExchangeEnd::Saved);
        let path = peer_path(tmp.path(), &peer());
        let bytes = std::fs::read(&path).unwrap();
        let refused = node_token(with(own_node(), "HostName", "relay.example.org"));
        let own = own_side(tmp.path());
        let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &refused)]);
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "the file stays");
        assert!(
            !offers.confirmed(&own, &peer()),
            "the new own offer has no mark"
        );
    }

    /// An offer with the network value `other` gets `path_none`, and the
    /// Target saves nothing. A Target with no Tailcat profile answers
    /// `path_none` to a Tailcat offer.
    ///
    /// Falsification: let `PathOffers::answer` take an offer of each
    /// network. The answer then is the own offer, and the test goes RED.
    #[test]
    fn an_unknown_network_gets_path_none() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = PathOffers::new();
        let token = node_token(own_node());
        let (end, stream, _) = answer_with(&offers, &own, vec![offer_body("other", &token)]);
        assert_eq!(end, ExchangeEnd::Nothing);
        assert_eq!(
            lptr_proto::decode_path_msg(&stream.sent[0]),
            Ok(lptr_proto::PathMsg::None {
                network: "other".to_string()
            })
        );
        assert!(load_peer(tmp.path(), &peer()).is_none());

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let mut stream = FakeStream::new(vec![offer_body("tailcat", &token)]);
        let end = runtime.block_on(offers.answer(&mut stream, None, &peer()));
        assert_eq!(end, ExchangeEnd::Nothing);
        assert_eq!(
            lptr_proto::decode_path_msg(&stream.sent[0]),
            Ok(lptr_proto::PathMsg::None {
                network: "tailcat".to_string()
            })
        );
    }

    /// A peer file that does not parse reads as no file, and the read
    /// deletes it.
    ///
    /// Falsification: drop the delete of `load_path`. The broken file
    /// then stays, and the test goes RED.
    #[test]
    fn a_broken_peer_file_is_deleted_at_its_read() {
        let tmp = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(peers_dir(tmp.path())).unwrap();
        let path = peer_path(tmp.path(), &peer());
        std::fs::write(&path, "{").unwrap();
        assert!(load_peer(tmp.path(), &peer()).is_none());
        assert!(!path.exists(), "the broken file is gone");
        std::fs::write(&path, "{").unwrap();
        assert!(saved_peers(tmp.path()).is_empty());
        assert!(!path.exists(), "the list deletes the broken file too");
    }
}
