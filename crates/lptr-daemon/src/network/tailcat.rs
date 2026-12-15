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
pub(crate) use offer::StreamSession;
pub use offer::{
    CAUSE_RELAY_DIFFERS, EXCHANGE_BOUND, OfferFault, PEERS_DIR, PathOffers, PeerFile, RelayNode,
    RelaySource, TailcatPaths, check_offer, client_key_bytes, client_key_text, load_peer,
    offer_mark, peer_address, peer_path, peers_dir, saved_peers, token_form,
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
    use super::offer::{ExchangeEnd, OwnSide, PathStream, ProfileLife, StreamSession};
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
        assert!(
            std::fs::read(dir.join(KEYS_FILE)).unwrap() == before,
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

    /// The number of the next offer body of the tests. Each body takes a
    /// higher number than each earlier body.
    static NEXT_NUMBER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1000);

    /// The body of an offer of `network` with `token`. The body takes a
    /// higher number than each earlier body of the tests.
    fn offer_body(network: &str, token: &str) -> Vec<u8> {
        let number = NEXT_NUMBER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        numbered_body(network, token, number)
    }

    /// The body of an offer of `network` with `token` and `number`.
    fn numbered_body(network: &str, token: &str, number: u64) -> Vec<u8> {
        lptr_proto::encode_path_msg(&lptr_proto::PathMsg::Offer {
            network: network.to_string(),
            token: Zeroizing::new(token.to_string()),
            client_key: [9u8; lptr_proto::PATH_CLIENT_KEY_BYTES],
            number,
        })
        .unwrap()
        .to_vec()
    }

    /// The offer state of a Service whose number file is in `dir`.
    fn offers_at(dir: &Path) -> PathOffers {
        PathOffers::new(PathNumbers::new(dir))
    }

    /// The offer state of a Service whose number file is in `dir`, with
    /// the clock `now`.
    fn offers_at_clock(dir: &Path, now: u64) -> PathOffers {
        PathOffers::new(PathNumbers::with_clock(dir, move || now))
    }

    /// The command queue of the open Session of the tests. The test
    /// process keeps both ends for its whole time.
    static OPEN_SESSION: std::sync::LazyLock<(
        tokio::sync::mpsc::Sender<crate::SessionCmd>,
        tokio::sync::mpsc::Receiver<crate::SessionCmd>,
    )> = std::sync::LazyLock::new(|| tokio::sync::mpsc::channel(1));

    /// A Session that stays open.
    fn live() -> StreamSession {
        StreamSession::of(&OPEN_SESSION.0)
    }

    /// A Session that the test closes: it drops the receiver.
    fn session() -> (
        StreamSession,
        tokio::sync::mpsc::Sender<crate::SessionCmd>,
        tokio::sync::mpsc::Receiver<crate::SessionCmd>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        (StreamSession::of(&tx), tx, rx)
    }

    /// The own side of a Point with `token`, the relay source `source`,
    /// and the folder `dir`. Its life is live.
    fn side_with(token: &str, source: RelaySource, dir: &Path) -> OwnSide {
        let token = Zeroizing::new(token.to_string());
        OwnSide {
            token: Arc::new(move || Some(token.clone())),
            source,
            dir: dir.to_path_buf(),
            life: ProfileLife::new(),
        }
    }

    /// The token of the own side `own`.
    fn token_of(own: &OwnSide) -> String {
        own.token().expect("the own side has a token").to_string()
    }

    /// The own side of an exchange. It holds a profile folder and a
    /// token of the library on the relay server of the user.
    fn own_side(dir: &Path) -> OwnSide {
        side_with(&node_token(own_node()), own_source(), dir)
    }

    /// The decoded answer of the Target on `stream`.
    fn answer_of(stream: &FakeStream) -> lptr_proto::PathMsg {
        assert_eq!(stream.sent.len(), 1, "one answer");
        lptr_proto::decode_path_msg(&stream.sent[0]).expect("the answer decodes")
    }

    /// Whether the answer on `stream` is `path_none`.
    fn is_none_answer(stream: &FakeStream) -> bool {
        matches!(answer_of(stream), lptr_proto::PathMsg::None { .. })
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
            runtime.block_on(offers.answer(&mut stream, Some(own), &peer(), &live()))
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
        let (end, time) = run_paused(offers.open(&mut stream, own, &peer(), &live()));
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
    /// peer, and an own client key. The answer is the own offer with the
    /// same client key and a number. A Target sets no mark, so the peer
    /// did not confirm the own offer.
    ///
    /// Falsification: let the save of a Target write the mark of its own
    /// offer. The file then holds a mark, and the test goes RED.
    #[test]
    fn a_valid_offer_is_saved_and_the_target_sets_no_mark() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = offers_at(tmp.path());
        let token = node_token(own_node());
        let (end, stream, lines) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Saved, "{lines:?}");
        assert!(stream.closed, "the Target closes the stream");
        assert_eq!(stream.sent.len(), 1, "one answer");
        let Ok(lptr_proto::PathMsg::Offer {
            network,
            token: sent_token,
            client_key,
            number,
        }) = lptr_proto::decode_path_msg(&stream.sent[0])
        else {
            panic!("the answer is the own offer");
        };
        assert_eq!(network, "tailcat");
        assert_eq!(*sent_token, token_of(&own));
        assert!(number > 0, "the answer carries a number");
        let file = load_peer(tmp.path(), &peer()).expect("the peer file");
        assert_eq!(**file.peer_token(), token);
        assert_eq!(file.peer_client_key(), client_key_text(&[9u8; 32]));
        let own_public = lptr_transport::tailcat::client_public_key(file.own_client_key()).unwrap();
        assert_eq!(client_key_bytes(&own_public), Some(client_key));
        assert_eq!(file.confirmed_offer(), None, "a Target sets no mark");
        assert!(!offers.confirmed(&own, &peer()));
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
        let offers = offers_at(tmp.path());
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
        let offers = offers_at(tmp.path());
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
                (Value::Text("number".into()), Value::from(1u64)),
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
    /// cause and holds no token. The Target answers `path_none`. A later
    /// valid offer clears the cause.
    ///
    /// Falsification: let check two of `check_offer` pass each host. The
    /// offer is then saved, and the test goes RED.
    #[test]
    fn a_relay_outside_the_own_source_reads_relay_differs() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = offers_at(tmp.path());
        let token = node_token(with(own_node(), "HostName", "relay.example.org"));
        let (end, stream, lines) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));
        assert_not_saved(&token, end, tmp.path(), &lines);
        assert_eq!(offers.cause_of(&peer()), Some(CAUSE_RELAY_DIFFERS));
        assert!(
            lines.iter().any(|line| line.contains(CAUSE_RELAY_DIFFERS)),
            "the line names the cause: {lines:?}"
        );
        assert!(is_none_answer(&stream), "a failed check gets path_none");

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
        let offers = offers_at(tmp.path());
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
        let own = side_with(
            &node_token(node_json(&first)),
            RelaySource::of_nodes(vec![first.clone(), second.clone()]),
            tmp.path(),
        );
        let offers = offers_at(tmp.path());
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
        let offers = offers_at(tmp.path());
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
        let offers = offers_at(tmp.path());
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
        let offers = offers_at(tmp.path());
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
    /// after the answer. The peer file holds the token of the peer and no
    /// mark.
    ///
    /// Falsification: let `PathOffers::answer` send its answer before the
    /// save. The file is then missing at the send, and the test goes RED.
    #[test]
    fn the_target_saves_before_its_answer() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = offers_at(tmp.path());
        let token = node_token(own_node());
        let mut stream = FakeStream::with_tail(vec![offer_body("tailcat", &token)], Tail::Hang);
        stream.watch = Some(peer_path(tmp.path(), &peer()));
        let (end, time) = run_paused(async {
            tokio::time::timeout(
                Duration::from_secs(1),
                offers.answer(&mut stream, Some(&own), &peer(), &live()),
            )
            .await
        });
        assert!(end.is_err(), "the Target still waits for the close");
        assert_eq!(time, Duration::from_secs(1), "the test drops the Target");
        assert_eq!(stream.sent.len(), 1, "one answer");
        assert_eq!(stream.seen_at_send, [true], "the file exists at the answer");
        let file = load_peer(tmp.path(), &peer()).expect("the peer file");
        assert_eq!(**file.peer_token(), token);
        assert!(!offers.confirmed(&own, &peer()), "a Target sets no mark");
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
        let offers = offers_at(tmp.path());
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
        let offers = offers_at(tmp.path());
        let mut stream = FakeStream::with_tail(vec![], Tail::Silent);
        let (end, time) = run_paused(offers.answer(&mut stream, Some(&own), &peer(), &live()));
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
        let offers = offers_at(tmp.path());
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
    /// then holds the new token of A, and A holds the token of B. A, the
    /// opener, holds the mark. B, the Target, holds none.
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
        let (a_offers, b_offers) = (offers_at(a_dir.path()), offers_at(b_dir.path()));
        let b_own = own_side(b_dir.path());
        let session = live();
        let exchange = |a_own: &OwnSide, delay: Duration| {
            let (mut a_end, mut b_end) = link(delay);
            run_paused(async {
                tokio::join!(
                    a_offers.open(&mut a_end, a_own, &b_id, &session),
                    b_offers.answer(&mut b_end, Some(&b_own), &a_id, &session)
                )
            })
        };

        let old = own_side(a_dir.path());
        let ((a_end, b_end), _) = exchange(&old, Duration::ZERO);
        assert_eq!((a_end, b_end), (ExchangeEnd::Saved, ExchangeEnd::Saved));
        let held = load_peer(b_dir.path(), &a_id).expect("the file of B");
        assert_eq!(**held.peer_token(), token_of(&old));

        let new = OwnSide {
            token: own_side(a_dir.path()).token,
            ..old
        };
        let late = EXCHANGE_BOUND + Duration::from_secs(5);
        let ((a_end, b_end), time) = exchange(&new, late);
        assert!(time >= late, "the close of A comes late: {time:?}");
        assert_eq!((a_end, b_end), (ExchangeEnd::Saved, ExchangeEnd::Saved));
        let held = load_peer(b_dir.path(), &a_id).expect("the file of B");
        assert_eq!(**held.peer_token(), token_of(&new), "B holds the new token");
        let held = load_peer(a_dir.path(), &b_id).expect("the file of A");
        assert_eq!(
            **held.peer_token(),
            token_of(&b_own),
            "A holds the token of B"
        );
        assert!(a_offers.confirmed(&new, &b_id), "A holds the mark");
        assert!(
            !b_offers.confirmed(&b_own, &a_id),
            "B, the Target, holds none"
        );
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
        side_with(token, own_source(), dir)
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
        let open_s = live();
        match fault {
            Fault::TargetEndsAfterAnswer => b_end.cut_after_send = true,
            Fault::AnswerLost => b_end.tx = None,
            _ => {}
        }
        let (ends, _) = run_paused(async {
            tokio::join!(open.0.open(&mut a_end, open.1, answer.2, &open_s), async {
                let target = answer.0.answer(&mut b_end, Some(answer.1), open.2, &open_s);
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
        **y_file.peer_token() == token_of(x.1) && y_file.peer_client_key() == x_public
    }

    /// The marks stay true. A holds a new token, and an exchange of A
    /// with B meets one fault of the list. The mark of the opener A is
    /// then true. Each end with no mark then opens one more exchange.
    /// After them, each end holds the current token of the other end, and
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
            let (a_offers, b_offers) = (offers_at(a_dir.path()), offers_at(b_dir.path()));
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
                Fault::TargetWriteFails => side(&token_of(&b_own), bad.path()),
                _ => side(&token_of(&b_own), b_dir.path()),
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
            }
            if !b_offers.confirmed(&b_own, &a_id) {
                exchange_with(
                    (&b_offers, &b_own, &b_id),
                    (&a_offers, &a_new, &a_id),
                    Fault::None,
                );
            }
            let a_file = load_peer(a_dir.path(), &b_id).expect("the file of A");
            let b_file = load_peer(b_dir.path(), &a_id).expect("the file of B");
            assert_eq!(**a_file.peer_token(), token_of(&b_own), "{fault:?}: A");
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
        let (a_offers, b_offers) = (offers_at(a_dir.path()), offers_at(b_dir.path()));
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
    /// answer, and closes the stream. An opener of that profile composes
    /// no message and reads no key.
    ///
    /// Falsification: let `PathOffers::compose` skip the check of the
    /// life. The opener then sends a message, and the test goes RED.
    #[test]
    fn a_profile_that_ended_takes_no_file() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        own.life.end();
        let offers = offers_at(tmp.path());
        let token = node_token(own_node());
        let (end, stream, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::WriteFailed);
        assert!(stream.sent.is_empty(), "no answer");
        assert!(stream.closed, "the stream closes");
        assert!(!peers_dir(tmp.path()).exists(), "no peer folder");
        let (end, stream, _) = open_with(&offers, &own, FakeStream::new(vec![]));
        assert_eq!(end, ExchangeEnd::Nothing);
        assert!(stream.sent.is_empty(), "an ended life composes nothing");
        assert!(stream.closed, "the opener closes the stream");
        assert!(!tmp.path().join(NUMBER_FILE).exists(), "no number taken");
        let refused = node_token(with(own_node(), "HostName", "relay.example.org"));
        let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &refused)]);
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));
        assert_eq!(
            offers.cause_of(&peer()),
            None,
            "an ended life sets no cause"
        );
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
        let offers = offers_at(tmp.path());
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
        exchange_on(open, answer, delay, &live())
    }

    /// Run one exchange on the Session `session`, on a runtime with the
    /// real clock. The close of the opener waits for `delay`.
    fn exchange_on(
        open: (&PathOffers, &OwnSide, &lptr_identity::DeviceId),
        answer: (&PathOffers, &OwnSide, &lptr_identity::DeviceId),
        delay: Duration,
        session: &StreamSession,
    ) -> (ExchangeEnd, ExchangeEnd) {
        let (mut a_end, mut b_end) = link(delay);
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(async {
                tokio::join!(
                    open.0.open(&mut a_end, open.1, answer.2, session),
                    answer.0.answer(&mut b_end, Some(answer.1), open.2, session)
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
    /// Falsification: let `own_key` keep no key in the memory. A then
    /// sends two keys, and the test goes RED.
    #[test]
    fn two_exchanges_with_one_peer_keep_one_client_key() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the key test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the key test");
        let (a_offers, b_offers) = (offers_at(a_dir.path()), offers_at(b_dir.path()));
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

    /// Wait until `hold` is reached, with a bound of 10 s.
    fn reach(hold: &super::PathHold, what: &str) {
        let clock = std::time::Instant::now();
        while !hold.is_reached() && clock.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(hold.is_reached(), "{what}");
    }

    /// A opens an exchange with B, and B answers with its first token. The
    /// save of A stops. B then starts again with a new token and opens an
    /// exchange with A. A saves the new token as the Target. The older save
    /// of A then goes on. Its number is lower, and its values differ, so A
    /// takes nothing. A, the opener, still sets its mark. A holds the new
    /// token of B, and both marks are true.
    ///
    /// Falsification: let the number compare of `PathOffers::save` take an
    /// equal or lower number. The older save then writes the first token
    /// of B over the new one, and the test goes RED.
    #[test]
    fn an_older_offer_never_replaces_a_newer_save() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the order test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the order test");
        let (a_offers, b_offers) = (offers_at(a_dir.path()), offers_at(b_dir.path()));
        let a_own = side(&node_token(own_node()), a_dir.path());
        let b_first = side(&node_token(own_node()), b_dir.path());
        let b_token = node_token(own_node());
        // B starts again: a new Service on the same data folder.
        let (b_again, b_new) = (offers_at(b_dir.path()), side(&b_token, b_dir.path()));
        let hold = a_offers.hold_for_test(super::PathStop::Save);
        let (older, newer) = std::thread::scope(|scope| {
            let older = scope.spawn(|| {
                exchange_in_real_time(
                    (&a_offers, &a_own, &a_id),
                    (&b_offers, &b_first, &b_id),
                    Duration::ZERO,
                )
            });
            reach(&hold, "the older save of A stops");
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
        assert_eq!(
            older.0,
            ExchangeEnd::Stale,
            "A takes nothing of its older answer"
        );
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
    /// then goes on. Its number is lower and its values differ, so A takes
    /// nothing and answers `path_none`. The old opener of B then saves
    /// nothing and sets no mark. One more exchange of each end then leaves
    /// both ends with the current token of each other and true marks.
    ///
    /// Falsification: let the Target answer with its offer when the number
    /// is not higher and the values differ. The old opener of B then sets
    /// its mark, and the test goes RED.
    #[test]
    fn a_target_answers_path_none_to_an_older_offer_after_the_peer_came_back() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the target order test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the target order test");
        let (a_offers, b_offers) = (offers_at(a_dir.path()), offers_at(b_dir.path()));
        let a_own = side(&node_token(own_node()), a_dir.path());
        let b_first = side(&node_token(own_node()), b_dir.path());
        let b_token = node_token(own_node());
        let (b_again, b_new) = (offers_at(b_dir.path()), side(&b_token, b_dir.path()));
        let hold = a_offers.hold_for_test(super::PathStop::Save);
        let (older, newer) = std::thread::scope(|scope| {
            let older = scope.spawn(|| {
                exchange_in_real_time(
                    (&b_offers, &b_first, &b_id),
                    (&a_offers, &a_own, &a_id),
                    Duration::ZERO,
                )
            });
            reach(&hold, "the Target save of A stops");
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
        assert_eq!(older.1, ExchangeEnd::Stale, "A takes nothing");
        assert_eq!(
            older.0,
            ExchangeEnd::Nothing,
            "the old opener gets path_none"
        );
        assert!(
            b_again.confirmed(&b_new, &a_id),
            "B holds the mark of its new offer"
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
            **b_file.peer_token() == token_of(&a_own),
            "B holds the current token of A"
        );
        assert!(a_offers.confirmed(&a_own, &b_id), "A holds the mark");
        assert!(b_again.confirmed(&b_new, &a_id), "B holds the mark");
    }

    /// The end of a node and the start of a new node each end the life of
    /// the old node. The profile folder and its peer folder stay, so only
    /// the life refuses the save. The start of a new node also clears the
    /// own client keys and the causes of the old life. So the new life
    /// sends a new key after the loss of the peer file.
    ///
    /// Falsification: let `TailcatPaths::set_node` put the new node in the
    /// slot before the end of the old life. The old life then stays live,
    /// its save lands, and the test goes RED.
    #[test]
    fn lan_tailcat_the_end_of_a_node_ends_its_life() {
        let tmp = tempfile::TempDir::new().unwrap();
        std::fs::create_dir(peers_dir(tmp.path())).unwrap();
        let store_dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(std::sync::Mutex::new(
            lptr_trust::store::TrustStore::load(store_dir.path().to_path_buf()).unwrap(),
        ));
        let paths = Arc::new(TailcatPaths::new(store, store_dir.path()));
        let (stack, node) = start_closed_node();
        let token = lptr_transport::tailcat::test_token(0, &serde_json::json!([node]))
            .unwrap()
            .as_str()
            .to_string();
        let answer = |own: &OwnSide, body: Vec<u8>| {
            let mut stream = FakeStream::new(vec![body]);
            let end = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap()
                .block_on(
                    paths
                        .offers()
                        .answer(&mut stream, Some(own), &peer(), &live()),
                );
            (end, stream)
        };
        let save = |own: &OwnSide| answer(own, offer_body("tailcat", &token)).0;
        paths.set_node("cat", tmp.path(), &stack);
        let first = paths.own_side().expect("the node runs");
        let (end, stream) = answer(&first, offer_body("tailcat", &token));
        assert_eq!(end, ExchangeEnd::Saved);
        let first_key = sent_client_key(&stream);
        std::fs::remove_file(peer_path(tmp.path(), &peer())).unwrap();
        let refused = node_token(with(own_node(), "HostName", "relay.example.org"));
        let (end, _) = answer(&first, offer_body("tailcat", &refused));
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));
        assert_eq!(paths.offers().cause_of(&peer()), Some(CAUSE_RELAY_DIFFERS));

        paths.set_node("cat", tmp.path(), &stack);
        assert_eq!(
            paths.offers().cause_of(&peer()),
            None,
            "a new node clears the causes of the old life"
        );
        assert_eq!(
            save(&first),
            ExchangeEnd::WriteFailed,
            "a new node ends the old life"
        );
        assert!(load_peer(tmp.path(), &peer()).is_none());
        let second = paths.own_side().expect("the node runs");
        let (end, stream) = answer(&second, offer_body("tailcat", &token));
        assert_eq!(end, ExchangeEnd::Saved);
        assert!(
            sent_client_key(&stream) != first_key,
            "a new node clears the keys of the old life"
        );
        let bytes = std::fs::read(peer_path(tmp.path(), &peer())).unwrap();
        paths.clear_node("cat");
        assert_eq!(
            save(&second),
            ExchangeEnd::WriteFailed,
            "the end of the node ends its life"
        );
        assert!(
            std::fs::read(peer_path(tmp.path(), &peer())).unwrap() == bytes,
            "no write"
        );
        assert!(peers_dir(tmp.path()).is_dir(), "the peer folder stays");
    }

    /// An older save of the Target with the same values goes on after a
    /// newer exchange. Its number is lower, but the file holds the values
    /// of its request. So the Target answers with its own offer, and the
    /// opener sets its mark. The marks of both ends are then true.
    ///
    /// Falsification: let the Target answer `path_none` to each number
    /// that is not higher. The opener then sets no mark, and the test goes
    /// RED.
    #[test]
    fn an_older_equal_offer_of_the_target_gets_the_own_offer() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the answer order test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the answer order test");
        let (a_offers, b_offers) = (offers_at(a_dir.path()), offers_at(b_dir.path()));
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
            reach(&hold, "the Target save of B stops");
            let newer = exchange_in_real_time(
                (&b_offers, &b_own, &b_id),
                (&a_offers, &a_own, &a_id),
                Duration::ZERO,
            );
            hold.release();
            (older.join().unwrap(), newer)
        });
        assert_eq!(newer, (ExchangeEnd::Saved, ExchangeEnd::Saved));
        assert_eq!(older.1, ExchangeEnd::Kept, "B already holds the values");
        assert_eq!(older.0, ExchangeEnd::Saved, "A writes its mark");
        assert!(a_offers.confirmed(&a_own, &b_id), "A holds the mark");
        assert!(b_offers.confirmed(&b_own, &a_id), "B holds the mark");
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
    pub(super) fn start_closed_node() -> (
        Arc<dyn lptr_transport::stack::NetworkStack>,
        serde_json::Value,
    ) {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|socket| socket.local_addr())
            .map(|address| address.port())
            .unwrap();
        start_closed_node_on(port)
    }

    /// Start a node on a relay region with the closed loopback port
    /// `port`. Two nodes on one port have the same relay source.
    pub(super) fn start_closed_node_on(
        port: u16,
    ) -> (
        Arc<dyn lptr_transport::stack::NetworkStack>,
        serde_json::Value,
    ) {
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

    /// A stack double for the overlay accept loop. It holds a real node,
    /// so the loop takes the double as a Tailcat node. Each listen gives
    /// the next connection that the test sent. A listen fails after the
    /// test drops its sender, and the loop then ends.
    struct AcceptDouble {
        /// The node that the double names.
        node: Arc<dyn lptr_transport::stack::NetworkStack>,
        /// The connections of the test, in order.
        conns: tokio::sync::Mutex<
            tokio::sync::mpsc::UnboundedReceiver<lptr_transport::stack::OverlayAccept>,
        >,
    }

    impl lptr_transport::stack::NetworkStack for AcceptDouble {
        fn state_sync(&self) -> lptr_transport::stack::StackState {
            lptr_transport::stack::StackState::Joined
        }
        fn self_addrs_sync(&self) -> Vec<std::net::IpAddr> {
            Vec::new()
        }
        fn peers_sync(&self) -> Vec<lptr_transport::stack::OverlayPeer> {
            Vec::new()
        }
        fn dial(
            &self,
            _addr: &str,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::ConnResult> {
            Box::pin(async { Err(lptr_transport::TransportError::AllAddressesUnreachable) })
        }
        fn listen(
            &self,
            _port: u16,
        ) -> lptr_transport::stack::BoxFut<'_, lptr_transport::stack::AcceptResult> {
            Box::pin(async move {
                self.conns
                    .lock()
                    .await
                    .recv()
                    .await
                    .ok_or(lptr_transport::TransportError::AllAddressesUnreachable)
            })
        }
        fn is_closed(&self) -> bool {
            true
        }
        fn close(&self) -> lptr_transport::stack::BoxFut<'_, ()> {
            Box::pin(async {})
        }
        fn as_tailcat(&self) -> Option<&lptr_transport::tailcat::TailcatNode> {
            self.node.as_tailcat()
        }
    }

    /// The bound of each wait of the accept loop test.
    const ACCEPT_WAIT: Duration = Duration::from_secs(10);

    /// Give the accept loop one connection, and dial over it as `signer`
    /// with a linked handshake. Give the end of the dialer.
    async fn dial_accept_loop(
        conns: &tokio::sync::mpsc::UnboundedSender<lptr_transport::stack::OverlayAccept>,
        daemon: &crate::Daemon,
        signer: Arc<dyn lptr_identity::DeviceSigner>,
    ) -> tokio_rustls::client::TlsStream<tokio::io::DuplexStream> {
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        conns
            .send(lptr_transport::stack::OverlayAccept {
                conn: Box::new(server_io),
                peer_address: Some("100.64.0.9".to_string()),
            })
            .expect("the accept loop takes the connection");
        let policy = lptr_secure::ClientPolicy::Target(daemon.identity().device_id().clone());
        let config = lptr_secure::client_config(signer, policy).expect("the dial configuration");
        let dialed = tokio::time::timeout(
            ACCEPT_WAIT,
            lptr_secure::connect(client_io, config, lptr_secure::DialKind::Linked),
        )
        .await
        .expect("the handshake ends inside its bound")
        .expect("the handshake passes");
        dialed.0
    }

    /// The overlay accept loop of a Tailcat node refuses a linked Point
    /// whose saved offer is blocked. It admits a linked Point with no
    /// block.
    ///
    /// The loop runs on a stack double that names a real node. Both
    /// Points are linked, so each handshake passes. The loop then closes
    /// the connection of the blocked Point, and that Point has no
    /// Session. The Point with no block gets a Session.
    ///
    /// Falsification: remove the call of `overlay_admits` from the accept
    /// loop. The connection of the blocked Point then stays open, and
    /// the check of the close goes RED.
    #[test]
    fn lan_tailcat_the_accept_loop_refuses_a_blocked_point() {
        use lptr_identity::DeviceSigner as _;
        use tokio::io::AsyncReadExt as _;
        let (node, _) = start_closed_node();
        let tmp = tempfile::TempDir::new().unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let daemon = Arc::new(crate::Daemon::start(tmp.path().to_path_buf()).unwrap());
            let blocked = Arc::new(lptr_identity::SoftwareSigner::generate().unwrap());
            let open = Arc::new(lptr_identity::SoftwareSigner::generate().unwrap());
            let mut ids = Vec::new();
            for (signer, name) in [(&blocked, "blocked"), (&open, "open")] {
                let spki = signer.public_key();
                let id = lptr_identity::DeviceId::from_spki(spki.as_bytes());
                daemon
                    .trust_store()
                    .lock()
                    .unwrap()
                    .insert(lptr_trust::store::PeerRecord {
                        device_id: id.clone(),
                        public_key_spki: spki,
                        display_name: name.to_string(),
                        linked_at: 1000,
                        last_seen: 1000,
                        control_grant: None,
                        control_link: Some(lptr_trust::store::ControlLink { since: 1000 }),
                    })
                    .unwrap();
                ids.push(id);
            }
            daemon.tailcat_paths().offers().block_for_test(&ids[0]);
            let configs = lptr_secure::ServerConfigs::new(
                daemon.identity().signer(),
                Arc::new(crate::TrustPeerLookup::new(Arc::clone(
                    daemon.trust_store(),
                ))),
                Arc::new(crate::TrustLinkGate::new(Arc::clone(daemon.link_manager()))),
            )
            .unwrap();
            daemon.set_handshake_materials(lptr_transport::DEFAULT_PORT, Arc::new(configs));
            let (conns, receiver) = tokio::sync::mpsc::unbounded_channel();
            let stack = Arc::new(AcceptDouble {
                node: Arc::clone(&node),
                conns: tokio::sync::Mutex::new(receiver),
            });
            let task = daemon
                .spawn_overlay_accept(stack, "cat".to_string())
                .expect("the accept loop starts");
            let has_session =
                |id: &lptr_identity::DeviceId| daemon.sessions().lock().unwrap().get(id).is_some();

            let mut refused = dial_accept_loop(&conns, &daemon, blocked).await;
            let mut byte = [0u8; 1];
            let end = tokio::time::timeout(ACCEPT_WAIT, refused.read(&mut byte)).await;
            assert!(
                matches!(end, Ok(Ok(0) | Err(_))),
                "the loop closes the connection of the blocked Point: {end:?}"
            );
            assert!(!has_session(&ids[0]), "the blocked Point has no Session");

            let _admitted = dial_accept_loop(&conns, &daemon, open).await;
            let started = std::time::Instant::now();
            while !has_session(&ids[1]) && started.elapsed() < ACCEPT_WAIT {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(has_session(&ids[1]), "a Point with no block gets a Session");
            assert!(
                !has_session(&ids[0]),
                "the blocked Point still has no Session"
            );
            drop(conns);
            task.abort();
        });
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
        let paths = Arc::new(TailcatPaths::new(Arc::clone(&store), store_dir.path()));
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
            runtime.block_on(
                paths
                    .offers()
                    .answer(&mut stream, Some(&own), peer, &live()),
            )
        };
        assert_eq!(save(&first), ExchangeEnd::Saved);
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

    /// A node with the saved peers "kept" and "gone", and the peer
    /// "third" on request. Each peer has a trust record. A task follows
    /// the trust store for the node.
    struct FollowCase {
        /// The profile folder of the node.
        tmp: tempfile::TempDir,
        /// The folder of the trust store.
        _store_dir: tempfile::TempDir,
        /// The trust store.
        store: Arc<std::sync::Mutex<lptr_trust::store::TrustStore>>,
        /// The path state of the node.
        paths: Arc<TailcatPaths>,
        /// The node.
        stack: Arc<dyn lptr_transport::stack::NetworkStack>,
        /// The runtime of the follow task.
        runtime: tokio::runtime::Runtime,
        /// The tracked connections that the follow task reads.
        connections: crate::session_lifecycle::ConnectionMap,
        /// The change hub of the trust store.
        hub: Arc<crate::watch::ChangeHub>,
        /// The token of the offers of the saved peers.
        token: String,
        /// The relay node of the node. A restart keeps it.
        node: serde_json::Value,
        /// The follow task.
        follower: tokio::task::JoinHandle<()>,
        /// The record that stays.
        kept: lptr_trust::store::PeerRecord,
        /// The record that the test removes.
        gone: lptr_trust::store::PeerRecord,
        /// The third record, when the case has one.
        third: Option<lptr_trust::store::PeerRecord>,
    }

    impl FollowCase {
        /// Start the node with both saved peers, and the follow task.
        fn start() -> Self {
            Self::start_with(false, true)
        }

        /// Start the node with the saved peers "kept", "gone", and
        /// "third", and the follow task.
        fn start_with_third() -> Self {
            Self::start_with(true, true)
        }

        /// Save both peers, and start the follow task. The node gets no
        /// list.
        fn start_with_no_list() -> Self {
            Self::start_with(false, false)
        }

        /// Start the node with the saved peers, and the follow task. The
        /// peer "third" is one of them when `third` is true. The node
        /// takes the first list before the follow task starts when
        /// `first` is true.
        fn start_with(third: bool, first: bool) -> Self {
            use lptr_trust::store::{StoreEvent, StoreSink};
            let tmp = tempfile::TempDir::new().unwrap();
            let store_dir = tempfile::TempDir::new().unwrap();
            let store = Arc::new(std::sync::Mutex::new(
                lptr_trust::store::TrustStore::load(store_dir.path().to_path_buf()).unwrap(),
            ));
            let hub = Arc::new(crate::watch::ChangeHub::new());
            {
                let hub = Arc::clone(&hub);
                store.lock().unwrap().set_sink(StoreSink::new(move |event| {
                    hub.publish(match event {
                        StoreEvent::Written(record) => crate::watch::Change::RecordWritten(record),
                        StoreEvent::Removed(id) => crate::watch::Change::RecordRemoved(id),
                    });
                }));
            }
            let record = |name: &str, seed: u8| lptr_trust::store::PeerRecord {
                device_id: lptr_identity::DeviceId::from_spki(&[seed; 91]),
                public_key_spki: lptr_identity::SpkiDer::from(vec![seed; 91]),
                display_name: name.to_string(),
                linked_at: 1000,
                last_seen: 1000,
                control_grant: None,
                control_link: Some(lptr_trust::store::ControlLink { since: 1000 }),
            };
            let (kept, gone) = (record("kept", 51), record("gone", 52));
            let third = third.then(|| record("third", 53));
            for each in [&kept, &gone].into_iter().chain(third.as_ref()) {
                store.lock().unwrap().insert(each.clone()).unwrap();
            }
            let paths = Arc::new(TailcatPaths::new(Arc::clone(&store), store_dir.path()));
            let (stack, node) = start_closed_node();
            paths.set_node("cat", tmp.path(), &stack);
            let own = paths.own_side().expect("the node runs");
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let token = lptr_transport::tailcat::test_token(0, &serde_json::json!([&node]))
                .unwrap()
                .as_str()
                .to_string();
            for each in [&kept, &gone].into_iter().chain(third.as_ref()) {
                let mut stream = FakeStream::new(vec![offer_body("tailcat", &token)]);
                let end = runtime.block_on(paths.offers().answer(
                    &mut stream,
                    Some(&own),
                    &each.device_id,
                    &live(),
                ));
                assert_eq!(end, ExchangeEnd::Saved);
            }
            if first {
                assert!(paths.apply_peers(), "the node takes the first list");
            }
            let connections = crate::session_lifecycle::ConnectionMap::default();
            let events = hub.subscribe(&[crate::watch::Source::Trust]);
            let follower = runtime.spawn(Arc::clone(&paths).follow_trust(
                Arc::clone(&hub),
                events,
                Arc::downgrade(&stack),
                Arc::clone(&connections),
            ));
            let case = FollowCase {
                tmp,
                _store_dir: store_dir,
                store,
                paths,
                stack,
                runtime,
                connections,
                hub,
                token,
                node,
                follower,
                kept,
                gone,
                third,
            };
            let mut all = vec!["gone", "kept"];
            all.extend(case.third.as_ref().map(|_| "third"));
            if !first {
                all.clear();
            }
            assert_eq!(case.names(), all);
            case
        }

        /// Stop the profile, and start it again with a new node and a new
        /// follow task. The order is the order of the Service. The answer
        /// is the old node and the old follow task.
        fn restart(
            &mut self,
        ) -> (
            Arc<dyn lptr_transport::stack::NetworkStack>,
            tokio::task::JoinHandle<()>,
        ) {
            let port = self.node["DERPPort"].as_u64().unwrap();
            self.restart_on(u16::try_from(port).unwrap())
        }

        /// Restart as [`Self::restart`] does, with the new node on the
        /// relay port `port`. Another port gives another relay source.
        fn restart_on(
            &mut self,
            port: u16,
        ) -> (
            Arc<dyn lptr_transport::stack::NetworkStack>,
            tokio::task::JoinHandle<()>,
        ) {
            self.paths.clear_node("cat");
            self.runtime.block_on(self.stack.close());
            let events = self.hub.subscribe(&[crate::watch::Source::Trust]);
            let (stack, node) = start_closed_node_on(port);
            self.node = node;
            self.paths.set_node("cat", self.tmp.path(), &stack);
            let follower = self.runtime.spawn(Arc::clone(&self.paths).follow_trust(
                Arc::clone(&self.hub),
                events,
                Arc::downgrade(&stack),
                Arc::clone(&self.connections),
            ));
            (
                std::mem::replace(&mut self.stack, stack),
                std::mem::replace(&mut self.follower, follower),
            )
        }

        /// Submit a list, and give the time until the step that covers
        /// it ends.
        fn submit(&self) -> Duration {
            let paths = Arc::clone(&self.paths);
            let clock = std::time::Instant::now();
            self.runtime
                .block_on(async move { paths.submit_peers().await });
            clock.elapsed()
        }

        /// The sorted names of the peers of the node.
        fn names(&self) -> Vec<String> {
            let mut names: Vec<String> = self
                .stack
                .peers_sync()
                .into_iter()
                .map(|peer| peer.name)
                .collect();
            names.sort();
            names
        }

        /// Wait until the node holds only the kept peer, and the peer file
        /// of the removed Point is gone. The bound is 10 s.
        fn wait_for_drop(&self) {
            self.wait_for_names(&["kept"], &self.gone.device_id);
        }

        /// Wait until the node holds the peers `names`, and the peer file
        /// of `gone` is gone. The bound is 10 s.
        fn wait_for_names(&self, names: &[&str], gone: &lptr_identity::DeviceId) {
            let clock = std::time::Instant::now();
            while (self.names() != names || peer_path(self.tmp.path(), gone).exists())
                && clock.elapsed() < Duration::from_secs(10)
            {
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        /// Close the node and end the follow task.
        fn end(self) {
            self.paths.clear_node("cat");
            self.runtime.block_on(self.stack.close());
            self.follower.abort();
        }
    }

    /// The node holds the saved peers of two trust records. The trust
    /// store then removes one record. Within 10 s the node drops that
    /// peer from its list, which gives the allow list of its tunnel
    /// server. The peer file of that Point is gone too. The other peer and its file stay. A later write of
    /// the kept record changes nothing.
    ///
    /// Falsification: let `TailcatPaths::follow_trust` skip its call of
    /// `apply_peers`. The node then keeps the removed peer, and the test
    /// goes RED.
    #[test]
    fn lan_tailcat_a_trust_change_changes_the_allow_list_within_ten_seconds() {
        let case = FollowCase::start();
        case.store
            .lock()
            .unwrap()
            .remove(&case.gone.device_id)
            .unwrap();
        case.wait_for_drop();
        assert_eq!(case.names(), ["kept"], "the node drops the removed peer");
        assert!(
            !peer_path(case.tmp.path(), &case.gone.device_id).exists(),
            "the peer file of the removed Point is gone"
        );
        assert!(
            load_peer(case.tmp.path(), &case.kept.device_id).is_some(),
            "the kept peer file stays"
        );
        case.store
            .lock()
            .unwrap()
            .insert(case.kept.clone())
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(
            case.names(),
            ["kept"],
            "a write of the kept record keeps it"
        );
        case.end();
    }

    /// The removed Point holds an open Session. The node keeps its peer
    /// entry and its peer file while the Session is open. So the close of
    /// the Session can still reach the far Point through the tunnel. At
    /// the end of the Session the node drops the peer, before the bound of
    /// the wait.
    ///
    /// Falsification: let `TailcatPaths::follow_trust` skip its wait for
    /// the connections of the removed Point. The node then drops the peer
    /// while the Session is open, and the test goes RED.
    #[test]
    fn lan_tailcat_the_drop_of_a_point_waits_for_the_end_of_its_session() {
        let case = FollowCase::start();
        let session = crate::session_lifecycle::track_in(&case.connections, &case.gone.device_id)
            .expect("the table takes the connection");
        let clock = std::time::Instant::now();
        case.store
            .lock()
            .unwrap()
            .remove(&case.gone.device_id)
            .unwrap();
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!(
            case.names(),
            ["gone", "kept"],
            "the node keeps the peer while its Session is open"
        );
        assert!(
            peer_path(case.tmp.path(), &case.gone.device_id).exists(),
            "the peer file stays while the Session is open"
        );
        drop(session);
        case.wait_for_drop();
        let waited = clock.elapsed();
        assert_eq!(
            case.names(),
            ["kept"],
            "the node drops the peer after the Session"
        );
        assert!(
            !peer_path(case.tmp.path(), &case.gone.device_id).exists(),
            "the peer file goes after the Session"
        );
        assert!(
            waited < super::offer::DROP_SESSION_WAIT,
            "the drop follows the end of the Session, not the bound: {waited:?}"
        );
        case.end();
    }

    /// The removed Point holds a Session that does not end. The node
    /// still drops the peer and its peer file after the bound of the
    /// wait. The drop comes after 4.5 s and before 6.5 s.
    ///
    /// Falsification: let the wait of `TailcatPaths::follow_trust` have
    /// no bound, or a bound of 8 s. The node then keeps the peer past
    /// the upper limit, and the test goes RED.
    #[test]
    fn lan_tailcat_the_drop_of_a_point_waits_five_seconds_at_most() {
        let case = FollowCase::start();
        let _session = crate::session_lifecycle::track_in(&case.connections, &case.gone.device_id)
            .expect("the table takes the connection");
        let clock = std::time::Instant::now();
        case.store
            .lock()
            .unwrap()
            .remove(&case.gone.device_id)
            .unwrap();
        case.wait_for_drop();
        let waited = clock.elapsed();
        assert_eq!(
            case.names(),
            ["kept"],
            "the node drops the peer of the open Session"
        );
        assert!(
            !peer_path(case.tmp.path(), &case.gone.device_id).exists(),
            "the peer file goes while the Session is open"
        );
        assert!(
            waited >= Duration::from_millis(4500),
            "the drop waits for the bound first: {waited:?}"
        );
        assert!(
            waited < Duration::from_millis(6500),
            "the bound of the wait is 5 s: {waited:?}"
        );
        case.end();
    }

    /// The Points B and C hold open Sessions. The trust store removes B.
    /// While the node waits for the Session of B, the trust store removes
    /// C. The Session of B then ends first. The node drops B, and keeps C
    /// while the Session of C is open. The end of the Session of C then
    /// drops C within 2 s, before the bound of its own wait.
    ///
    /// Falsification: let the step of `TailcatPaths::follow_trust` read
    /// the trust store again after its wait. The list of the step for B
    /// then drops C too, and the test goes RED.
    #[test]
    fn lan_tailcat_a_point_removed_during_a_wait_waits_for_its_own_session() {
        let case = FollowCase::start_with_third();
        let third = case.third.clone().expect("the case has a third peer");
        let session_b = crate::session_lifecycle::track_in(&case.connections, &case.gone.device_id)
            .expect("the table takes the connection of B");
        let session_c = crate::session_lifecycle::track_in(&case.connections, &third.device_id)
            .expect("the table takes the connection of C");
        case.store
            .lock()
            .unwrap()
            .remove(&case.gone.device_id)
            .unwrap();
        std::thread::sleep(Duration::from_millis(300));
        case.store.lock().unwrap().remove(&third.device_id).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            case.names(),
            ["gone", "kept", "third"],
            "the node keeps both peers while the Session of B is open"
        );
        drop(session_b);
        case.wait_for_names(&["kept", "third"], &case.gone.device_id);
        assert_eq!(
            case.names(),
            ["kept", "third"],
            "the end of the Session of B drops B and keeps C"
        );
        assert!(
            peer_path(case.tmp.path(), &third.device_id).exists(),
            "the peer file of C stays while its Session is open"
        );
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(
            case.names(),
            ["kept", "third"],
            "the node keeps C while its Session is open"
        );
        let clock = std::time::Instant::now();
        drop(session_c);
        case.wait_for_names(&["kept"], &third.device_id);
        let waited = clock.elapsed();
        assert_eq!(
            case.names(),
            ["kept"],
            "the end of the Session of C drops C"
        );
        assert!(
            !peer_path(case.tmp.path(), &third.device_id).exists(),
            "the peer file of C goes after its Session"
        );
        assert!(
            waited < Duration::from_secs(2),
            "the drop of C follows the end of its Session: {waited:?}"
        );
        case.end();
    }

    /// The gone Point holds an open Session, and the trust store removes
    /// it. While the node waits for that Session, an offer end submits a
    /// list. The submission waits for the step of the follow task, so the
    /// node keeps the gone Point for 1 s. The end of the Session then
    /// drops the Point, and the submission ends within 2 s.
    ///
    /// Falsification: let `TailcatPaths::submit_peers` give the list to
    /// the node at once. The submission then drops the gone Point while
    /// its Session is open, and the test goes RED.
    #[test]
    fn lan_tailcat_an_offer_end_during_a_wait_takes_the_same_wait() {
        let case = FollowCase::start();
        let session = crate::session_lifecycle::track_in(&case.connections, &case.gone.device_id)
            .expect("the table takes the connection");
        case.store
            .lock()
            .unwrap()
            .remove(&case.gone.device_id)
            .unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let paths = Arc::clone(&case.paths);
        let submission = case
            .runtime
            .spawn(async move { paths.submit_peers().await });
        std::thread::sleep(Duration::from_secs(1));
        assert!(
            !submission.is_finished(),
            "the submission waits for the step of the follow task"
        );
        assert_eq!(
            case.names(),
            ["gone", "kept"],
            "the submission keeps the Point while its Session is open"
        );
        assert!(
            peer_path(case.tmp.path(), &case.gone.device_id).exists(),
            "the peer file stays while the Session is open"
        );
        let clock = std::time::Instant::now();
        drop(session);
        case.runtime
            .block_on(async { tokio::time::timeout(Duration::from_secs(2), submission).await })
            .expect("the submission ends within 2 s of the end of the Session")
            .expect("the submission task ends");
        let waited = clock.elapsed();
        assert_eq!(case.names(), ["kept"], "the step drops the Point");
        assert!(
            waited < Duration::from_secs(2),
            "the submission follows the end of the Session: {waited:?}"
        );
        case.end();
    }

    /// The kept Point holds an open Session. A trust change then gives a
    /// new name to that Point. The list drops no key, so the node takes
    /// it within 1 s, while the Session stays open.
    ///
    /// Falsification: let the step of `TailcatPaths::follow_trust` wait
    /// for the Sessions of each Point of the list. The node then takes the
    /// new name only after the bound, and the test goes RED.
    #[test]
    fn lan_tailcat_a_change_that_drops_no_key_goes_at_once() {
        let case = FollowCase::start();
        let _session = crate::session_lifecycle::track_in(&case.connections, &case.kept.device_id)
            .expect("the table takes the connection");
        let mut renamed = case.kept.clone();
        renamed.display_name = "renamed".to_string();
        let clock = std::time::Instant::now();
        case.store.lock().unwrap().insert(renamed).unwrap();
        while case.names() != ["gone", "renamed"] && clock.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let waited = clock.elapsed();
        assert_eq!(
            case.names(),
            ["gone", "renamed"],
            "the node takes the new name"
        );
        assert!(
            waited < Duration::from_secs(1),
            "a list that drops no key goes at once: {waited:?}"
        );
        case.end();
    }

    /// The follow task of a node stops after the check of its node, before
    /// its read of the saved peers. The profile then stops and starts
    /// again with a new node and a new follow task. The new task gives
    /// the saved peers to the new node. The old task then reads the slot,
    /// makes a plan with the gone Point, and stops before its apply. The
    /// trust store removes the gone Point, and the new task drops it.
    ///
    /// The old task then goes on. Its plan is of another node, so the old
    /// task ends and gives no list to the new node. The new node keeps only the kept
    /// Point, and the peer file of the gone Point stays deleted.
    ///
    /// Falsification: let the step of `TailcatPaths::follow_trust` apply
    /// a plan with no check of its node. The old task then gives the gone
    /// Point back to the new node, and the test goes RED.
    #[test]
    fn lan_tailcat_an_old_follow_task_applies_no_plan_to_a_new_node() {
        let mut case = FollowCase::start();
        let read = case
            .paths
            .offers()
            .hold_for_test(super::PathStop::FollowRead);
        let paths = Arc::clone(&case.paths);
        let first = case
            .runtime
            .spawn(async move { paths.submit_peers().await });
        reach(&read, "the old follow task stops before its read");
        let (old_stack, old_follower) = case.restart();
        assert!(old_stack.is_closed(), "the old node is closed");
        case.submit();
        assert_eq!(
            case.names(),
            ["gone", "kept"],
            "the new follow task gives the saved peers to the new node"
        );
        let apply = case
            .paths
            .offers()
            .hold_for_test(super::PathStop::FollowApply);
        read.release();
        reach(&apply, "the old follow task stops before its apply");
        case.store
            .lock()
            .unwrap()
            .remove(&case.gone.device_id)
            .unwrap();
        case.wait_for_drop();
        assert_eq!(
            case.names(),
            ["kept"],
            "the new follow task drops the Point"
        );
        // A later step of the new task can repair a wrong list. So the
        // stop of the peer list shows each list that reaches the node.
        let list = case.paths.offers().hold_for_test(super::PathStop::PeerList);
        apply.release();
        let clock = std::time::Instant::now();
        while !old_follower.is_finished()
            && !list.is_reached()
            && clock.elapsed() < Duration::from_secs(5)
        {
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(300));
        let listed = list.is_reached();
        if listed {
            list.release();
        }
        assert!(!listed, "the old follow task gives no list to the new node");
        assert_eq!(
            case.names(),
            ["kept"],
            "the old follow task gives no plan to the new node"
        );
        assert!(
            !peer_path(case.tmp.path(), &case.gone.device_id).exists(),
            "the peer file of the removed Point stays deleted"
        );
        assert!(old_follower.is_finished(), "the old follow task ends");
        assert!(
            !case.follower.is_finished(),
            "the follow task of the new node runs"
        );
        let _ = case.runtime.block_on(first);
        case.end();
    }

    /// The kept Point holds an open Session. A new offer of that Point
    /// then gives it a new client key. The Point stays in the list, so
    /// the list does not wait for its Session. The changed list reaches
    /// the node within 1 s, and the submission ends within 1 s.
    ///
    /// Falsification: let `TailcatPaths::follow_trust` count a Point with
    /// a new client key as a Point that leaves the list. The step then
    /// waits for the Session first, and the test goes RED.
    #[test]
    fn lan_tailcat_a_new_client_key_of_a_kept_point_does_not_wait_for_its_session() {
        let case = FollowCase::start();
        let _session = crate::session_lifecycle::track_in(&case.connections, &case.kept.device_id)
            .expect("the table takes the connection");
        let own = case.paths.own_side().expect("the node runs");
        let new_key = [7u8; lptr_proto::PATH_CLIENT_KEY_BYTES];
        let body = lptr_proto::encode_path_msg(&lptr_proto::PathMsg::Offer {
            network: "tailcat".to_string(),
            token: Zeroizing::new(case.token.clone()),
            client_key: new_key,
            number: NEXT_NUMBER.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
        })
        .unwrap()
        .to_vec();
        let mut stream = FakeStream::new(vec![body]);
        let end = case.runtime.block_on(case.paths.offers().answer(
            &mut stream,
            Some(&own),
            &case.kept.device_id,
            &live(),
        ));
        assert_eq!(end, ExchangeEnd::Saved, "the new client key is saved");
        let file = load_peer(case.tmp.path(), &case.kept.device_id).expect("the peer file");
        assert_eq!(file.peer_client_key(), client_key_text(&new_key));
        let hold = case.paths.offers().hold_for_test(super::PathStop::PeerList);
        let paths = Arc::clone(&case.paths);
        let clock = std::time::Instant::now();
        let submission = case
            .runtime
            .spawn(async move { paths.submit_peers().await });
        while !hold.is_reached() && clock.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(5));
        }
        let reached = clock.elapsed();
        hold.release();
        case.runtime
            .block_on(async { tokio::time::timeout(Duration::from_secs(10), submission).await })
            .expect("the submission ends")
            .expect("the submission task ends");
        let waited = clock.elapsed();
        assert!(
            reached < Duration::from_secs(1),
            "the changed list reaches the node at once: {reached:?}"
        );
        assert!(
            waited < Duration::from_secs(1),
            "the submission does not wait for the Session: {waited:?}"
        );
        assert_eq!(case.names(), ["gone", "kept"], "the kept Point stays");
        case.end();
    }

    /// The node holds no list yet, and the follow task runs. Both saved
    /// Points hold an open Session. The first list of the node then goes
    /// to the node within 1 s: it drops no Point.
    ///
    /// Falsification: let `TailcatPaths::follow_trust` count each Point of
    /// a first list as a Point that leaves the list. The step then waits
    /// for the Sessions, and the test goes RED.
    #[test]
    fn lan_tailcat_the_first_list_of_a_node_does_not_wait_for_open_sessions() {
        let case = FollowCase::start_with_no_list();
        let _kept = crate::session_lifecycle::track_in(&case.connections, &case.kept.device_id)
            .expect("the table takes the connection");
        let _gone = crate::session_lifecycle::track_in(&case.connections, &case.gone.device_id)
            .expect("the table takes the connection");
        // The follow task starts its wait for an event before the call.
        std::thread::sleep(Duration::from_millis(500));
        let waited = case.submit();
        assert_eq!(
            case.names(),
            ["gone", "kept"],
            "the node takes the first list"
        );
        assert!(
            waited < Duration::from_secs(1),
            "the first list goes at once: {waited:?}"
        );
        case.end();
    }

    /// The saved token of one peer file does not parse in the library.
    /// The next list deletes that file and gives the other peer to the
    /// node. No log line holds the token.
    ///
    /// Falsification: let `TailcatPaths::plan_peers` keep a file with a
    /// token that the library does not read. The node then refuses the
    /// whole list, and the test goes RED.
    #[test]
    fn lan_tailcat_a_peer_file_with_a_bad_token_is_deleted() {
        /// A log sink in memory for the debug lines of the test.
        #[derive(Clone, Default)]
        struct LogSink(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for LogSink {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let case = FollowCase::start();
        let path = peer_path(case.tmp.path(), &case.gone.device_id);
        let mut text: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let bad = "tcAA";
        assert!(
            super::offer::token_form(bad),
            "the token has the form that the peer file takes"
        );
        assert!(
            !lptr_transport::tailcat::token_reads(bad),
            "the library does not read the token"
        );
        text["peer_token"] = serde_json::Value::String(bad.to_string());
        std::fs::write(&path, serde_json::to_vec(&text).unwrap()).unwrap();
        let sink = LogSink::default();
        let writer = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("debug"))
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let applied = tracing::subscriber::with_default(subscriber, || case.paths.apply_peers());
        let lines = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        assert!(applied, "the node takes the rest of the list");
        assert_eq!(case.names(), ["kept"], "the node holds the other peer");
        assert!(!path.exists(), "the file with the bad token is gone");
        assert!(
            load_peer(case.tmp.path(), &case.kept.device_id).is_some(),
            "the other peer file stays"
        );
        assert!(
            lines.contains("the Service deletes it"),
            "the deletion has a log line: {lines}"
        );
        assert!(!lines.contains(bad), "no log line holds the token: {lines}");
        case.end();
    }

    /// Wait until the node holds the peers `names`. The bound is 10 s. A
    /// list that comes after the bound does not count.
    fn wait_for_list(case: &FollowCase, names: &[&str]) -> bool {
        let clock = std::time::Instant::now();
        loop {
            let same = case.names() == names;
            if clock.elapsed() > Duration::from_secs(10) {
                return false;
            }
            if same {
                return true;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Write `token` as the saved token of the peer file of `peer`. The
    /// other values of the file stay.
    fn set_saved_token(case: &FollowCase, peer: &lptr_identity::DeviceId, token: &str) {
        let path = peer_path(case.tmp.path(), peer);
        let mut text: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        text["peer_token"] = serde_json::Value::String(token.to_string());
        std::fs::write(&path, serde_json::to_vec(&text).unwrap()).unwrap();
    }

    /// A token on another relay server than the node of `case`.
    fn other_relay_token(case: &FollowCase) -> String {
        node_token(with(case.node.clone(), "HostName", "relay.example.org"))
    }

    /// Answer one offer `body` of `peer` on the node of `case`, and settle
    /// the end as the Service does. Give the end.
    fn answer_and_settle(
        case: &FollowCase,
        peer: &lptr_identity::DeviceId,
        body: Vec<u8>,
    ) -> ExchangeEnd {
        answer_all_and_settle(case, peer, vec![body])
    }

    /// Answer the stream with the messages `bodies` of `peer` on the node
    /// of `case`. Settle the end as the Service does, and give the end.
    fn answer_all_and_settle(
        case: &FollowCase,
        peer: &lptr_identity::DeviceId,
        bodies: Vec<Vec<u8>>,
    ) -> ExchangeEnd {
        let own = case.paths.own_side().expect("the node runs");
        let mut stream = FakeStream::new(bodies);
        case.runtime.block_on(async {
            let end = case
                .paths
                .offers()
                .answer(&mut stream, Some(&own), peer, &live())
                .await;
            case.paths.settle(peer, end).await;
            end
        })
    }

    /// The saved offer of a Point fails check two against the own relay
    /// source. The node still holds its entry. The Point then sends an
    /// offer on another relay server. Check two refuses it, and the
    /// refusal checks the saved offer: it blocks it. The node then holds
    /// no entry of that Point, and its peer file keeps the saved token. An
    /// offer with a number that is not higher does not end the block. A
    /// later offer that passes each check ends it, and the node holds the
    /// entry again.
    ///
    /// Falsification: let `PathOffers::record_relay_differs` block no
    /// saved offer. The node then keeps the entry, and the first list
    /// assertion goes RED.
    #[test]
    fn lan_tailcat_a_refused_offer_blocks_the_saved_offer_of_its_point() {
        let case = FollowCase::start();
        let kept = case.kept.device_id.clone();
        let other = other_relay_token(&case);
        set_saved_token(&case, &kept, &other);
        let end = answer_and_settle(&case, &kept, offer_body("tailcat", &other));
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));
        assert!(case.paths.offers().blocked(&kept), "the Point is blocked");
        assert_eq!(
            case.paths.offers().cause_of(&kept),
            Some(CAUSE_RELAY_DIFFERS)
        );
        assert!(
            wait_for_list(&case, &["gone"]),
            "the node holds no entry of the blocked Point: {:?}",
            case.names()
        );
        let file = load_peer(case.tmp.path(), &kept).expect("the peer file stays");
        assert_eq!(**file.peer_token(), other, "the saved offer stays");

        let replay = numbered_body("tailcat", &case.token, 1);
        let end = answer_and_settle(&case, &kept, replay);
        assert_ne!(end, ExchangeEnd::Saved, "a number that is not higher");
        assert!(
            case.paths.offers().blocked(&kept),
            "an offer that is not taken does not end the block"
        );
        assert_eq!(case.names(), ["gone"]);

        let end = answer_and_settle(&case, &kept, offer_body("tailcat", &case.token));
        assert_eq!(
            end,
            ExchangeEnd::Saved,
            "the same token with a higher number"
        );
        assert!(!case.paths.offers().blocked(&kept), "the block ends");
        assert!(
            wait_for_list(&case, &["gone", "kept"]),
            "the node holds the entry again: {:?}",
            case.names()
        );
        case.end();
    }

    /// The saved offer of a Point is blocked. The node then opens an
    /// exchange with that Point, and the Point answers with a token on
    /// another relay server. Check two refuses the answer. After the
    /// exchange, the block and its cause stay. A list that the node gets
    /// after the exchange holds no entry of that Point.
    ///
    /// Falsification: let `PathOffers::take_offer` remove the cause on
    /// each refused end too. The cause is then gone after the exchange,
    /// and the cause assertion goes RED.
    #[test]
    fn lan_tailcat_a_refused_answer_to_an_opener_keeps_the_block_and_its_cause() {
        let case = FollowCase::start();
        let kept = case.kept.device_id.clone();
        let other = other_relay_token(&case);
        set_saved_token(&case, &kept, &other);
        let end = answer_and_settle(&case, &kept, offer_body("tailcat", &other));
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));
        assert!(case.paths.offers().blocked(&kept), "the Point is blocked");
        assert!(
            wait_for_list(&case, &["gone"]),
            "the node holds no entry of the blocked Point: {:?}",
            case.names()
        );

        let own = case.paths.own_side().expect("the node runs");
        let mut stream = FakeStream::new(vec![offer_body("tailcat", &other)]);
        let end = case.runtime.block_on(async {
            let end = case
                .paths
                .offers()
                .open(&mut stream, &own, &kept, &live())
                .await;
            case.paths.settle(&kept, end).await;
            end
        });
        assert_eq!(stream.sent.len(), 1, "the opener sent its offer");
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));
        assert!(
            case.paths.offers().blocked(&kept),
            "the refused answer keeps the block"
        );
        assert_eq!(
            case.paths.offers().cause_of(&kept),
            Some(CAUSE_RELAY_DIFFERS),
            "the refused answer keeps the cause"
        );
        case.submit();
        assert_eq!(
            case.names(),
            ["gone"],
            "the submitted list holds no entry of the blocked Point"
        );
        let file = load_peer(case.tmp.path(), &kept).expect("the peer file stays");
        assert_eq!(**file.peer_token(), other, "the saved offer stays");
        case.end();
    }

    /// The dial of a Tailcat candidate runs on the closed Tailcat node.
    /// The saved offer of the Point is blocked, and its peer file does
    /// not parse. The dial reads no saved offer, so the file stays. The
    /// same dial with no block reads the file, and the read deletes it.
    ///
    /// Falsification: move the read of the block in `dial_tailcat` below
    /// its Tailcat arm. The blocked dial then reads the file, and the
    /// first file assertion goes RED.
    #[test]
    fn lan_tailcat_a_dial_of_a_blocked_point_reads_no_saved_offer() {
        let case = FollowCase::start();
        assert!(case.stack.as_tailcat().is_some(), "the stack is a node");
        let kept = case.kept.device_id.clone();
        let path = peer_path(case.tmp.path(), &kept);
        std::fs::write(&path, b"not a peer file").unwrap();
        case.paths.offers().block_for_test(&kept);
        let dial = |paths: &TailcatPaths| {
            case.runtime.block_on(crate::dial_tailcat(
                &*case.stack,
                Some(case.tmp.path()),
                paths,
                &kept,
                "127.0.0.1",
                lptr_transport::DEFAULT_PORT,
            ))
        };
        assert!(dial(&case.paths).is_none(), "a blocked Point gets no dial");
        assert!(
            path.exists(),
            "the dial of a blocked Point reads no saved offer"
        );

        let open_dir = tempfile::TempDir::new().unwrap();
        let open = TailcatPaths::new(Arc::clone(&case.store), open_dir.path());
        assert!(dial(&open).is_none(), "a peer file that does not parse");
        assert!(
            !path.exists(),
            "the dial with no block reads the saved offer"
        );
        case.end();
    }

    /// The node of the profile starts again on another relay server. Each
    /// saved offer of the old relay server then fails check two, so the
    /// start blocks it. The new node holds no entry, and each peer file
    /// stays. An offer on the new relay server ends the block of its Point
    /// only.
    ///
    /// Falsification: let `TailcatPaths::set_node` skip the check of the
    /// saved offers. The new node then holds both entries, and the first
    /// list assertion goes RED.
    #[test]
    fn lan_tailcat_a_new_relay_source_blocks_each_saved_offer_that_fails_the_check() {
        let mut case = FollowCase::start();
        let (kept, gone) = (case.kept.device_id.clone(), case.gone.device_id.clone());
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|socket| socket.local_addr())
            .map(|address| address.port())
            .unwrap();
        let (_old_stack, _old_follower) = case.restart_on(port);
        case.submit();
        assert!(
            case.paths.offers().blocked(&kept) && case.paths.offers().blocked(&gone),
            "the start blocks each saved offer of the old relay server"
        );
        assert!(
            wait_for_list(&case, &[]),
            "the new node holds no entry: {:?}",
            case.names()
        );
        for id in [&kept, &gone] {
            let file = load_peer(case.tmp.path(), id).expect("the peer file stays");
            assert_eq!(**file.peer_token(), case.token, "the saved offer stays");
        }

        let new_token = node_token(case.node.clone());
        let end = answer_and_settle(&case, &kept, offer_body("tailcat", &new_token));
        assert_eq!(end, ExchangeEnd::Saved, "an offer on the new relay server");
        assert!(
            !case.paths.offers().blocked(&kept),
            "the block of kept ends"
        );
        assert!(case.paths.offers().blocked(&gone), "gone stays blocked");
        assert!(
            wait_for_list(&case, &["kept"]),
            "the node holds the entry of kept only: {:?}",
            case.names()
        );
        case.end();
    }

    /// A restart of the node on the same relay server blocks no saved
    /// offer. The new node holds each entry again.
    ///
    /// Falsification: let `PathOffers::block_differing` block each saved
    /// offer. The new node then holds no entry, and the test goes RED.
    #[test]
    fn lan_tailcat_a_restart_on_the_same_relay_source_blocks_nothing() {
        let mut case = FollowCase::start();
        let (_old_stack, _old_follower) = case.restart();
        case.submit();
        assert!(!case.paths.offers().blocked(&case.kept.device_id));
        assert!(
            wait_for_list(&case, &["gone", "kept"]),
            "the new node holds both entries: {:?}",
            case.names()
        );
        case.end();
    }

    /// A Point sends an offer on another relay server, and check two
    /// refuses it. The refusal records the cause `relay_differs`. The
    /// saved offer of that Point passes check two against the own relay
    /// source. The refusal so does not block it. The node keeps the entry.
    ///
    /// Falsification: let `PathOffers::record_relay_differs` block the
    /// saved offer at each refusal. The Point is then blocked, and the
    /// block assertion goes RED.
    #[test]
    fn lan_tailcat_a_refused_offer_keeps_a_saved_offer_that_passes_the_check() {
        let case = FollowCase::start();
        let kept = case.kept.device_id.clone();
        let other = other_relay_token(&case);
        let end = answer_and_settle(&case, &kept, offer_body("tailcat", &other));
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));
        assert_eq!(
            case.paths.offers().cause_of(&kept),
            Some(CAUSE_RELAY_DIFFERS),
            "the refusal records the cause"
        );
        assert!(
            !case.paths.offers().blocked(&kept),
            "a saved offer that passes the check is not blocked"
        );
        case.submit();
        assert_eq!(case.names(), ["gone", "kept"], "the node keeps the entry");
        let file = load_peer(case.tmp.path(), &kept).expect("the peer file stays");
        assert_eq!(**file.peer_token(), case.token, "the saved offer stays");
        case.end();
    }

    /// A refusal blocks the saved offer of a Point that fails check two.
    /// The profile then starts again on the same relay source, with no
    /// later offer of that Point. The start checks the saved offer again,
    /// and the block stays. The new node holds no entry of that Point.
    ///
    /// Falsification: let `PathOffers::block_differing` block no saved
    /// offer. The restart then ends the block, and the test goes RED.
    #[test]
    fn lan_tailcat_a_reconnect_keeps_the_block_of_a_saved_offer_that_still_fails() {
        let mut case = FollowCase::start();
        let kept = case.kept.device_id.clone();
        let other = other_relay_token(&case);
        set_saved_token(&case, &kept, &other);
        let end = answer_and_settle(&case, &kept, offer_body("tailcat", &other));
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));
        assert!(case.paths.offers().blocked(&kept), "the refusal blocks");
        let (_old_stack, _old_follower) = case.restart();
        case.submit();
        assert!(
            case.paths.offers().blocked(&kept),
            "the block stays after the restart"
        );
        assert_eq!(
            case.paths.offers().cause_of(&kept),
            Some(CAUSE_RELAY_DIFFERS),
            "the blocked Point shows the cause"
        );
        assert!(
            wait_for_list(&case, &["gone"]),
            "the new node holds no entry of the blocked Point: {:?}",
            case.names()
        );
        case.end();
    }

    /// A refusal by check two keeps a saved offer that passes the check.
    /// The profile then starts again on the same relay source. The start
    /// applies the same check, so no block appears, and the new node holds
    /// both entries.
    ///
    /// Falsification: let `PathOffers::block_differing` block each saved
    /// offer of a Point with a cause. The restart then blocks the Point,
    /// and the test goes RED.
    #[test]
    fn lan_tailcat_a_reconnect_after_a_refusal_blocks_no_saved_offer_that_passes() {
        let mut case = FollowCase::start();
        let kept = case.kept.device_id.clone();
        let other = other_relay_token(&case);
        let end = answer_and_settle(&case, &kept, offer_body("tailcat", &other));
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));
        assert!(!case.paths.offers().blocked(&kept), "no block before");
        let (_old_stack, _old_follower) = case.restart();
        case.submit();
        assert!(
            !case.paths.offers().blocked(&kept),
            "no block after the restart"
        );
        assert!(
            wait_for_list(&case, &["gone", "kept"]),
            "the new node holds both entries: {:?}",
            case.names()
        );
        case.end();
    }

    /// An offer of a Point fails check two, and its saved offer fails it
    /// too. The exchange so blocks the saved offer. The far end then sends
    /// a second message, and the exchange ends broken. The settle of that
    /// end still gives the node a list without the entry of that Point.
    ///
    /// Falsification: let `TailcatPaths::settle` give a list only for a
    /// save or a refusal. The broken end then gives no list, the node
    /// keeps the entry, and the test goes RED.
    #[test]
    fn lan_tailcat_a_block_in_a_broken_exchange_drops_the_entry() {
        let case = FollowCase::start();
        let kept = case.kept.device_id.clone();
        let other = other_relay_token(&case);
        set_saved_token(&case, &kept, &other);
        let body = offer_body("tailcat", &other);
        let end = answer_all_and_settle(&case, &kept, vec![body.clone(), body]);
        assert_eq!(end, ExchangeEnd::Broken, "the second message breaks it");
        assert!(case.paths.offers().blocked(&kept), "the Point is blocked");
        assert!(
            wait_for_list(&case, &["gone"]),
            "the node holds no entry of the blocked Point: {:?}",
            case.names()
        );
        case.end();
    }

    /// A peer list that is equal to the last list of the node does not go
    /// to the node again. A changed list does.
    ///
    /// Falsification: let `TailcatPaths::apply_peers` send an equal list
    /// again. The call then reaches the stop of the peer list, and the
    /// test goes RED.
    #[test]
    fn lan_tailcat_an_equal_peer_list_does_not_go_to_the_node_again() {
        let case = FollowCase::start();
        let hold = case.paths.offers().hold_for_test(super::PathStop::PeerList);
        std::thread::scope(|scope| {
            let equal = scope.spawn(|| case.paths.apply_peers());
            let clock = std::time::Instant::now();
            while !equal.is_finished()
                && !hold.is_reached()
                && clock.elapsed() < Duration::from_secs(10)
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            let reached = hold.is_reached();
            if reached {
                hold.release();
            }
            assert!(equal.join().unwrap(), "the equal list passes");
            assert!(!reached, "the equal list does not go to the node");
        });
        case.store
            .lock()
            .unwrap()
            .remove(&case.gone.device_id)
            .unwrap();
        std::thread::scope(|scope| {
            let changed = scope.spawn(|| case.paths.apply_peers());
            reach(&hold, "the changed list goes to the node");
            hold.release();
            assert!(changed.join().unwrap(), "the node takes the changed list");
        });
        assert_eq!(case.names(), ["kept"]);
        case.end();
    }

    /// A call of the peer list holds the life of the old node. A new node
    /// then starts. The new node stays out of the slot until the old life
    /// ends. So no exchange sees it while the old life still runs. After
    /// the release, the slot holds the new node.
    ///
    /// Falsification: let `TailcatPaths::set_node` put the new node in the
    /// slot before it ends the old life. The slot then shows the new node
    /// during the hold, and the test goes RED.
    #[test]
    fn lan_tailcat_a_new_node_waits_for_the_end_of_the_old_life() {
        let tmp = tempfile::TempDir::new().unwrap();
        let store_dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(std::sync::Mutex::new(
            lptr_trust::store::TrustStore::load(store_dir.path().to_path_buf()).unwrap(),
        ));
        let paths = Arc::new(TailcatPaths::new(store, store_dir.path()));
        let (stack, _) = start_closed_node();
        paths.set_node("old", tmp.path(), &stack);
        let hold = paths.offers().hold_for_test(super::PathStop::PeerList);
        let seen = std::thread::scope(|scope| {
            let list = scope.spawn(|| paths.apply_peers());
            reach(&hold, "the call of the peer list holds the old life");
            let start = scope.spawn(|| paths.set_node("new", tmp.path(), &stack));
            // The wait proves that nothing happens while the old life
            // runs. No state marks the blocked start, so no poll can end
            // the wait early.
            let clock = std::time::Instant::now();
            let mut seen = Vec::new();
            while clock.elapsed() < Duration::from_millis(500) {
                seen.push(paths.node_profile_for_test());
                std::thread::sleep(Duration::from_millis(10));
            }
            hold.release();
            list.join().unwrap();
            start.join().unwrap();
            seen
        });
        assert!(
            seen.iter().all(|profile| profile.as_deref() != Some("new")),
            "no exchange sees the new node while the old life runs: {seen:?}"
        );
        assert_eq!(paths.node_profile_for_test().as_deref(), Some("new"));
        paths.clear_node("new");
    }

    /// The peer file holds the same token and the same client key, and a
    /// mark of an earlier opener exchange. A second offer with the same
    /// values and a higher number writes no file. The file keeps its
    /// inode, its bytes, and its mark. The answer stays the own offer with
    /// a higher number. A missing file is not equal, and a new token is
    /// not equal: each one is saved.
    ///
    /// Falsification: let `PathOffers::save` write a file with equal
    /// values. The rename then gives the file a new inode, and the test
    /// goes RED.
    #[cfg(unix)]
    #[test]
    fn an_equal_offer_writes_nothing() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = offers_at(tmp.path());
        let token = node_token(own_node());
        let (end, first, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Saved);
        let path = peer_path(tmp.path(), &peer());
        // An earlier opener exchange left a mark in the file.
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value["confirmed_offer"] = serde_json::Value::String("ab".repeat(32));
        std::fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
        let (inode, bytes) = (
            std::fs::metadata(&path).unwrap().ino(),
            std::fs::read(&path).unwrap(),
        );
        let (end, second, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Kept, "the save writes nothing");
        let number = |stream: &FakeStream| match answer_of(stream) {
            lptr_proto::PathMsg::Offer {
                token,
                client_key,
                number,
                ..
            } => (token.to_string(), client_key, number),
            other => panic!("the answer is the own offer: {other:?}"),
        };
        let (first_answer, second_answer) = (number(&first), number(&second));
        assert_eq!(first_answer.0, second_answer.0, "the same token");
        assert_eq!(first_answer.1, second_answer.1, "the same client key");
        assert!(second_answer.2 > first_answer.2, "a higher number");
        assert_eq!(
            std::fs::metadata(&path).unwrap().ino(),
            inode,
            "no new file"
        );
        assert!(
            std::fs::read(&path).unwrap() == bytes,
            "the same bytes and mark"
        );

        std::fs::remove_file(&path).unwrap();
        let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Saved, "a missing file is not equal");
        let inode = std::fs::metadata(&path).unwrap().ino();
        let other = node_token(own_node());
        let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &other)]);
        assert_eq!(end, ExchangeEnd::Saved, "a new token is saved");
        assert_ne!(std::fs::metadata(&path).unwrap().ino(), inode, "a new file");
    }

    /// The peer file holds the same offer, but one mode is wrong. Each
    /// fault runs alone. The faults are the file with mode 0644 and the
    /// file with the user bit 04600. They are also the folder with mode
    /// 0755 and the folder with the group bit 02700. The same offer with a higher number then writes the file
    /// again, and both modes are private again. The repaired file is kept.
    ///
    /// Falsification: let `private_modes` compare the low nine bits only.
    /// The file with mode 04600 is then kept, and the test goes RED.
    #[cfg(unix)]
    #[test]
    fn an_equal_offer_repairs_the_file_modes() {
        use std::os::unix::fs::PermissionsExt;
        let full_mode =
            |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        let set = |path: &Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        for (what, in_folder, mode) in [
            ("the file with 0644", false, 0o644),
            ("the file with 04600", false, 0o4600),
            ("the folder with 0755", true, 0o755),
            ("the folder with 02700", true, 0o2700),
        ] {
            let tmp = tempfile::TempDir::new().unwrap();
            let own = own_side(tmp.path());
            let offers = offers_at(tmp.path());
            let token = node_token(own_node());
            let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
            assert_eq!(end, ExchangeEnd::Saved, "{what}");
            let path = peer_path(tmp.path(), &peer());
            let target = if in_folder {
                peers_dir(tmp.path())
            } else {
                path.clone()
            };
            set(&target, mode);
            assert_eq!(full_mode(&target), mode, "{what}: the fault is in place");
            let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
            assert_eq!(
                end,
                ExchangeEnd::Saved,
                "{what}: a wrong mode is no equal file"
            );
            assert_eq!(full_mode(&path), 0o600, "{what}");
            assert_eq!(full_mode(&peers_dir(tmp.path())), 0o700, "{what}");
            let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
            assert_eq!(end, ExchangeEnd::Kept, "{what}: the repaired file is kept");
        }
    }

    /// The client key of the own offer in one answer.
    fn sent_client_key(stream: &FakeStream) -> [u8; lptr_proto::PATH_CLIENT_KEY_BYTES] {
        match lptr_proto::decode_path_msg(&stream.sent[0]) {
            Ok(lptr_proto::PathMsg::Offer { client_key, .. }) => client_key,
            other => panic!("the answer is an own offer: {other:?}"),
        }
    }

    /// A profile keeps one own client key for a peer for its whole life.
    /// The memory keeps the key after a save, and a deleted peer file
    /// selects no other key. Another profile makes its own key for the
    /// same peer. The end of the first profile clears its keys and its
    /// causes. A new life of it then makes a new key.
    ///
    /// Falsification: let a save remove the key from the memory. The
    /// opener after the delete of the file then makes a new key, and the
    /// test goes RED.
    #[test]
    fn a_cached_client_key_stays_with_its_profile() {
        let first_dir = tempfile::TempDir::new().unwrap();
        let other_dir = tempfile::TempDir::new().unwrap();
        let offers = offers_at(first_dir.path());
        let token = node_token(own_node());
        let refused = node_token(with(own_node(), "HostName", "relay.example.org"));
        let first = own_side(first_dir.path());
        let (end, stream, _) = answer_with(&offers, &first, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Saved);
        let cached = sent_client_key(&stream);
        std::fs::remove_file(peer_path(first_dir.path(), &peer())).unwrap();
        let other_token = node_token(own_node());
        let (end, stream, _) =
            answer_with(&offers, &first, vec![offer_body("tailcat", &other_token)]);
        assert_eq!(end, ExchangeEnd::Saved);
        assert!(
            sent_client_key(&stream) == cached,
            "one life keeps its key after the loss of the file"
        );
        let file = load_peer(first_dir.path(), &peer()).expect("the file");
        let public = lptr_transport::tailcat::client_public_key(file.own_client_key()).unwrap();
        assert_eq!(
            client_key_bytes(&public),
            Some(cached),
            "the file holds that key"
        );
        // An opener composes before its save. The memory keeps the key
        // after that save, also when the file goes.
        let answer = FakeStream::new(vec![offer_body("tailcat", &token)]);
        let (end, stream, _) = open_with(&offers, &first, answer);
        assert_eq!(end, ExchangeEnd::Saved);
        assert!(
            sent_client_key(&stream) == cached,
            "the opener sends the key"
        );
        std::fs::remove_file(peer_path(first_dir.path(), &peer())).unwrap();
        let (_, stream, _) = open_with(&offers, &first, FakeStream::new(vec![]));
        assert!(
            sent_client_key(&stream) == cached,
            "the next opener keeps the key after the loss of the file"
        );
        let (end, _, _) = answer_with(&offers, &first, vec![offer_body("tailcat", &refused)]);
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));

        let other = own_side(other_dir.path());
        let (_, stream, _) = answer_with(&offers, &other, vec![offer_body("tailcat", &token)]);
        assert!(
            sent_client_key(&stream) != cached,
            "another profile gets its own key"
        );

        first.life.end();
        offers.forget_profile(first_dir.path());
        assert_eq!(offers.cause_of(&peer()), None, "the end clears the causes");
        assert!(!peer_path(first_dir.path(), &peer()).exists(), "no file");
        let again = own_side(first_dir.path());
        let (_, stream, _) = answer_with(&offers, &again, vec![offer_body("tailcat", &token)]);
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
        let offers = offers_at(tmp.path());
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
        assert!(std::fs::read(&path).unwrap() == bytes, "the file stays");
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
        let offers = offers_at(tmp.path());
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
        let end = runtime.block_on(offers.answer(&mut stream, None, &peer(), &live()));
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

    // -- The order of the offers and the mark of the opener --

    /// The Target takes an offer with number 20. An offer with other
    /// values and number 10 then changes nothing and gets `path_none`. So
    /// does an offer with other values and the same number 20. The same
    /// values with a number that is not higher get the own offer: the file
    /// already holds them.
    ///
    /// Falsification: let the number compare of `PathOffers::save` take an
    /// equal number. The offer with other values and number 20 is then
    /// saved, and the test goes RED.
    #[test]
    fn a_lower_number_keeps_the_offer_of_the_higher_number() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = offers_at(tmp.path());
        let (newer, older) = (node_token(own_node()), node_token(own_node()));
        let (end, stream, _) =
            answer_with(&offers, &own, vec![numbered_body("tailcat", &newer, 20)]);
        assert_eq!(end, ExchangeEnd::Saved);
        assert!(!is_none_answer(&stream), "the own offer");
        for number in [10, 20] {
            let (end, stream, lines) = answer_with(
                &offers,
                &own,
                vec![numbered_body("tailcat", &older, number)],
            );
            assert_eq!(end, ExchangeEnd::Stale, "number {number}");
            assert!(is_none_answer(&stream), "number {number}: path_none");
            let file = load_peer(tmp.path(), &peer()).expect("the file");
            assert_eq!(
                **file.peer_token(),
                newer,
                "number {number}: the offer of 20 stays"
            );
            assert!(
                lines.iter().any(|line| line.contains("not higher")),
                "{lines:?}"
            );
        }
        let (end, stream, _) =
            answer_with(&offers, &own, vec![numbered_body("tailcat", &newer, 10)]);
        assert_eq!(end, ExchangeEnd::Kept, "the file holds the values");
        assert!(!is_none_answer(&stream), "the own offer");
    }

    /// An offer with the saved token and a new client key is saved. The
    /// peer file then holds the new client key.
    ///
    /// Falsification: let `PeerFile::holds` compare the token only. The
    /// offer then reads as equal, the file keeps the old key, and the test
    /// goes RED.
    #[test]
    fn the_same_token_with_a_new_client_key_is_saved() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = offers_at(tmp.path());
        let token = node_token(own_node());
        let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Saved);
        let new_key = [7u8; lptr_proto::PATH_CLIENT_KEY_BYTES];
        let body = lptr_proto::encode_path_msg(&lptr_proto::PathMsg::Offer {
            network: "tailcat".to_string(),
            token: Zeroizing::new(token.clone()),
            client_key: new_key,
            number: NEXT_NUMBER.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
        })
        .unwrap()
        .to_vec();
        let (end, stream, _) = answer_with(&offers, &own, vec![body]);
        assert_eq!(end, ExchangeEnd::Saved, "a new client key is no equal file");
        assert!(!is_none_answer(&stream), "the own offer");
        let file = load_peer(tmp.path(), &peer()).expect("the file");
        assert!(**file.peer_token() == token, "the same token");
        assert!(
            file.peer_client_key() == client_key_text(&new_key),
            "the new client key"
        );
    }

    /// The peer file holds the values of an offer. The own profile then
    /// names another relay server. The same offer with a higher number
    /// fails check two, and it gets `path_none`. The file stays.
    ///
    /// Falsification: let an offer that fails its check get the own offer
    /// when the file holds its values. The answer is then the own offer,
    /// and the test goes RED.
    #[test]
    fn a_failed_check_with_an_equal_peer_file_gets_path_none() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = offers_at(tmp.path());
        let token = node_token(own_node());
        let (end, _, _) = answer_with(&offers, &own, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Saved);
        let path = peer_path(tmp.path(), &peer());
        let bytes = std::fs::read(&path).unwrap();
        let other = RelaySource::of_token(&node_token(with(
            own_node(),
            "HostName",
            "relay.example.org",
        )));
        let moved = side_with(&token_of(&own), other, tmp.path());
        let (end, stream, _) = answer_with(&offers, &moved, vec![offer_body("tailcat", &token)]);
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));
        assert!(is_none_answer(&stream), "a failed check gets path_none");
        assert!(std::fs::read(&path).unwrap() == bytes, "the file stays");
    }

    /// An offer with the saved values and a higher number moves the
    /// record, and it writes nothing. An offer with other values and a
    /// number between the two then is not higher than the record. It gets
    /// `path_none`, and the file keeps the first values.
    ///
    /// Falsification: let an offer with equal values leave the record. The
    /// offer with other values is then higher than the old record, it is
    /// saved, and the test goes RED.
    #[test]
    fn equal_values_with_a_higher_number_move_the_record() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = offers_at(tmp.path());
        let (first, other) = (node_token(own_node()), node_token(own_node()));
        let (end, _, _) = answer_with(&offers, &own, vec![numbered_body("tailcat", &first, 20)]);
        assert_eq!(end, ExchangeEnd::Saved);
        let (end, _, _) = answer_with(&offers, &own, vec![numbered_body("tailcat", &first, 30)]);
        assert_eq!(end, ExchangeEnd::Kept, "equal values write nothing");
        let (end, stream, _) =
            answer_with(&offers, &own, vec![numbered_body("tailcat", &other, 25)]);
        assert_eq!(end, ExchangeEnd::Stale, "25 is not higher than 30");
        assert!(is_none_answer(&stream), "path_none");
        let file = load_peer(tmp.path(), &peer()).expect("the file");
        assert!(**file.peer_token() == first, "the first values stay");
    }

    /// A Session with no command sender reads as closed. An offer on it
    /// gets `path_none`, and the Target writes no file.
    ///
    /// Falsification: let a Session with no sender read as open. The offer
    /// is then saved, and the test goes RED.
    #[test]
    fn a_session_with_no_sender_reads_as_closed() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = offers_at(tmp.path());
        let token = node_token(own_node());
        for session in [StreamSession::default(), StreamSession::of_weak(None)] {
            let (end, stream) = answer_on(&offers, &own, offer_body("tailcat", &token), &session);
            assert_eq!(end, ExchangeEnd::Closed);
            assert!(is_none_answer(&stream), "path_none");
            assert!(!peer_path(tmp.path(), &peer()).exists(), "no file");
        }
    }

    /// Run the Target side of one exchange on the Session `session`, in a
    /// thread of the test. Give the end and the stream.
    fn answer_on(
        offers: &PathOffers,
        own: &OwnSide,
        body: Vec<u8>,
        session: &StreamSession,
    ) -> (ExchangeEnd, FakeStream) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let mut stream = FakeStream::new(vec![body]);
        let end = runtime.block_on(offers.answer(&mut stream, Some(own), &peer(), session));
        (end, stream)
    }

    /// The save of an old offer stops. A newer offer is saved, and the
    /// peer file is then deleted. The held save goes on: it writes no
    /// file, and its answer is `path_none`.
    ///
    /// Falsification: let `PathOffers::save` leave the record as it was. The
    /// held save then finds no record, it writes the old offer, and the test
    /// goes RED.
    #[test]
    fn a_held_old_save_writes_no_file_after_a_newer_offer_and_a_delete() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = offers_at(tmp.path());
        let (old, new) = (node_token(own_node()), node_token(own_node()));
        let hold = offers.hold_for_test(super::PathStop::Save);
        let (held, newer) = std::thread::scope(|scope| {
            let held = scope
                .spawn(|| answer_on(&offers, &own, numbered_body("tailcat", &old, 10), &live()));
            reach(&hold, "the old save stops");
            let newer = answer_on(&offers, &own, numbered_body("tailcat", &new, 20), &live()).0;
            std::fs::remove_file(peer_path(tmp.path(), &peer())).unwrap();
            hold.release();
            (held.join().unwrap(), newer)
        });
        assert_eq!(newer, ExchangeEnd::Saved);
        assert_eq!(held.0, ExchangeEnd::Stale);
        assert!(is_none_answer(&held.1), "path_none");
        assert!(!peer_path(tmp.path(), &peer()).exists(), "no file");
    }

    /// The save of an offer stops. The Session of its stream then closes.
    /// The held save goes on: it writes no file, and its answer is
    /// `path_none`.
    ///
    /// Falsification: drop the check of the Session in `PathOffers::save`.
    /// The held save then writes the file, and the test goes RED.
    #[test]
    fn a_held_save_on_a_closed_session_writes_nothing() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = offers_at(tmp.path());
        let token = node_token(own_node());
        let (stream_session, _sender, queue) = session();
        let hold = offers.hold_for_test(super::PathStop::Save);
        let held = std::thread::scope(|scope| {
            let held = scope.spawn(|| {
                answer_on(
                    &offers,
                    &own,
                    offer_body("tailcat", &token),
                    &stream_session,
                )
            });
            reach(&hold, "the save stops");
            drop(queue);
            hold.release();
            held.join().unwrap()
        });
        assert_eq!(held.0, ExchangeEnd::Closed);
        assert!(is_none_answer(&held.1), "path_none");
        assert!(!peer_path(tmp.path(), &peer()).exists(), "no file");
    }

    /// A holds the offer of B with no mark. A then opens an exchange with
    /// an offer that fails check two of B. B answers `path_none`, and A
    /// sets no mark in its file.
    ///
    /// Falsification: let the opener set its mark at a `path_none` answer.
    /// The file of A then holds a mark, and the test goes RED.
    #[test]
    fn an_offer_that_fails_check_two_gets_path_none_and_no_mark() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the check test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the check test");
        let (a_offers, b_offers) = (offers_at(a_dir.path()), offers_at(b_dir.path()));
        let a_own = side(
            &node_token(with(own_node(), "HostName", "relay.example.org")),
            a_dir.path(),
        );
        let b_own = side(&node_token(own_node()), b_dir.path());
        let ends = exchange_with(
            (&b_offers, &b_own, &b_id),
            (&a_offers, &a_own, &a_id),
            Fault::None,
        );
        assert_eq!(
            ends,
            (
                ExchangeEnd::Refused(OfferFault::RelayDiffers),
                Some(ExchangeEnd::Saved)
            )
        );
        assert!(
            load_peer(a_dir.path(), &b_id).is_some(),
            "A holds the offer of B"
        );

        let ends = exchange_with(
            (&a_offers, &a_own, &a_id),
            (&b_offers, &b_own, &b_id),
            Fault::None,
        );
        assert_eq!(
            ends,
            (
                ExchangeEnd::Nothing,
                Some(ExchangeEnd::Refused(OfferFault::RelayDiffers))
            )
        );
        let file = load_peer(a_dir.path(), &b_id).expect("the file of A");
        assert_eq!(file.confirmed_offer(), None, "A sets no mark");
        assert!(!a_offers.confirmed(&a_own, &b_id));
        assert!(load_peer(b_dir.path(), &a_id).is_none(), "B saves nothing");
    }

    /// An opener sets its mark also when it takes no value of the answer.
    /// The answer of B fails check two of A. A holds a peer file, so A
    /// sets the mark of its offer, and the write keeps the other fields.
    ///
    /// Falsification: let the opener set no mark when the answer fails its
    /// check. A then holds no mark, and the test goes RED.
    #[test]
    fn an_opener_sets_its_mark_when_it_takes_no_value() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the opener mark test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the opener mark test");
        let (a_offers, b_offers) = (offers_at(a_dir.path()), offers_at(b_dir.path()));
        let a_own = side(&node_token(own_node()), a_dir.path());
        let b_good = side(&node_token(own_node()), b_dir.path());
        let ends = exchange_with(
            (&b_offers, &b_good, &b_id),
            (&a_offers, &a_own, &a_id),
            Fault::None,
        );
        assert_eq!(ends, (ExchangeEnd::Saved, Some(ExchangeEnd::Saved)));
        let before = load_peer(a_dir.path(), &b_id).expect("the file of A");
        assert_eq!(before.confirmed_offer(), None);

        let b_far = side(
            &node_token(with(own_node(), "HostName", "relay.example.org")),
            b_dir.path(),
        );
        let ends = exchange_with(
            (&a_offers, &a_own, &a_id),
            (&b_offers, &b_far, &b_id),
            Fault::None,
        );
        assert_eq!(
            ends,
            (
                ExchangeEnd::Refused(OfferFault::RelayDiffers),
                Some(ExchangeEnd::Kept)
            )
        );
        let after = load_peer(a_dir.path(), &b_id).expect("the file of A");
        assert!(a_offers.confirmed(&a_own, &b_id), "A holds the mark");
        assert_eq!(
            **after.peer_token(),
            **before.peer_token(),
            "the token stays"
        );
        assert_eq!(after.peer_client_key(), before.peer_client_key());
        assert_eq!(**after.own_client_key(), **before.own_client_key());
        assert!(mark_is_true(
            (&a_offers, &a_own, &a_id),
            (b_dir.path(), &b_id)
        ));
    }

    /// Run one exchange: `open` opens, and `answer` is the Target. The save
    /// of the opener stops after the answer arrived. The Session of the
    /// stream then closes. With `end_life`, the life of the opener ends
    /// too. The save then goes on. Give both ends.
    fn open_and_close_at_the_save(
        open: (&PathOffers, &OwnSide, &lptr_identity::DeviceId),
        answer: (&PathOffers, &OwnSide, &lptr_identity::DeviceId),
        end_life: bool,
    ) -> (ExchangeEnd, ExchangeEnd) {
        let (stream_session, _sender, queue) = session();
        let hold = open.0.hold_for_test(super::PathStop::Save);
        std::thread::scope(|scope| {
            let run = scope.spawn(|| exchange_on(open, answer, Duration::ZERO, &stream_session));
            reach(&hold, "the save of the opener stops");
            drop(queue);
            if end_life {
                open.1.life.end();
            }
            hold.release();
            run.join().unwrap()
        })
    }

    /// B opens, so A holds the values of B and no mark. B then gets a new
    /// token. A opens an exchange, and the answer of B carries that token.
    /// The Session of the stream closes before the save of A. A takes no
    /// value of B: its file keeps the first token of B and both client
    /// keys. A sets the mark of the offer that it sent, and the mark is
    /// true.
    ///
    /// Falsification: let an opener on a closed Session set no mark. A then
    /// holds no mark, and the test goes RED.
    #[test]
    fn an_opener_on_a_closed_session_sets_only_its_mark() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the closed opener test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the closed opener test");
        let (a_offers, b_offers) = (offers_at(a_dir.path()), offers_at(b_dir.path()));
        let a_own = side(&node_token(own_node()), a_dir.path());
        let b_old = side(&node_token(own_node()), b_dir.path());
        let ends = exchange_with(
            (&b_offers, &b_old, &b_id),
            (&a_offers, &a_own, &a_id),
            Fault::None,
        );
        assert_eq!(ends, (ExchangeEnd::Saved, Some(ExchangeEnd::Saved)));
        let before = load_peer(a_dir.path(), &b_id).expect("the file of A");
        assert_eq!(before.confirmed_offer(), None, "A was only the Target");
        // A new node of B: the old life ends in the same Service.
        b_old.life.end();
        b_offers.forget_profile(b_dir.path());
        let b_new = side(&node_token(own_node()), b_dir.path());

        let ends = open_and_close_at_the_save(
            (&a_offers, &a_own, &a_id),
            (&b_offers, &b_new, &b_id),
            false,
        );
        assert_eq!(ends, (ExchangeEnd::Closed, ExchangeEnd::Kept));
        let after = load_peer(a_dir.path(), &b_id).expect("the file of A");
        assert_eq!(
            **after.peer_token(),
            **before.peer_token(),
            "A takes no token of B"
        );
        assert_ne!(**after.peer_token(), token_of(&b_new));
        assert_eq!(after.peer_client_key(), before.peer_client_key());
        assert_eq!(**after.own_client_key(), **before.own_client_key());
        assert!(after.confirmed_offer().is_some(), "A writes its mark");
        assert!(a_offers.confirmed(&a_own, &b_id), "A holds its mark");
        assert!(mark_is_true(
            (&a_offers, &a_own, &a_id),
            (b_dir.path(), &b_id)
        ));
    }

    /// An opener on a closed Session sets no mark in two cases. A holds no
    /// peer file: A then writes no file. The life of A ends at the stop
    /// before its save: A then keeps its file as it was.
    ///
    /// Falsification: let the mark of a closed Session write a new file
    /// when none exists. The first case then finds a file, and the test
    /// goes RED.
    #[test]
    fn an_opener_on_a_closed_session_with_no_file_or_an_ended_life_sets_no_mark() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the no mark test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the no mark test");
        let (a_offers, b_offers) = (offers_at(a_dir.path()), offers_at(b_dir.path()));
        let a_own = side(&node_token(own_node()), a_dir.path());
        let b_own = side(&node_token(own_node()), b_dir.path());
        let ends = open_and_close_at_the_save(
            (&a_offers, &a_own, &a_id),
            (&b_offers, &b_own, &b_id),
            false,
        );
        assert_eq!(ends, (ExchangeEnd::Closed, ExchangeEnd::Saved));
        assert!(!peer_path(a_dir.path(), &b_id).exists(), "A writes no file");
        assert!(!a_offers.confirmed(&a_own, &b_id), "A holds no mark");

        // B opens, so A holds the values of B and no mark.
        let ends = exchange_with(
            (&b_offers, &b_own, &b_id),
            (&a_offers, &a_own, &a_id),
            Fault::None,
        );
        assert_eq!(ends, (ExchangeEnd::Saved, Some(ExchangeEnd::Saved)));
        let a_path = peer_path(a_dir.path(), &b_id);
        let bytes = std::fs::read(&a_path).unwrap();
        let before = load_peer(a_dir.path(), &b_id).expect("the file of A");
        assert_eq!(before.confirmed_offer(), None, "A was only the Target");
        let ends = open_and_close_at_the_save(
            (&a_offers, &a_own, &a_id),
            (&b_offers, &b_own, &b_id),
            true,
        );
        assert_eq!(ends, (ExchangeEnd::WriteFailed, ExchangeEnd::Kept));
        assert!(
            std::fs::read(&a_path).unwrap() == bytes,
            "an ended life sets no mark"
        );
    }

    /// A opens one exchange, and B is only its Target. B then holds no
    /// mark. At the next linked Session, B opens one exchange. A already
    /// holds the values, so A writes nothing. B writes only its mark. Both
    /// ends then hold their mark, so no further exchange follows.
    ///
    /// Falsification: let the save of a Target write the mark of its own
    /// offer. B then holds a mark after the first exchange, and the test
    /// goes RED.
    #[cfg(unix)]
    #[test]
    fn an_end_that_was_only_the_target_opens_one_exchange_for_its_mark() {
        use std::os::unix::fs::MetadataExt;
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the target mark test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the target mark test");
        let (a_offers, b_offers) = (offers_at(a_dir.path()), offers_at(b_dir.path()));
        let a_own = side(&node_token(own_node()), a_dir.path());
        let b_own = side(&node_token(own_node()), b_dir.path());
        let ends = exchange_with(
            (&a_offers, &a_own, &a_id),
            (&b_offers, &b_own, &b_id),
            Fault::None,
        );
        assert_eq!(ends, (ExchangeEnd::Saved, Some(ExchangeEnd::Saved)));
        assert!(
            a_offers.confirmed(&a_own, &b_id),
            "the opener holds its mark"
        );
        assert!(
            !b_offers.confirmed(&b_own, &a_id),
            "the Target holds no mark"
        );
        let a_path = peer_path(a_dir.path(), &b_id);
        let (a_inode, a_bytes) = (
            std::fs::metadata(&a_path).unwrap().ino(),
            std::fs::read(&a_path).unwrap(),
        );
        let b_before = load_peer(b_dir.path(), &a_id).expect("the file of B");

        let ends = exchange_with(
            (&b_offers, &b_own, &b_id),
            (&a_offers, &a_own, &a_id),
            Fault::None,
        );
        assert_eq!(ends, (ExchangeEnd::Saved, Some(ExchangeEnd::Kept)));
        assert_eq!(
            std::fs::metadata(&a_path).unwrap().ino(),
            a_inode,
            "A writes nothing"
        );
        assert!(std::fs::read(&a_path).unwrap() == a_bytes, "the bytes stay");
        let b_after = load_peer(b_dir.path(), &a_id).expect("the file of B");
        assert_eq!(
            **b_after.peer_token(),
            **b_before.peer_token(),
            "B writes only its mark"
        );
        assert_eq!(b_after.peer_client_key(), b_before.peer_client_key());
        assert_eq!(**b_after.own_client_key(), **b_before.own_client_key());
        assert!(b_offers.confirmed(&b_own, &a_id), "B holds its mark");
        assert!(a_offers.confirmed(&a_own, &b_id), "A keeps its mark");
    }

    /// Two messages for one peer, with the start of a new node between
    /// them. The later message has the higher number and the token of the
    /// new node. The own side of the old node then composes nothing.
    ///
    /// Falsification: let `PathOffers::compose` skip the check of the life.
    /// The old own side then sends a message, and the test goes RED.
    #[test]
    fn lan_tailcat_a_new_node_gives_a_higher_number_and_its_own_token() {
        let tmp = tempfile::TempDir::new().unwrap();
        let store_dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(std::sync::Mutex::new(
            lptr_trust::store::TrustStore::load(store_dir.path().to_path_buf()).unwrap(),
        ));
        let paths = Arc::new(TailcatPaths::new(store, store_dir.path()));
        let message = |stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
                       node: &serde_json::Value| {
            paths.set_node("cat", tmp.path(), stack);
            let own = paths.own_side().expect("the node runs");
            let token = lptr_transport::tailcat::test_token(0, &serde_json::json!([node]))
                .unwrap()
                .as_str()
                .to_string();
            let (end, stream) =
                answer_on(paths.offers(), &own, offer_body("tailcat", &token), &live());
            assert_eq!(end, ExchangeEnd::Saved);
            let lptr_proto::PathMsg::Offer { token, number, .. } = answer_of(&stream) else {
                panic!("the answer is the own offer");
            };
            let node_token = stack.as_tailcat().expect("a Tailcat node").token();
            (own, token.to_string(), number, node_token.to_string())
        };
        let (first_stack, first_node) = start_closed_node();
        let (second_stack, second_node) = start_closed_node();
        let (first_own, first_token, first_number, first_node_token) =
            message(&first_stack, &first_node);
        let (_, second_token, second_number, second_node_token) =
            message(&second_stack, &second_node);
        assert_eq!(first_token, first_node_token);
        assert_eq!(second_token, second_node_token, "the token of the new node");
        assert_ne!(first_token, second_token);
        assert!(second_number > first_number, "the higher number");
        let mut stream = FakeStream::new(vec![]);
        let (end, _) = run_paused(
            paths
                .offers()
                .open(&mut stream, &first_own, &peer(), &live()),
        );
        assert_eq!(end, ExchangeEnd::Nothing);
        assert!(stream.sent.is_empty(), "an ended life composes nothing");
        paths.clear_node("cat");
    }

    /// A opens with its first offer, and the answer of B does not arrive.
    /// B saved that offer. A starts a new node with a new token. B opens,
    /// and the save of A stops. The Session then closes, and the save
    /// goes on. A saves nothing, B gets `path_none`, and no end holds a
    /// mark. The next linked Session gives each end the current values of
    /// the other end and a true mark.
    ///
    /// Falsification: drop the check of the Session in `PathOffers::save`.
    /// A then answers with its offer, and B sets a mark. The count of the
    /// marks then goes RED.
    #[test]
    fn a_target_save_after_the_session_closed_leaves_no_false_mark() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the queued target test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the queued target test");
        let (a_offers, b_offers) = (offers_at(a_dir.path()), offers_at(b_dir.path()));
        let a_first = side(&node_token(own_node()), a_dir.path());
        let b_own = side(&node_token(own_node()), b_dir.path());
        let ends = exchange_with(
            (&a_offers, &a_first, &a_id),
            (&b_offers, &b_own, &b_id),
            Fault::AnswerLost,
        );
        assert_eq!(ends, (ExchangeEnd::Nothing, Some(ExchangeEnd::Saved)));
        a_first.life.end();
        a_offers.forget_profile(a_dir.path());
        let a_new = side(&node_token(own_node()), a_dir.path());

        let (stream_session, _sender, queue) = session();
        let hold = a_offers.hold_for_test(super::PathStop::Save);
        let ends = std::thread::scope(|scope| {
            let queued = scope.spawn(|| {
                exchange_on(
                    (&b_offers, &b_own, &b_id),
                    (&a_offers, &a_new, &a_id),
                    Duration::ZERO,
                    &stream_session,
                )
            });
            reach(&hold, "the Target save of A stops");
            drop(queue);
            hold.release();
            queued.join().unwrap()
        });
        assert_eq!(ends, (ExchangeEnd::Nothing, ExchangeEnd::Closed));
        assert!(load_peer(a_dir.path(), &b_id).is_none(), "A saves nothing");
        let marks = [
            a_offers.confirmed(&a_new, &b_id),
            b_offers.confirmed(&b_own, &a_id),
        ];
        assert_eq!(marks, [false, false], "no end holds a mark");

        exchange_with(
            (&a_offers, &a_new, &a_id),
            (&b_offers, &b_own, &b_id),
            Fault::None,
        );
        exchange_with(
            (&b_offers, &b_own, &b_id),
            (&a_offers, &a_new, &a_id),
            Fault::None,
        );
        let b_file = load_peer(b_dir.path(), &a_id).expect("the file of B");
        assert_eq!(
            **b_file.peer_token(),
            token_of(&a_new),
            "B holds the new token"
        );
        assert!(a_offers.confirmed(&a_new, &b_id) && b_offers.confirmed(&b_own, &a_id));
        assert!(mark_is_true(
            (&a_offers, &a_new, &a_id),
            (b_dir.path(), &b_id)
        ));
        assert!(mark_is_true(
            (&b_offers, &b_own, &b_id),
            (a_dir.path(), &a_id)
        ));
    }

    /// Both ends hold their marks. A loses its number file and its key
    /// file, and its Service starts again with an earlier clock. Its new
    /// offer has a lower number, so B takes nothing and answers
    /// `path_none`. A then holds no mark, and B keeps the old values with
    /// no false mark. A restart of B clears its record, and the next
    /// exchange gives B the new values and A its mark.
    ///
    /// Falsification: let the Target answer with its offer when the number
    /// is not higher and the values differ. A then holds a mark of an offer
    /// that B does not hold, and the test goes RED.
    #[test]
    fn an_offer_after_a_lost_number_file_gets_path_none_until_the_peer_restarts() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let (a_data, b_data) = (
            tempfile::TempDir::new().unwrap(),
            tempfile::TempDir::new().unwrap(),
        );
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the lost number test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the lost number test");
        let a_offers = offers_at_clock(a_data.path(), 3000);
        let b_offers = offers_at_clock(b_data.path(), 1000);
        let a_first = side(&node_token(own_node()), a_dir.path());
        let b_own = side(&node_token(own_node()), b_dir.path());
        exchange_with(
            (&a_offers, &a_first, &a_id),
            (&b_offers, &b_own, &b_id),
            Fault::None,
        );
        exchange_with(
            (&b_offers, &b_own, &b_id),
            (&a_offers, &a_first, &a_id),
            Fault::None,
        );
        assert!(a_offers.confirmed(&a_first, &b_id) && b_offers.confirmed(&b_own, &a_id));

        std::fs::remove_file(a_data.path().join(NUMBER_FILE)).unwrap();
        let a_offers = offers_at_clock(a_data.path(), 5);
        let a_new = side(&node_token(own_node()), a_dir.path());
        let ends = exchange_with(
            (&a_offers, &a_new, &a_id),
            (&b_offers, &b_own, &b_id),
            Fault::None,
        );
        assert_eq!(ends, (ExchangeEnd::Nothing, Some(ExchangeEnd::Stale)));
        let b_file = load_peer(b_dir.path(), &a_id).expect("the file of B");
        assert_eq!(
            **b_file.peer_token(),
            token_of(&a_first),
            "B keeps the old values"
        );
        assert!(!a_offers.confirmed(&a_new, &b_id), "A holds no mark");
        assert!(mark_is_true(
            (&a_offers, &a_new, &a_id),
            (b_dir.path(), &b_id)
        ));
        assert!(mark_is_true(
            (&b_offers, &b_own, &b_id),
            (a_dir.path(), &a_id)
        ));

        let b_offers = offers_at_clock(b_data.path(), 1000);
        let ends = exchange_with(
            (&a_offers, &a_new, &a_id),
            (&b_offers, &b_own, &b_id),
            Fault::None,
        );
        assert_eq!(ends, (ExchangeEnd::Saved, Some(ExchangeEnd::Saved)));
        let b_file = load_peer(b_dir.path(), &a_id).expect("the file of B");
        assert_eq!(
            **b_file.peer_token(),
            token_of(&a_new),
            "B holds the new values"
        );
        assert!(a_offers.confirmed(&a_new, &b_id), "A holds its mark");
        assert!(mark_is_true(
            (&a_offers, &a_new, &a_id),
            (b_dir.path(), &b_id)
        ));
    }

    /// The save of B of an old offer of A with a high number stops. A loses
    /// its number file, its Session closes, and its Service starts again
    /// with a new token and lower numbers. A new exchange gives B the new
    /// token. The held save then goes on. Its Session is closed, so it
    /// changes nothing. The mark of A stays true.
    ///
    /// Falsification: drop the check of the Session in `PathOffers::save`.
    /// The held save then writes the old token of A over the new one, and
    /// the test goes RED.
    #[test]
    fn an_older_offer_on_a_closed_session_never_undoes_a_newer_save() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_data = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the closed session test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the closed session test");
        let a_first_offers = offers_at_clock(a_data.path(), 3000);
        let b_offers = offers_at(b_dir.path());
        let a_first = side(&node_token(own_node()), a_dir.path());
        let b_own = side(&node_token(own_node()), b_dir.path());
        let (old_session, _sender, queue) = session();
        let hold = b_offers.hold_for_test(super::PathStop::Save);
        let a_new = side(&node_token(own_node()), a_dir.path());
        let a_offers = std::thread::scope(|scope| {
            let older = scope.spawn(|| {
                exchange_on(
                    (&a_first_offers, &a_first, &a_id),
                    (&b_offers, &b_own, &b_id),
                    Duration::ZERO,
                    &old_session,
                )
            });
            reach(&hold, "the save of B of the old offer stops");
            drop(queue);
            a_first.life.end();
            std::fs::remove_file(a_data.path().join(NUMBER_FILE)).unwrap();
            let a_offers = offers_at_clock(a_data.path(), 2000);
            let newer = exchange_in_real_time(
                (&a_offers, &a_new, &a_id),
                (&b_offers, &b_own, &b_id),
                Duration::ZERO,
            );
            assert_eq!(newer, (ExchangeEnd::Saved, ExchangeEnd::Saved));
            hold.release();
            assert_eq!(
                older.join().unwrap(),
                (ExchangeEnd::Nothing, ExchangeEnd::Closed)
            );
            a_offers
        });
        let b_file = load_peer(b_dir.path(), &a_id).expect("the file of B");
        assert_eq!(
            **b_file.peer_token(),
            token_of(&a_new),
            "B keeps the new token"
        );
        assert!(a_offers.confirmed(&a_new, &b_id), "A holds its mark");
        assert!(mark_is_true(
            (&a_offers, &a_new, &a_id),
            (b_dir.path(), &b_id)
        ));
    }

    /// A Target task of A stops before its save, before the compose and
    /// the number of its answer. B then starts a new node with a new token
    /// in the same Service. Its newer exchange gives A that token. The
    /// held task then goes on. Its request has the lower number and other
    /// values, so A saves nothing and answers `path_none`.
    ///
    /// Falsification: let the number compare of `PathOffers::save` take a
    /// lower number. The held task then saves the old token of B, and the
    /// test goes RED.
    #[test]
    fn a_held_target_task_takes_nothing_from_an_older_request() {
        let a_dir = tempfile::TempDir::new().unwrap();
        let b_dir = tempfile::TempDir::new().unwrap();
        let a_id = lptr_identity::DeviceId::from_spki(b"point a of the held task test");
        let b_id = lptr_identity::DeviceId::from_spki(b"point b of the held task test");
        let (a_offers, b_offers) = (offers_at(a_dir.path()), offers_at(b_dir.path()));
        let a_own = side(&node_token(own_node()), a_dir.path());
        let b_old = side(&node_token(own_node()), b_dir.path());
        let b_token = node_token(own_node());
        let b_new = side(&b_token, b_dir.path());
        let hold = a_offers.hold_for_test(super::PathStop::Save);
        let (older, newer) = std::thread::scope(|scope| {
            let older = scope.spawn(|| {
                exchange_in_real_time(
                    (&b_offers, &b_old, &b_id),
                    (&a_offers, &a_own, &a_id),
                    Duration::ZERO,
                )
            });
            reach(&hold, "the Target task of A stops");
            // A new node of B: the old life ends in the same Service.
            b_old.life.end();
            b_offers.forget_profile(b_dir.path());
            let newer = exchange_in_real_time(
                (&b_offers, &b_new, &b_id),
                (&a_offers, &a_own, &a_id),
                Duration::ZERO,
            );
            hold.release();
            (older.join().unwrap(), newer)
        });
        assert_eq!(newer, (ExchangeEnd::Saved, ExchangeEnd::Saved));
        assert_eq!(
            older,
            (ExchangeEnd::Nothing, ExchangeEnd::Stale),
            "path_none"
        );
        let a_file = load_peer(a_dir.path(), &b_id).expect("the file of A");
        assert_eq!(**a_file.peer_token(), b_token, "A keeps the new token of B");
        assert!(
            b_offers.confirmed(&b_new, &a_id),
            "B holds the mark of its new offer"
        );
        assert!(mark_is_true(
            (&b_offers, &b_new, &b_id),
            (a_dir.path(), &a_id)
        ));
    }

    /// The end of a node by `clear_node` clears the own client keys and
    /// the causes of its life. A later node of the profile then holds no
    /// cause. It sends a new key after the loss of the peer file.
    ///
    /// Falsification: let `TailcatPaths::clear_node` skip the clear of
    /// the keys and the causes. The cause then stays, and the test goes
    /// RED.
    #[test]
    fn lan_tailcat_the_end_of_a_node_clears_its_keys_and_causes() {
        let tmp = tempfile::TempDir::new().unwrap();
        let store_dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(std::sync::Mutex::new(
            lptr_trust::store::TrustStore::load(store_dir.path().to_path_buf()).unwrap(),
        ));
        let paths = Arc::new(TailcatPaths::new(store, store_dir.path()));
        let (stack, node) = start_closed_node();
        let token = lptr_transport::tailcat::test_token(0, &serde_json::json!([node]))
            .unwrap()
            .as_str()
            .to_string();
        paths.set_node("cat", tmp.path(), &stack);
        let first = paths.own_side().expect("the node runs");
        let (end, stream) = answer_on(
            paths.offers(),
            &first,
            offer_body("tailcat", &token),
            &live(),
        );
        assert_eq!(end, ExchangeEnd::Saved);
        let first_key = sent_client_key(&stream);
        std::fs::remove_file(peer_path(tmp.path(), &peer())).unwrap();
        let refused = node_token(with(own_node(), "HostName", "relay.example.org"));
        let (end, _) = answer_on(
            paths.offers(),
            &first,
            offer_body("tailcat", &refused),
            &live(),
        );
        assert_eq!(end, ExchangeEnd::Refused(OfferFault::RelayDiffers));
        assert_eq!(paths.offers().cause_of(&peer()), Some(CAUSE_RELAY_DIFFERS));

        paths.clear_node("cat");
        assert_eq!(
            paths.offers().cause_of(&peer()),
            None,
            "the end clears the causes"
        );
        paths.set_node("cat", tmp.path(), &stack);
        let second = paths.own_side().expect("the node runs");
        let (end, stream) = answer_on(
            paths.offers(),
            &second,
            offer_body("tailcat", &token),
            &live(),
        );
        assert_eq!(end, ExchangeEnd::Saved);
        assert!(
            sent_client_key(&stream) != first_key,
            "the end clears the keys"
        );
        paths.clear_node("cat");
    }

    /// Write the peer file of `peer` in `dir` with a new own client key
    /// and the mark `mark`. The mark takes the public key of the new own
    /// client key and the token that `mark` gives.
    fn save_marked(dir: &Path, peer: &lptr_identity::DeviceId, mark: Option<&str>) {
        let (own_key, _) = lptr_transport::tailcat::new_keys().unwrap();
        let public = lptr_transport::tailcat::client_public_key(&own_key).unwrap();
        let mut text = serde_json::json!({
            "v": 1,
            "peer_token": node_token(own_node()),
            "peer_client_key": client_key_text(&[9u8; 32]),
            "own_client_key": own_key.as_str(),
        });
        if let Some(token) = mark {
            text["confirmed_offer"] = offer_mark(token, &public).into();
        }
        let file = peer_path(dir, peer);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, text.to_string()).unwrap();
    }

    /// The linked Points that get one dial for the own offer.
    ///
    /// The test has five linked Points. The first has no peer file. The
    /// second has a file and no mark. The third has the mark of another
    /// offer. The fourth has the mark of the current offer. The fifth has
    /// an open Session. The first three get one dial each. The Point that
    /// confirmed the offer and the Point with the open Session get none.
    ///
    /// Falsification: drop the check of the mark in
    /// `PathOffers::dial_points`. The Point that confirmed the offer then
    /// gets a dial, and the test goes RED.
    #[test]
    fn the_points_with_no_open_session_and_no_confirmed_offer_get_a_dial() {
        let tmp = tempfile::TempDir::new().unwrap();
        let own = own_side(tmp.path());
        let offers = offers_at(tmp.path());
        let point = |seed: u8| lptr_identity::DeviceId::from_spki(&[seed; 16]);
        let (no_file, no_mark, other, confirmed, open) =
            (point(1), point(2), point(3), point(4), point(5));
        save_marked(tmp.path(), &no_mark, None);
        save_marked(tmp.path(), &other, Some(&node_token(own_node())));
        save_marked(tmp.path(), &confirmed, Some(&token_of(&own)));
        assert!(offers.confirmed(&own, &confirmed), "the mark is current");
        assert!(
            !offers.confirmed(&own, &other),
            "the mark is of another offer"
        );
        let linked = [&no_file, &no_mark, &other, &confirmed, &open].map(Clone::clone);
        assert_eq!(
            offers.dial_points(&own, linked, std::slice::from_ref(&open)),
            vec![no_file, no_mark, other],
            "the Points with no open Session that did not confirm the offer"
        );
    }

    /// The Points of a dial come from the trust store, and only while a
    /// node runs.
    ///
    /// The trust store holds two linked Points. With no node, no Point
    /// gets a dial. With a node, the linked Point with no open Session
    /// gets one. A Point with no record gets none, also with no Session.
    ///
    /// Falsification: let `TailcatPaths::dials_due` give the linked
    /// Points with no node. The first assertion then goes RED.
    #[test]
    fn lan_tailcat_only_a_running_node_dials_the_linked_points() {
        let tmp = tempfile::TempDir::new().unwrap();
        let store_dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(std::sync::Mutex::new(
            lptr_trust::store::TrustStore::load(store_dir.path().to_path_buf()).unwrap(),
        ));
        let record = |seed: u8| {
            let key = lptr_identity::SpkiDer::from(vec![seed; 91]);
            let id = lptr_identity::DeviceId::from_spki(key.as_bytes());
            store
                .lock()
                .unwrap()
                .insert(lptr_trust::store::PeerRecord {
                    device_id: id.clone(),
                    public_key_spki: key,
                    display_name: format!("point {seed}"),
                    linked_at: 1000,
                    last_seen: 1000,
                    control_grant: None,
                    control_link: Some(lptr_trust::store::ControlLink { since: 1000 }),
                })
                .unwrap();
            id
        };
        let (closed, open) = (record(51), record(52));
        let paths = TailcatPaths::new(Arc::clone(&store), store_dir.path());
        assert_eq!(
            paths.dials_due(std::slice::from_ref(&open)),
            Vec::new(),
            "no node, no dial"
        );
        let (stack, _) = start_closed_node();
        paths.set_node("cat", tmp.path(), &stack);
        assert_eq!(
            paths.dials_due(std::slice::from_ref(&open)),
            vec![closed],
            "the linked Point with no open Session"
        );
        paths.clear_node("cat");
    }

    // SAFETY: this function is an export of the overlay file
    // `go/looptier_tailcat_testhooks.go` of the transport crate. It takes
    // a C string that ends with a NUL byte, and two buffers with their
    // length. It writes at most that length into a buffer. The tests of this crate turn the test hooks of the
    // transport crate on, so the archive holds the export.
    unsafe extern "C" {
        fn TailcatTestRelayStart(
            listen: *const std::os::raw::c_char,
            region_out: *mut std::os::raw::c_char,
            region_len: std::os::raw::c_int,
            err_out: *mut std::os::raw::c_char,
            err_len: std::os::raw::c_int,
        ) -> std::os::raw::c_int;
    }

    /// Start one test relay server, and give its region as JSON.
    fn start_test_relay() -> serde_json::Value {
        const TEXT_BUFFER: usize = 4096;
        let mut region = vec![0u8; TEXT_BUFFER];
        let mut err = vec![0u8; TEXT_BUFFER];
        // SAFETY: the address ends with a NUL byte. Both buffers are
        // writable and carry their true length.
        let rc = unsafe {
            TailcatTestRelayStart(
                c"127.0.0.1".as_ptr(),
                region.as_mut_ptr().cast(),
                TEXT_BUFFER as std::os::raw::c_int,
                err.as_mut_ptr().cast(),
                TEXT_BUFFER as std::os::raw::c_int,
            )
        };
        let text = |buf: &[u8]| {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            String::from_utf8_lossy(&buf[..end]).into_owned()
        };
        assert_eq!(rc, 0, "the test relay must start: {}", text(&err));
        serde_json::from_str(&text(&region)).expect("the region is JSON")
    }

    /// Serve a relay map with `regions` in this order on the loopback
    /// address. Give the address of the map.
    ///
    /// The body names the regions in the order of the list. Each
    /// connection gets the whole body, and then the server closes it.
    fn serve_map(regions: &[serde_json::Value]) -> String {
        use std::io::{BufRead, Write};
        let entries: Vec<String> = regions
            .iter()
            .map(|region| format!("\"{}\":{region}", region["RegionID"]))
            .collect();
        let body = format!("{{\"Regions\":{{{}}}}}", entries.join(","));
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in socket.incoming() {
                let Ok(mut stream) = stream else { return };
                let Ok(read) = stream.try_clone() else { return };
                let mut reader = std::io::BufReader::new(read);
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|n| n > 0) && line != "\r\n" {
                    line.clear();
                }
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes());
            }
        });
        format!("http://127.0.0.1:{port}/derpmap.json")
    }

    /// The first start of a profile of the public relay source picks one
    /// region of a map with three regions. The start saves that region in
    /// the key file. A second start reads a map with the regions in the
    /// other order. It starts on the saved region, and the token stays.
    /// The node configuration of the saved keys names the saved region.
    /// The second start writes no key file, so the region is saved once.
    ///
    /// Falsification: let `start_saved` skip `save_region`. The key file
    /// then holds no region, and the region assertion goes RED. Let
    /// `node_config` pass no region. The configuration assertion then
    /// goes RED.
    #[test]
    fn lan_tailcat_the_region_is_saved_at_the_first_start() {
        let regions: Vec<serde_json::Value> = (0..3)
            .map(|index| {
                let mut region = start_test_relay();
                let id = lptr_transport::tailcat::OWN_REGION_ID + index;
                region["RegionID"] = serde_json::json!(id);
                region["RegionCode"] = serde_json::json!(format!("test{index}"));
                region["Nodes"][0]["RegionID"] = serde_json::json!(id);
                region
            })
            .collect();
        let ids: Vec<i32> = regions
            .iter()
            .filter_map(|region| region["RegionID"].as_i64())
            .filter_map(|id| i32::try_from(id).ok())
            .collect();
        let tmp = tempfile::TempDir::new().unwrap();
        let dir = tmp.path().join("tailcat-01");

        lptr_transport::tailcat::set_test_map_url(&serve_map(&regions));
        let node = start_saved(&dir, lptr_ipc::RELAY_PUBLIC).expect("the first start");
        let (region, token) = (node.region_id(), node.token());
        drop(node);
        assert!(ids.contains(&region), "a region of the map: {region}");
        assert_eq!(read_region(&dir), Some(region), "the region is saved");
        let saved = std::fs::read(dir.join(KEYS_FILE)).unwrap();
        let keys = load_or_create(&dir).expect("the saved keys");
        assert!(
            matches!(
                node_config(&keys, lptr_ipc::RELAY_PUBLIC).relay,
                lptr_transport::tailcat::TailcatRelay::Public { region_id: Some(id) } if id == region
            ),
            "the second start passes the saved region to the node"
        );
        drop(keys);

        let reversed: Vec<serde_json::Value> = regions.iter().rev().cloned().collect();
        lptr_transport::tailcat::set_test_map_url(&serve_map(&reversed));
        let node = start_saved(&dir, lptr_ipc::RELAY_PUBLIC).expect("the second start");
        assert_eq!(node.region_id(), region, "the saved region");
        assert!(*node.token() == *token, "the token stays");
        drop(node);
        // The compare prints a label only, never the bytes of the keys.
        assert!(
            std::fs::read(dir.join(KEYS_FILE)).unwrap() == saved,
            "the second start writes no key file"
        );
    }
}
