//! The peer store and the offer state of a Tailcat profile.
//!
//! Two linked Points exchange their path offers on the `path` stream of
//! a linked Session. An offer carries the connection token of the tunnel
//! server of the sender and the public key of the tunnel client that the
//! sender keeps for the receiver. The receiver checks the offer before it
//! saves it.
//!
//! The Service saves the state of each peer in
//! `peers/<device-id>.json` in the state folder of the profile. The file
//! holds the token of the peer, the public key of its tunnel client, the
//! private key of the own tunnel client for that peer, and the mark of
//! the confirmed offer. The file has mode 0600, and the folder has mode
//! 0700. Each write goes through a temporary file and one rename.
//!
//! No log line, no error text, and no IPC message holds a token or a
//! key. Each buffer that holds a token or a private key clears its bytes
//! at its drop.
//!
//! The offer state takes four events: a linked Session becomes active,
//! an offer arrives, the own offer changes, and the trust store changes.
//! Its outputs are a stream open, a file write, and the peer list of the
//! node.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lptr_identity::DeviceId;
use lptr_proto::{PATH_NETWORK_TAILCAT, PathMsg, decode_path_msg, encode_path_msg};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{key_text, version_number, wiped_key};

/// The name of the folder of the peer files in the state folder of a
/// profile.
pub const PEERS_DIR: &str = "peers";

/// The version of a peer file.
const PEER_VERSION: u32 = 1;

/// The size of the buffer of one peer file write.
///
/// A peer file holds a token of at most 1024 bytes, two key texts, and
/// one mark: under 1600 bytes. The serializer writes into this fixed
/// buffer and never grows it, so it frees no copy of a secret.
const PEER_TEXT_BYTES: usize = 4096;

/// The bound of each wait of one exchange.
///
/// An exchange waits for the answer of the gate, for the message of the
/// far end, and for its close.
pub const EXCHANGE_BOUND: Duration = Duration::from_secs(15);

/// The prefix of the text form of a public client key.
const CLIENT_KEY_PREFIX: &str = "nodekey:";

/// The cause of an offer whose relay servers lie outside the own relay
/// source. The profile shows it for that Point.
pub const CAUSE_RELAY_DIFFERS: &str = "relay_differs";

// ---------------------------------------------------------------------------
// The peer store
// ---------------------------------------------------------------------------

/// The saved state of one peer of a Tailcat profile.
///
/// Each secret field clears its text at its drop. The debug form names no
/// secret.
#[derive(Serialize, Deserialize)]
pub struct PeerFile {
    /// The version of the file.
    #[serde(deserialize_with = "version_number")]
    v: u32,
    /// The connection token of the tunnel server of the peer.
    #[serde(serialize_with = "key_text", deserialize_with = "wiped_key")]
    peer_token: Zeroizing<String>,
    /// The public key of the tunnel client of the peer.
    peer_client_key: String,
    /// The private key of the own tunnel client for the peer.
    #[serde(serialize_with = "key_text", deserialize_with = "wiped_key")]
    own_client_key: Zeroizing<String>,
    /// The mark of the own offer that the peer confirmed.
    #[serde(default)]
    confirmed_offer: Option<String>,
}

impl PeerFile {
    /// The connection token of the peer. It is a secret.
    pub fn peer_token(&self) -> &Zeroizing<String> {
        &self.peer_token
    }

    /// The public key of the tunnel client of the peer.
    pub fn peer_client_key(&self) -> &str {
        &self.peer_client_key
    }

    /// The private key of the own tunnel client for the peer.
    pub fn own_client_key(&self) -> &Zeroizing<String> {
        &self.own_client_key
    }

    /// The mark of the own offer that the peer confirmed.
    pub fn confirmed_offer(&self) -> Option<&str> {
        self.confirmed_offer.as_deref()
    }

    /// Whether both files hold the same values.
    fn same_as(&self, other: &PeerFile) -> bool {
        self.v == other.v
            && *self.peer_token == *other.peer_token
            && self.peer_client_key == other.peer_client_key
            && *self.own_client_key == *other.own_client_key
            && self.confirmed_offer == other.confirmed_offer
    }

    /// Whether each field has the form that this build writes.
    fn is_valid(&self) -> bool {
        self.v == PEER_VERSION
            && token_form(&self.peer_token)
            && client_key_bytes(&self.peer_client_key).is_some()
            && library::public_key(&self.own_client_key).is_some()
            && self.confirmed_offer.as_deref().is_none_or(is_mark)
    }
}

impl std::fmt::Debug for PeerFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerFile")
            .field("v", &self.v)
            .field("peer_client_key", &self.peer_client_key)
            .field("confirmed_offer", &self.confirmed_offer)
            .finish_non_exhaustive()
    }
}

/// The folder of the peer files of the profile folder `dir`.
pub fn peers_dir(dir: &Path) -> PathBuf {
    dir.join(PEERS_DIR)
}

/// The peer file of the Point `peer` in the profile folder `dir`.
pub fn peer_path(dir: &Path, peer: &DeviceId) -> PathBuf {
    peers_dir(dir).join(format!("{}.json", peer.full()))
}

/// Read the bytes of one peer file into a buffer that clears them.
///
/// The buffer has its full size before the read, so it never grows and
/// frees no copy. It holds one byte more than the write buffer. A file
/// that fills it is longer than any file of a write.
fn read_peer_bytes(path: &Path) -> Result<Zeroizing<Vec<u8>>, std::io::Error> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut bytes = Zeroizing::new(vec![0u8; PEER_TEXT_BYTES + 1]);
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

/// The peer state of the bytes of a peer file.
///
/// The write of this build makes no file that is longer than the write
/// buffer. Its file holds no backslash, starts with `{`, and is UTF-8. A
/// file without these marks gives `None`, before the decode. The decode
/// of such a file could copy a secret into a plain buffer or into its
/// error text.
fn parse_peer(bytes: &[u8]) -> Option<PeerFile> {
    if bytes.len() > PEER_TEXT_BYTES
        || bytes.contains(&b'\\')
        || bytes.trim_ascii_start().first() != Some(&b'{')
    {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let file: PeerFile = serde_json::from_str(text).ok()?;
    file.is_valid().then_some(file)
}

/// Read the peer file of `peer` in the profile folder `dir`.
///
/// A missing file gives `None`. A file that does not parse also gives
/// `None`, and the call deletes it: the next exchange writes it again.
pub fn load_peer(dir: &Path, peer: &DeviceId) -> Option<PeerFile> {
    load_path(&peer_path(dir, peer))
}

/// Read one peer file, and delete it when it does not parse.
fn load_path(path: &Path) -> Option<PeerFile> {
    let bytes = read_peer_bytes(path).ok()?;
    let parsed = parse_peer(&bytes);
    if parsed.is_none() {
        // The line names no path and no content of the file.
        tracing::debug!("a peer file of a Tailcat profile does not parse; the Service deletes it");
        let _ = std::fs::remove_file(path);
    }
    parsed
}

/// Read each peer file of the profile folder `dir`.
///
/// Each file that does not parse is deleted. A file whose name is no
/// Device ID stays out of the list.
pub fn saved_peers(dir: &Path) -> Vec<(DeviceId, PeerFile)> {
    let Ok(entries) = std::fs::read_dir(peers_dir(dir)) else {
        return Vec::new();
    };
    let mut peers = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(id) = name
            .to_str()
            .and_then(|name| name.strip_suffix(".json"))
            .and_then(|id| DeviceId::parse(id).ok())
        else {
            continue;
        };
        if let Some(file) = load_path(&entry.path()) {
            peers.push((id, file));
        }
    }
    peers.sort_by_key(|(id, _)| id.full());
    peers
}

/// Whether the peer file of `peer` in the profile folder `dir` has mode
/// 0600, and its folder mode 0700. A host without file modes answers
/// true.
fn private_modes(dir: &Path, peer: &DeviceId) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| {
            std::fs::metadata(path)
                .ok()
                .map(|meta| meta.permissions().mode() & 0o777)
        };
        mode(&peer_path(dir, peer)) == Some(0o600) && mode(&peers_dir(dir)) == Some(0o700)
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, peer);
        true
    }
}

/// Write the peer file of `peer` in the profile folder `dir`.
///
/// The call makes the peer folder with mode 0700 when it is missing. It
/// never makes the profile folder: a profile whose folder is gone gets no
/// file. The file takes mode 0600 at its creation and lands by one
/// rename. The error text names no secret.
fn write_peer(dir: &Path, peer: &DeviceId, file: &PeerFile) -> Result<(), std::io::Error> {
    let folder = peers_dir(dir);
    match std::fs::create_dir(&folder) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700))?;
    }
    let mut buffer = Zeroizing::new(vec![0u8; PEER_TEXT_BYTES]);
    let mut rest: &mut [u8] = &mut buffer[..];
    serde_json::to_writer_pretty(&mut rest, file)?;
    let len = PEER_TEXT_BYTES - rest.len();
    crate::network::hints::replace_file(&peer_path(dir, peer), &buffer[..len])
}

// ---------------------------------------------------------------------------
// The forms and the checks of an offer
// ---------------------------------------------------------------------------

/// Whether `token` has the form of a connection token: the text `tc` and
/// a base64url body, at most 1024 bytes.
pub fn token_form(token: &str) -> bool {
    token.len() <= lptr_proto::PATH_TOKEN_MAX_BYTES
        && token.strip_prefix("tc").is_some_and(|body| {
            !body.is_empty()
                && body
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// The text form of a public client key: `nodekey:` and 64 hex digits.
pub fn client_key_text(key: &[u8; lptr_proto::PATH_CLIENT_KEY_BYTES]) -> String {
    let mut text = String::with_capacity(CLIENT_KEY_PREFIX.len() + 2 * key.len());
    text.push_str(CLIENT_KEY_PREFIX);
    for byte in key {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// The bytes of the text form of a public client key.
pub fn client_key_bytes(text: &str) -> Option<[u8; lptr_proto::PATH_CLIENT_KEY_BYTES]> {
    let hex = text.strip_prefix(CLIENT_KEY_PREFIX)?;
    if hex.len() != 2 * lptr_proto::PATH_CLIENT_KEY_BYTES {
        return None;
    }
    let mut key = [0u8; lptr_proto::PATH_CLIENT_KEY_BYTES];
    for (i, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(key)
}

/// The mark of one own offer: the token and the public client key.
///
/// The mark is the SHA-256 digest of both values, as 64 hex digits. A
/// new token or a new client key gives a new mark. The mark tells no
/// part of the token.
pub fn offer_mark(token: &str, client_public: &str) -> String {
    use sha2::Digest;
    let mut digest = sha2::Sha256::new();
    digest.update(token.as_bytes());
    digest.update(b"\n");
    digest.update(client_public.as_bytes());
    digest
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Whether `text` has the form of an offer mark.
fn is_mark(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The relay nodes that the own profile takes in an offer.
///
/// Each relay source gives one list. For a relay server of the user, the
/// list holds the relay nodes of the own token. For the source `public`,
/// it holds each relay node of the public relay map. The own tunnel
/// server read that map at its start. A token passes on three conditions. It
/// names no region of the public map by its number. It holds one relay
/// node or more. Each node equals a node of the list.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RelaySource {
    /// The relay nodes of the source.
    nodes: Vec<RelayNode>,
}

/// One relay node of a token: the fields that decide the relay server
/// and its certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayNode {
    /// The host name of the relay server.
    pub host: String,
    /// The IPv4 address of the relay server, or an empty text.
    pub ipv4: String,
    /// The IPv6 address of the relay server, or an empty text.
    pub ipv6: String,
    /// The TCP port of the relay server.
    pub port: u16,
    /// The name that the certificate of the relay server holds, or an
    /// empty text.
    pub cert_name: String,
}

impl RelayNode {
    /// Whether both nodes name the same relay server with the same
    /// certificate. The host name ignores the letter case. Each other
    /// field must be equal.
    fn same_server(&self, other: &RelayNode) -> bool {
        self.host.eq_ignore_ascii_case(&other.host)
            && self.ipv4 == other.ipv4
            && self.ipv6 == other.ipv6
            && self.port == other.port
            && self.cert_name == other.cert_name
    }
}

impl RelaySource {
    /// The source of the list `nodes`.
    pub fn of_nodes(nodes: Vec<RelayNode>) -> Self {
        Self { nodes }
    }

    /// The source of the relay nodes of the own token.
    ///
    /// A token that the library does not read gives no node. The check
    /// then refuses each offer.
    pub fn of_token(own_token: &str) -> Self {
        Self::of_nodes(
            library::facts(own_token)
                .map(|facts| facts.relays)
                .unwrap_or_default(),
        )
    }

    /// The relay nodes of the source.
    pub fn nodes(&self) -> &[RelayNode] {
        &self.nodes
    }

    /// Whether the relay of a token belongs to this source.
    fn takes(&self, facts: &library::Facts) -> bool {
        facts.region_id == 0
            && !facts.relays.is_empty()
            && facts
                .relays
                .iter()
                .all(|relay| self.nodes.iter().any(|node| node.same_server(relay)))
    }
}

/// Why the receiver does not save an offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferFault {
    /// The token does not have the form of a connection token, or the
    /// library does not read it.
    Form,
    /// The token is longer than its bound.
    Bound,
    /// The relay of the token lies outside the own relay source.
    RelayDiffers,
    /// A relay server of the token skips the check of its certificate.
    Insecure,
}

impl OfferFault {
    /// The cause word of the fault, for the log line.
    pub fn cause(self) -> &'static str {
        match self {
            OfferFault::Form => "token_form",
            OfferFault::Bound => "token_bound",
            OfferFault::RelayDiffers => CAUSE_RELAY_DIFFERS,
            OfferFault::Insecure => "relay_insecure",
        }
    }
}

/// Check one offer token against the own relay source.
///
/// The checks run in order. One: the token has the form of a connection
/// token, at most 1024 bytes, and the library reads it. Two: the relay
/// of the token belongs to the own relay source, by the rules of
/// [`RelaySource`]. Three: no relay node of the token skips the check of
/// its certificate.
pub fn check_offer(token: &str, own: &RelaySource) -> Result<(), OfferFault> {
    if token.len() > lptr_proto::PATH_TOKEN_MAX_BYTES {
        return Err(OfferFault::Bound);
    }
    if !token_form(token) {
        return Err(OfferFault::Form);
    }
    let facts = library::facts(token).ok_or(OfferFault::Form)?;
    if !own.takes(&facts) {
        return Err(OfferFault::RelayDiffers);
    }
    if facts.insecure {
        return Err(OfferFault::Insecure);
    }
    Ok(())
}

/// The calls of the Tailcat library that the offer state makes.
///
/// A build without the Tailcat type has no library. Each call then gives
/// `None`, and the Service has no own offer.
mod library {
    use super::RelayNode;
    use zeroize::Zeroizing;

    /// The values of a token that the checks read.
    pub(super) struct Facts {
        /// The region number of the public relay map, or 0.
        pub(super) region_id: i64,
        /// The relay nodes of the token.
        pub(super) relays: Vec<RelayNode>,
        /// True when a relay node skips the check of its certificate.
        pub(super) insecure: bool,
    }

    /// The values of a token, or `None` when the library does not read
    /// it.
    #[cfg(feature = "net-tailcat")]
    pub(super) fn facts(token: &str) -> Option<Facts> {
        lptr_transport::tailcat::token_facts(token)
            .ok()
            .map(|facts| Facts {
                region_id: facts.region_id,
                relays: facts
                    .relays
                    .into_iter()
                    .map(|relay| RelayNode {
                        host: relay.host,
                        ipv4: relay.ipv4,
                        ipv6: relay.ipv6,
                        port: relay.port,
                        cert_name: relay.cert_name,
                    })
                    .collect(),
                insecure: facts.insecure,
            })
    }

    /// A build without the Tailcat type reads no token.
    #[cfg(not(feature = "net-tailcat"))]
    pub(super) fn facts(_token: &str) -> Option<Facts> {
        None
    }

    /// The text of the public key of a private client key.
    #[cfg(feature = "net-tailcat")]
    pub(super) fn public_key(private_key: &str) -> Option<String> {
        lptr_transport::tailcat::client_public_key(private_key).ok()
    }

    /// A build without the Tailcat type reads no key.
    #[cfg(not(feature = "net-tailcat"))]
    pub(super) fn public_key(_private_key: &str) -> Option<String> {
        None
    }

    /// A new private client key.
    #[cfg(feature = "net-tailcat")]
    pub(super) fn new_client_key() -> Option<Zeroizing<String>> {
        lptr_transport::tailcat::new_keys().ok().map(|(key, _)| key)
    }

    /// A build without the Tailcat type makes no key.
    #[cfg(not(feature = "net-tailcat"))]
    pub(super) fn new_client_key() -> Option<Zeroizing<String>> {
        None
    }
}

// ---------------------------------------------------------------------------
// The exchange
// ---------------------------------------------------------------------------

/// The life of the node of one profile.
///
/// A save and the call of the peer list hold the life while they run.
/// The end of the profile waits for such a step. A later step finds the
/// life ended and does nothing. So no step writes below the folder of a
/// profile after its end.
///
/// The life also keeps the order of the exchanges of the profile. Each
/// exchange takes a place when it starts. A save is refused when an
/// exchange with a later place already saved for the same peer. So an
/// older exchange never writes an old token over a newer one.
#[derive(Debug)]
pub(crate) struct ProfileLife(Mutex<LifeState>);

/// The state behind the guard of a [`ProfileLife`].
#[derive(Debug)]
struct LifeState {
    /// False after the end of the profile.
    live: bool,
    /// The place of the last exchange that started.
    last_place: u64,
    /// The place of the exchange that saved last, for each peer.
    saved_place: HashMap<DeviceId, u64>,
}

impl ProfileLife {
    /// The life of a node that runs.
    #[cfg(feature = "net-tailcat")]
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(LifeState {
            live: true,
            last_place: 0,
            saved_place: HashMap::new(),
        })))
    }

    /// Keep the profile alive for one step. `None` means that the
    /// profile ended.
    fn hold(&self) -> Option<std::sync::MutexGuard<'_, LifeState>> {
        let state = self.0.lock().ok()?;
        state.live.then_some(state)
    }

    /// The place of one exchange that starts now. A later exchange gets a
    /// higher place.
    fn place(&self) -> u64 {
        self.0.lock().map_or(0, |mut state| {
            state.last_place += 1;
            state.last_place
        })
    }

    /// End the profile. The call waits for a step that holds the life.
    #[cfg(feature = "net-tailcat")]
    pub(crate) fn end(&self) {
        if let Ok(mut state) = self.0.lock() {
            state.live = false;
        }
    }
}

/// The places where a test stops a step of the path exchange (test
/// hook).
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathStop {
    /// Before the save of an offer that passed its checks.
    Save,
    /// In the lookup of the own client key, after the read of the peer
    /// file.
    KeyLookup,
    /// In the call of the peer list, after the read of the saved peers.
    PeerList,
    /// In the install task of a node, before the call of the peer list.
    Install,
    /// In an exchange that this end opens, after the answer of the gate of
    /// the peer. [`PathHold::fail`] then makes the open fail.
    Open,
}

/// The longest stop at a [`PathStop`] (test hook).
#[cfg(any(test, feature = "test-util"))]
pub const HOLD_BOUND: Duration = Duration::from_secs(30);

/// One armed stop of the path exchange (test hook).
///
/// The first step that reaches the stop waits there until the release,
/// or until [`HOLD_BOUND`] passes. The hold records an end by the bound.
/// A release after that end fails the test. The step then went on with
/// no release, so the test did not hold the order that it names.
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug)]
pub struct PathHold {
    /// The stop of the hold. A failed release names it.
    stop: PathStop,
    /// One of the `HOLD_` states below.
    state: std::sync::atomic::AtomicU8,
}

/// No step reached the hold.
#[cfg(any(test, feature = "test-util"))]
const HOLD_ARMED: u8 = 0;
/// A step waits at the hold.
#[cfg(any(test, feature = "test-util"))]
const HOLD_REACHED: u8 = 1;
/// The test released the step.
#[cfg(any(test, feature = "test-util"))]
const HOLD_RELEASED: u8 = 2;
/// The bound ended the wait before the release.
#[cfg(any(test, feature = "test-util"))]
const HOLD_EXPIRED: u8 = 3;
/// The test released the step with a fault.
#[cfg(any(test, feature = "test-util"))]
const HOLD_FAULTED: u8 = 4;

#[cfg(any(test, feature = "test-util"))]
impl PathHold {
    /// An armed hold at `stop`.
    fn new(stop: PathStop) -> Self {
        Self {
            stop,
            state: std::sync::atomic::AtomicU8::new(HOLD_ARMED),
        }
    }

    /// Whether a step waits at the stop, or waited there.
    pub fn is_reached(&self) -> bool {
        self.state.load(std::sync::atomic::Ordering::SeqCst) != HOLD_ARMED
    }

    /// Let the step go on.
    ///
    /// # Panics
    ///
    /// The call fails the test when no step reached the stop. It also
    /// fails the test when the bound ended the wait before this call. The
    /// text names the stop.
    #[track_caller]
    pub fn release(&self) {
        self.end_with(HOLD_RELEASED);
    }

    /// Let the step go on with a fault. At [`PathStop::Open`], the open of
    /// the stream then fails. At each other stop, the call is a release.
    ///
    /// # Panics
    ///
    /// The call fails the test in the cases of [`Self::release`].
    #[track_caller]
    pub fn fail(&self) {
        self.end_with(HOLD_FAULTED);
    }

    /// End the wait of the step with the state `end`.
    #[track_caller]
    fn end_with(&self, end: u8) {
        use std::sync::atomic::Ordering;
        match self
            .state
            .compare_exchange(HOLD_REACHED, end, Ordering::SeqCst, Ordering::SeqCst)
        {
            Ok(_) | Err(HOLD_RELEASED | HOLD_FAULTED) => {}
            Err(HOLD_EXPIRED) => panic!(
                "the hold at {:?} ended by its bound of {:?} before its release",
                self.stop, HOLD_BOUND
            ),
            Err(_) => panic!("the hold at {:?} has no step at its release", self.stop),
        }
    }

    /// One look at the hold. The answer is `Some(fault)` when the wait
    /// ends. The release, a release with a fault, and the bound end it.
    /// An end by the bound is recorded.
    fn look(&self, deadline: std::time::Instant) -> Option<bool> {
        use std::sync::atomic::Ordering;
        match self.state.load(Ordering::SeqCst) {
            HOLD_RELEASED => Some(false),
            HOLD_FAULTED => Some(true),
            _ if std::time::Instant::now() >= deadline
                && self
                    .state
                    .compare_exchange(
                        HOLD_REACHED,
                        HOLD_EXPIRED,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    )
                    .is_ok() =>
            {
                Some(false)
            }
            _ => None,
        }
    }

    /// Mark the stop as reached, and block the thread until the release
    /// or the bound. The answer is true for a release with a fault.
    fn wait(&self) -> bool {
        self.state
            .store(HOLD_REACHED, std::sync::atomic::Ordering::SeqCst);
        let deadline = std::time::Instant::now() + HOLD_BOUND;
        loop {
            if let Some(fault) = self.look(deadline) {
                return fault;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// The form of [`Self::wait`] for a task. The task gives its thread
    /// back to the runtime while it waits.
    async fn wait_in_task(&self) -> bool {
        self.state
            .store(HOLD_REACHED, std::sync::atomic::Ordering::SeqCst);
        let deadline = std::time::Instant::now() + HOLD_BOUND;
        loop {
            if let Some(fault) = self.look(deadline) {
                return fault;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
}

/// The armed stops of the path exchange (test hook).
#[cfg(any(test, feature = "test-util"))]
#[derive(Debug, Default)]
struct PathHolds(Mutex<Vec<(PathStop, Arc<PathHold>)>>);

#[cfg(any(test, feature = "test-util"))]
impl PathHolds {
    /// Arm one stop at `stop`.
    fn arm(&self, stop: PathStop) -> Arc<PathHold> {
        let hold = Arc::new(PathHold::new(stop));
        if let Ok(mut armed) = self.0.lock() {
            armed.push((stop, Arc::clone(&hold)));
        }
        hold
    }

    /// Take the hold at `stop` when a test armed it. The first step there
    /// takes the stop.
    fn take(&self, stop: PathStop) -> Option<Arc<PathHold>> {
        self.0.lock().ok().and_then(|mut armed| {
            let at = armed.iter().position(|(armed, _)| *armed == stop)?;
            Some(armed.remove(at).1)
        })
    }

    /// Wait at `stop` when a test armed it. The answer is true for a
    /// release with a fault.
    fn wait_at(&self, stop: PathStop) -> bool {
        self.take(stop).is_some_and(|hold| hold.wait())
    }

    /// The form of [`Self::wait_at`] for a task.
    async fn wait_in_task_at(&self, stop: PathStop) -> bool {
        match self.take(stop) {
            Some(hold) => hold.wait_in_task().await,
            None => false,
        }
    }
}

/// The stream of one path exchange.
///
/// The Service gives the stream of a Session. A unit test gives a fake
/// stream.
pub(crate) trait PathStream {
    /// The next message body of the far end. `None` means that the
    /// stream closed or ended.
    async fn recv(&mut self) -> Option<Zeroizing<Vec<u8>>>;

    /// Send one message body. The answer is false when the stream is
    /// gone.
    async fn send(&mut self, body: Zeroizing<Vec<u8>>) -> bool;

    /// Close the stream.
    async fn close(&mut self);
}

/// The own side of one exchange: a Tailcat profile with a running node.
pub(crate) struct OwnSide {
    /// The connection token of the own tunnel server. It is a secret.
    pub(crate) token: Zeroizing<String>,
    /// The relay servers that the profile takes in an offer.
    pub(crate) source: RelaySource,
    /// The state folder of the profile.
    pub(crate) dir: PathBuf,
    /// The life of the node of the profile. A save needs it.
    pub(crate) life: Arc<ProfileLife>,
}

/// How one exchange ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExchangeEnd {
    /// The peer file holds the offer of the peer and the confirmed mark.
    Saved,
    /// The peer file already held the same offer and mark. The exchange
    /// wrote no file, and the node keeps its peer list.
    Kept,
    /// The exchange saved nothing, and nothing is wrong. The far end has
    /// no such network, or it does not know the stream.
    Nothing,
    /// The far end broke the order of the stream. The exchange saved
    /// nothing.
    Broken,
    /// The offer of the peer failed a check. The exchange saved nothing.
    Refused(OfferFault),
    /// The peer file could not be written.
    WriteFailed,
    /// An exchange that started later already saved for the peer. This
    /// exchange saved nothing. The Target sends no answer. The end asks
    /// for one more exchange.
    Older,
}

/// One offer of a peer that an exchange takes, with the own values that
/// its save keeps.
struct Offer<'a> {
    /// The connection token of the peer. It is a secret.
    token: &'a Zeroizing<String>,
    /// The public key of the tunnel client of the peer.
    client_key: &'a [u8; lptr_proto::PATH_CLIENT_KEY_BYTES],
    /// The private key of the own tunnel client for the peer.
    own_key: Zeroizing<String>,
    /// The mark of the own offer that went to the peer.
    mark: String,
}

/// The offer state of the Service.
///
/// The state holds the own client key and the cause of each peer. It
/// also keeps the order of the file writes.
///
/// The order of the locks of the path exchange is: the life of a
/// profile, then `own_keys`, then `causes`. The life also holds the order
/// of the exchanges of the profile. That order takes no lock of its own. The start of an exchange takes the life for its place only, and
/// it holds no other lock then. The node slot and the map of open
/// exchanges of [`TailcatPaths`] are short locks. No step takes another
/// lock while it holds one of them. No step holds one of them while it
/// waits for the life of a profile.
pub struct PathOffers {
    /// The own client key of each peer before its file exists, by the
    /// folder of the profile and the peer.
    ///
    /// Two exchanges with one peer can run at one time, one from each
    /// end. Both send the same client key, so the far end keeps the key
    /// that the near end saves. The lock covers the whole lookup (the
    /// file, then this map, then a new key). It also covers each write of
    /// a peer file with the removal of the key from this map. So each
    /// lookup sees either the key in this map or the saved file.
    /// A key enters the map only while the life of its profile holds.
    /// The end of the profile removes its keys.
    own_keys: Mutex<HashMap<(PathBuf, DeviceId), Zeroizing<String>>>,
    /// The cause of each peer whose last offer failed a check. A cause
    /// enters the map only while the life of its profile holds. The end of
    /// the profile clears the map: one profile runs a node at one time.
    causes: Mutex<HashMap<DeviceId, &'static str>>,
    /// The armed stops of the exchange (test hook).
    #[cfg(any(test, feature = "test-util"))]
    holds: PathHolds,
}

impl Default for PathOffers {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for PathOffers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PathOffers").finish_non_exhaustive()
    }
}

impl PathOffers {
    /// An offer state with no peer.
    pub fn new() -> Self {
        Self {
            own_keys: Mutex::new(HashMap::new()),
            causes: Mutex::new(HashMap::new()),
            #[cfg(any(test, feature = "test-util"))]
            holds: PathHolds::default(),
        }
    }

    /// Stop the next step that reaches `stop` (test hook).
    ///
    /// The step waits until the release of the hold, or until
    /// [`HOLD_BOUND`] passes. The wait blocks the thread of the step.
    #[cfg(any(test, feature = "test-util"))]
    pub fn hold_for_test(&self, stop: PathStop) -> Arc<PathHold> {
        self.holds.arm(stop)
    }

    /// Wait at `stop` when a test armed it (test hook).
    #[cfg(all(feature = "net-tailcat", any(test, feature = "test-util")))]
    pub(crate) fn wait_at(&self, stop: PathStop) {
        self.holds.wait_at(stop);
    }

    /// Hold the answer `opened` of the gate of the peer at
    /// [`PathStop::Open`] when a test armed it (test hook). A release with
    /// a fault closes the stream and gives a failed open.
    #[cfg(any(test, feature = "test-util"))]
    async fn hold_open(
        &self,
        opened: Result<crate::StreamHandle, crate::PathOpenEnd>,
    ) -> Result<crate::StreamHandle, crate::PathOpenEnd> {
        if !self.holds.wait_in_task_at(PathStop::Open).await {
            return opened;
        }
        if let Ok(stream) = opened {
            stream.close().await;
        }
        Err(crate::PathOpenEnd::NoAnswer)
    }

    /// The cause of the peer whose last offer failed check two.
    pub fn cause_of(&self, peer: &DeviceId) -> Option<&'static str> {
        self.causes
            .lock()
            .ok()
            .and_then(|causes| causes.get(peer).copied())
    }

    /// Forget the state of each peer outside `kept`.
    ///
    /// The trust store changed: a removed Point keeps no client key and
    /// no cause here.
    pub fn retain_peers(&self, kept: &dyn Fn(&DeviceId) -> bool) {
        if let Ok(mut keys) = self.own_keys.lock() {
            keys.retain(|(_, peer), _| kept(peer));
        }
        if let Ok(mut causes) = self.causes.lock() {
            causes.retain(|peer, _| kept(peer));
        }
    }

    /// Forget the client keys and the causes of the profile with the
    /// folder `dir`. The life of the profile ended before the call.
    #[cfg(feature = "net-tailcat")]
    pub(crate) fn forget_profile(&self, dir: &Path) {
        if let Ok(mut keys) = self.own_keys.lock() {
            keys.retain(|(folder, _), _| folder != dir);
        }
        if let Ok(mut causes) = self.causes.lock() {
            causes.clear();
        }
    }

    /// The private client key that the own side keeps for `peer`.
    ///
    /// The saved key comes first, then the key of a running exchange of
    /// the same profile. Else the call makes a new key and keeps it for
    /// the next exchange. The whole lookup runs under the life of the
    /// profile and the lock of the keys. A profile that ended keeps no
    /// new key.
    fn own_client_key(&self, own: &OwnSide, peer: &DeviceId) -> Option<Zeroizing<String>> {
        let life = own.life.hold();
        let mut keys = self.own_keys.lock().ok()?;
        if let Some(file) = load_peer(&own.dir, peer) {
            return Some(file.own_client_key.clone());
        }
        #[cfg(any(test, feature = "test-util"))]
        self.holds.wait_at(PathStop::KeyLookup);
        let slot = (own.dir.clone(), peer.clone());
        if let Some(key) = keys.get(&slot) {
            return Some(key.clone());
        }
        let key = library::new_client_key()?;
        if life.is_some() {
            keys.insert(slot, key.clone());
        }
        Some(key)
    }

    /// Whether the peer confirmed the current own offer.
    pub(crate) fn confirmed(&self, own: &OwnSide, peer: &DeviceId) -> bool {
        let Some(file) = load_peer(&own.dir, peer) else {
            return false;
        };
        let Some(public) = library::public_key(&file.own_client_key) else {
            return false;
        };
        file.confirmed_offer.as_deref() == Some(offer_mark(&own.token, &public).as_str())
    }

    /// The own offer for `peer`, with the mark that a confirmation
    /// saves.
    fn own_offer(
        &self,
        own: &OwnSide,
        peer: &DeviceId,
    ) -> Option<(PathMsg, Zeroizing<String>, String)> {
        let key = self.own_client_key(own, peer)?;
        let public = library::public_key(&key)?;
        let bytes = client_key_bytes(&public)?;
        let mark = offer_mark(&own.token, &public);
        let msg = PathMsg::Offer {
            network: PATH_NETWORK_TAILCAT.to_string(),
            token: own.token.clone(),
            client_key: bytes,
        };
        Some((msg, key, mark))
    }

    /// Run the exchange as the end that opened the stream.
    ///
    /// The opener sends its offer, reads one answer, and closes the
    /// stream. The close ends the stream at both ends. The opener then
    /// reads each message that the far end sent before the close. A
    /// second message breaks the order of the stream, and the opener
    /// saves nothing. Else a valid offer of the peer lands in the peer
    /// file with the mark of the sent offer. Three events end the
    /// stream. They are the end of the queue, the end of the Session, and
    /// the end of the wait bound.
    ///
    /// A far end with no Tailcat profile answers `path_none`, and the
    /// call saves nothing. A far end that closes the stream with no
    /// answer leaves nothing saved and no error.
    pub(crate) async fn open<S: PathStream>(
        &self,
        stream: &mut S,
        own: &OwnSide,
        peer: &DeviceId,
    ) -> ExchangeEnd {
        let place = own.life.place();
        let Some((offer, own_key, mark)) = self.own_offer(own, peer) else {
            stream.close().await;
            return ExchangeEnd::Nothing;
        };
        let Ok(body) = encode_path_msg(&offer) else {
            stream.close().await;
            return ExchangeEnd::Nothing;
        };
        if !stream.send(body).await {
            return ExchangeEnd::Nothing;
        }
        let answer = match tokio::time::timeout(EXCHANGE_BOUND, stream.recv()).await {
            Ok(Some(body)) => decode_path_msg(&body),
            // The far end closed the stream with no answer.
            Ok(None) => return ExchangeEnd::Nothing,
            Err(_) => {
                stream.close().await;
                return ExchangeEnd::Broken;
            }
        };
        stream.close().await;
        // A message that the far end sent before the close is still in
        // the queue. The queue ends after the close.
        let mut second = false;
        while let Ok(Some(_)) = tokio::time::timeout(EXCHANGE_BOUND, stream.recv()).await {
            second = true;
        }
        match answer {
            _ if second => ExchangeEnd::Broken,
            Ok(PathMsg::Offer {
                network,
                token,
                client_key,
            }) if network == PATH_NETWORK_TAILCAT => {
                let offer = Offer {
                    token: &token,
                    client_key: &client_key,
                    own_key,
                    mark,
                };
                self.take_offer(own, peer, offer, place).await
            }
            Ok(_) => {
                tracing::debug!(
                    "the peer {} answered with no offer of this network",
                    peer.short()
                );
                ExchangeEnd::Nothing
            }
            Err(error) => refused_body(peer, error),
        }
    }

    /// Run the exchange as the Target of the stream.
    ///
    /// The Target reads one message and answers with one message. A
    /// valid offer of the peer lands in the peer file first, with the
    /// mark of the own offer. The Target then answers with its own offer.
    /// So the answer is the proof of the save. A failed save sends no
    /// answer and closes the stream. An offer that fails a check gets the
    /// own offer as the answer, and nothing is saved. The answer is
    /// `path_none` when the Target has no Tailcat profile or the offer
    /// names another network.
    ///
    /// The Target then waits for the end of the stream, up to its wait
    /// bound. A second message closes the stream, and a save stays. A
    /// body that does not parse closes the stream with no answer and no
    /// save. A body over a bound does the same.
    pub(crate) async fn answer<S: PathStream>(
        &self,
        stream: &mut S,
        own: Option<&OwnSide>,
        peer: &DeviceId,
    ) -> ExchangeEnd {
        let place = own.map_or(0, |own| own.life.place());
        let first = match tokio::time::timeout(EXCHANGE_BOUND, stream.recv()).await {
            Ok(Some(body)) => decode_path_msg(&body),
            Ok(None) => return ExchangeEnd::Nothing,
            Err(_) => {
                stream.close().await;
                return ExchangeEnd::Broken;
            }
        };
        let first = match first {
            Ok(first) => first,
            Err(error) => {
                stream.close().await;
                return refused_body(peer, error);
            }
        };
        let (reply, end) = match (first, own) {
            (
                PathMsg::Offer {
                    network,
                    token,
                    client_key,
                },
                Some(own),
            ) if network == PATH_NETWORK_TAILCAT => match self.own_offer(own, peer) {
                Some((offer, own_key, mark)) => {
                    let taken = Offer {
                        token: &token,
                        client_key: &client_key,
                        own_key,
                        mark,
                    };
                    let end = self.take_offer(own, peer, taken, place).await;
                    if matches!(end, ExchangeEnd::WriteFailed | ExchangeEnd::Older) {
                        stream.close().await;
                        return end;
                    }
                    (offer, end)
                }
                None => (PathMsg::None { network }, ExchangeEnd::Nothing),
            },
            (PathMsg::Offer { network, .. }, _) | (PathMsg::None { network }, _) => {
                (PathMsg::None { network }, ExchangeEnd::Nothing)
            }
        };
        let Ok(body) = encode_path_msg(&reply) else {
            stream.close().await;
            return end;
        };
        if !stream.send(body).await {
            return end;
        }
        // The opener closes the stream after the answer. A second message
        // breaks the order of the stream. The close, the end of the
        // Session, and the end of the bound each end the stream.
        let second = matches!(
            tokio::time::timeout(EXCHANGE_BOUND, stream.recv()).await,
            Ok(Some(_))
        );
        stream.close().await;
        match end {
            ExchangeEnd::Saved | ExchangeEnd::Kept if second => {
                tracing::debug!(
                    "the path stream of {} broke its order; the save stays",
                    peer.short()
                );
                end
            }
            _ if second => ExchangeEnd::Broken,
            _ => end,
        }
    }

    /// Check one offer of `peer`, and save it with the mark of the own
    /// offer that went to the peer.
    ///
    /// A failed check saves nothing, and it writes one line with the
    /// cause and no token. Check two sets the cause `relay_differs` for
    /// the peer. A saved offer clears the cause. `place` is the place of
    /// the exchange in the order of the profile. An exchange with a later
    /// place that saved for the peer refuses this save.
    async fn take_offer(
        &self,
        own: &OwnSide,
        peer: &DeviceId,
        offer: Offer<'_>,
        place: u64,
    ) -> ExchangeEnd {
        let Offer {
            token,
            client_key,
            own_key,
            mark,
        } = offer;
        if let Err(fault) = check_offer(token, &own.source) {
            tracing::debug!(
                "the path offer of {} is not saved: {}",
                peer.short(),
                fault.cause()
            );
            if fault == OfferFault::RelayDiffers
                && let Some(_life) = own.life.hold()
                && let Ok(mut causes) = self.causes.lock()
            {
                causes.insert(peer.clone(), CAUSE_RELAY_DIFFERS);
            }
            return ExchangeEnd::Refused(fault);
        }
        #[cfg(any(test, feature = "test-util"))]
        self.holds.wait_in_task_at(PathStop::Save).await;
        let file = PeerFile {
            v: PEER_VERSION,
            peer_token: token.clone(),
            peer_client_key: client_key_text(client_key),
            own_client_key: own_key,
            confirmed_offer: Some(mark),
        };
        // The profile stays alive while the save runs. A profile that
        // ended takes no file.
        let Some(mut life) = own.life.hold() else {
            tracing::debug!(
                "the path offer of {} is not saved: the profile ended",
                peer.short()
            );
            return ExchangeEnd::WriteFailed;
        };
        if life.saved_place.get(peer).is_some_and(|last| *last > place) {
            tracing::debug!(
                "the path offer of {} is not saved: a later exchange saved first",
                peer.short()
            );
            return ExchangeEnd::Older;
        }
        // The write and the removal of the key from the map of the keys
        // run under one lock. A file that holds the same values with the
        // private modes stays.
        let written = match self.own_keys.lock() {
            Ok(mut keys) => {
                let same = load_peer(&own.dir, peer).is_some_and(|old| old.same_as(&file))
                    && private_modes(&own.dir, peer);
                let written = if same {
                    Ok(false)
                } else {
                    write_peer(&own.dir, peer, &file).map(|()| true)
                };
                if written.is_ok() {
                    keys.remove(&(own.dir.clone(), peer.clone()));
                    life.saved_place.insert(peer.clone(), place);
                }
                written
            }
            Err(_) => Err(std::io::Error::other("the lock of the keys")),
        };
        let wrote = match written {
            Ok(wrote) => wrote,
            Err(e) => {
                tracing::debug!(
                    "the path offer of {} is not saved: the peer file: {}",
                    peer.short(),
                    e.kind()
                );
                return ExchangeEnd::WriteFailed;
            }
        };
        if let Ok(mut causes) = self.causes.lock() {
            causes.remove(peer);
        }
        if wrote {
            ExchangeEnd::Saved
        } else {
            ExchangeEnd::Kept
        }
    }
}

/// The end of an exchange whose message body did not decode.
///
/// The call writes one line with the cause and no part of the body. A
/// token over its bound gives the fault of check one. Each other body
/// breaks the order of the stream.
fn refused_body(peer: &DeviceId, error: lptr_proto::PathMsgError) -> ExchangeEnd {
    let (cause, end) = match error {
        lptr_proto::PathMsgError::TokenBound => (
            OfferFault::Bound.cause(),
            ExchangeEnd::Refused(OfferFault::Bound),
        ),
        _ => ("message_form", ExchangeEnd::Broken),
    };
    tracing::debug!("the path message of {} is not taken: {cause}", peer.short());
    end
}

// ---------------------------------------------------------------------------
// The paths of the Service
// ---------------------------------------------------------------------------

impl PathStream for crate::StreamHandle {
    /// Each body that the exchange reads goes into its clearing owner at
    /// once.
    async fn recv(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        loop {
            match crate::StreamHandle::recv(self).await {
                Some(crate::StreamEvent::Data(body)) => return Some(Zeroizing::new(body)),
                // The path stream carries no credit, so no report comes.
                Some(crate::StreamEvent::Credit(_)) => continue,
                Some(crate::StreamEvent::Closed) | None => return None,
            }
        }
    }

    /// The body stays in its owner until the stream layer has room for
    /// it. The permit then moves the buffer itself into the stream layer,
    /// so the adapter makes no copy. A Session that ended takes nothing,
    /// and the owner clears the body at its drop.
    async fn send(&mut self, mut body: Zeroizing<Vec<u8>>) -> bool {
        let Ok(permit) = crate::StreamHandle::reserve(self).await else {
            return false;
        };
        permit.send(std::mem::take(&mut *body));
        true
    }

    async fn close(&mut self) {
        crate::StreamHandle::close(self).await;
    }
}

/// The running node of the Tailcat profile of the Service.
#[cfg(feature = "net-tailcat")]
struct NodeSlot {
    /// The ID of the profile.
    profile_id: String,
    /// The state folder of the profile.
    dir: PathBuf,
    /// The relay nodes of the relay source of the node. The install
    /// reads them one time from the node.
    source: RelaySource,
    /// The life of the node. The end of the slot ends it.
    life: Arc<ProfileLife>,
    /// The stack of the node. The Service owns it: a closed profile
    /// leaves only this weak reference.
    stack: std::sync::Weak<dyn lptr_transport::stack::NetworkStack>,
}

/// The path exchange of a Service.
///
/// The value holds the offer state, the running node of the Tailcat
/// profile, and the trust store. The gate gives it each `path` stream of
/// a peer. The Service gives it each stream that it opens.
pub struct TailcatPaths {
    /// The offer state.
    offers: PathOffers,
    /// The running node of the Tailcat profile, if any.
    #[cfg(feature = "net-tailcat")]
    node: Mutex<Option<NodeSlot>>,
    /// The trust store of the Service. A peer entry needs a record.
    #[cfg(feature = "net-tailcat")]
    trust_store: Arc<Mutex<lptr_trust::store::TrustStore>>,
    /// The peers with an open exchange of this end. The value is true
    /// when a trigger met the open exchange. The end of the exchange then
    /// opens one more.
    opening: Mutex<HashMap<DeviceId, bool>>,
}

/// The Session senders of the Service, by peer.
pub(crate) type SessionSenders =
    Arc<Mutex<HashMap<DeviceId, tokio::sync::mpsc::Sender<crate::SessionCmd>>>>;

#[cfg(not(feature = "net-tailcat"))]
impl Default for TailcatPaths {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for TailcatPaths {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailcatPaths").finish_non_exhaustive()
    }
}

/// The mark of one exchange that this end opened. Its end lets a later
/// trigger open the next exchange.
pub(crate) struct OpeningMark {
    paths: Arc<TailcatPaths>,
    peer: DeviceId,
    /// False after [`Self::end`].
    open: bool,
}

impl OpeningMark {
    /// End the mark. The answer is true when a trigger met the exchange
    /// while it ran: the caller then opens one more exchange.
    fn end(mut self) -> bool {
        self.open = false;
        self.paths
            .opening
            .lock()
            .ok()
            .and_then(|mut opening| opening.remove(&self.peer))
            .unwrap_or(false)
    }
}

impl Drop for OpeningMark {
    fn drop(&mut self) {
        if self.open
            && let Ok(mut opening) = self.paths.opening.lock()
        {
            opening.remove(&self.peer);
        }
    }
}

impl TailcatPaths {
    /// The path exchange of a Service with its trust store.
    ///
    /// A build without the Tailcat type has no node and takes no trust
    /// store.
    pub fn new(
        #[cfg(feature = "net-tailcat")] trust_store: Arc<Mutex<lptr_trust::store::TrustStore>>,
    ) -> Self {
        Self {
            offers: PathOffers::new(),
            #[cfg(feature = "net-tailcat")]
            node: Mutex::new(None),
            #[cfg(feature = "net-tailcat")]
            trust_store,
            opening: Mutex::new(HashMap::new()),
        }
    }

    /// The offer state.
    pub fn offers(&self) -> &PathOffers {
        &self.offers
    }

    /// The ID of the profile whose node the slot holds (test hook).
    #[cfg(any(test, feature = "test-util"))]
    pub fn node_profile_for_test(&self) -> Option<String> {
        #[cfg(feature = "net-tailcat")]
        {
            self.node
                .lock()
                .ok()
                .and_then(|node| node.as_ref().map(|slot| slot.profile_id.clone()))
        }
        #[cfg(not(feature = "net-tailcat"))]
        None
    }

    /// Take the running node of a Tailcat profile.
    ///
    /// The call is short and calls no function of the node beyond the read
    /// of its relay list. The Service calls it together with the install
    /// of the stack. So a later end of the profile finds the slot. The
    /// caller then gives the saved peer entries to the node
    /// ([`Self::apply_peers`]). It also opens an exchange with each linked
    /// Point that has an open Session.
    #[cfg(feature = "net-tailcat")]
    pub fn set_node(
        &self,
        profile_id: &str,
        dir: &Path,
        stack: &Arc<dyn lptr_transport::stack::NetworkStack>,
    ) {
        let source = stack
            .as_tailcat()
            .map(|node| {
                RelaySource::of_nodes(
                    node.relay_nodes()
                        .iter()
                        .map(|relay| RelayNode {
                            host: relay.host.clone(),
                            ipv4: relay.ipv4.clone(),
                            ipv6: relay.ipv6.clone(),
                            port: relay.port,
                            cert_name: relay.cert_name.clone(),
                        })
                        .collect(),
                )
            })
            .unwrap_or_default();
        let old = self.node.lock().ok().and_then(|mut node| {
            node.replace(NodeSlot {
                profile_id: profile_id.to_string(),
                dir: dir.to_path_buf(),
                source,
                life: ProfileLife::new(),
                stack: Arc::downgrade(stack),
            })
        });
        if let Some(old) = old {
            old.life.end();
        }
    }

    /// Forget the node of the profile `profile_id`.
    ///
    /// The call ends the life of the node. It waits for a save or a call
    /// of the peer list that runs. After the call, no step of the
    /// exchange writes below the folder of the profile.
    pub fn clear_node(&self, profile_id: &str) {
        #[cfg(feature = "net-tailcat")]
        {
            let ended = self.node.lock().ok().and_then(|mut node| {
                if node
                    .as_ref()
                    .is_some_and(|slot| slot.profile_id == profile_id)
                {
                    node.take()
                } else {
                    None
                }
            });
            if let Some(slot) = ended {
                slot.life.end();
                self.offers.forget_profile(&slot.dir);
            }
        }
        #[cfg(not(feature = "net-tailcat"))]
        let _ = profile_id;
    }

    /// The own side of an exchange, while a node runs.
    pub(crate) fn own_side(&self) -> Option<OwnSide> {
        #[cfg(feature = "net-tailcat")]
        {
            let (stack, dir, source, life) = {
                let node = self.node.lock().ok()?;
                let slot = node.as_ref()?;
                (
                    slot.stack.upgrade()?,
                    slot.dir.clone(),
                    slot.source.clone(),
                    Arc::clone(&slot.life),
                )
            };
            let token = stack.as_tailcat()?.token();
            Some(OwnSide {
                token,
                source,
                dir,
                life,
            })
        }
        #[cfg(not(feature = "net-tailcat"))]
        None
    }

    /// Whether this end opens an exchange with `peer` now.
    ///
    /// The call needs three facts. A node runs. The peer did not confirm
    /// the current own offer. No exchange of this end with the peer runs.
    /// The answer holds the mark of the new exchange.
    ///
    /// A call that meets an open exchange with the peer keeps one more
    /// exchange as wanted. The end of the open exchange reads it. So no
    /// trigger is lost while an exchange runs.
    pub(crate) fn begin_offer(self: &Arc<Self>, peer: &DeviceId) -> Option<(OpeningMark, OwnSide)> {
        let own = self.own_side()?;
        if self.offers.confirmed(&own, peer) {
            return None;
        }
        let mut opening = self.opening.lock().ok()?;
        if let Some(wanted) = opening.get_mut(peer) {
            *wanted = true;
            return None;
        }
        opening.insert(peer.clone(), false);
        Some((
            OpeningMark {
                paths: Arc::clone(self),
                peer: peer.clone(),
                open: true,
            },
            own,
        ))
    }

    /// Open a path exchange with one linked Point, when one is due.
    ///
    /// The exchange runs on the open Session of the Point in `sessions`,
    /// in its own task. It dials nothing. Each end of the exchange reads
    /// the wanted mark of [`Self::begin_offer`]. The ends are a save, a
    /// kept file, a refusal, a failed open, and a lost Session. When the
    /// mark is set, the end opens one more exchange on the Session that
    /// is open then. An `Older` end asks for one more exchange too. An
    /// offer that the peer refused and a `path_none` answer set nothing,
    /// so they start no loop.
    pub(crate) fn offer_path(self: &Arc<Self>, sessions: &SessionSenders, peer: &DeviceId) {
        let Some((mark, own)) = self.begin_offer(peer) else {
            return;
        };
        let sender = sessions
            .lock()
            .ok()
            .and_then(|senders| senders.get(peer).cloned());
        let paths = Arc::clone(self);
        let sessions = Arc::clone(sessions);
        let peer = peer.clone();
        tokio::spawn(async move {
            let again = match sender {
                None => mark.end(),
                Some(sender) => match paths.opened(&sender).await {
                    Ok(mut stream) => {
                        let end = paths.offers.open(&mut stream, &own, &peer).await;
                        let wanted = mark.end();
                        paths.settle(&peer, end).await;
                        wanted || end == ExchangeEnd::Older
                    }
                    Err(end) => {
                        tracing::debug!("no path exchange with {}: {}", peer.short(), end.as_str());
                        mark.end()
                    }
                },
            };
            if again {
                paths.offer_path(&sessions, &peer);
            }
        });
    }

    /// Give the saved peer entries to the node.
    ///
    /// Each peer needs a record in the trust store. The call blocks for
    /// the calls of the node. Two calls run one after the other, and each
    /// one reads the saved peers inside its own step. The answer is false
    /// when no node runs or the node refused the list.
    pub fn apply_peers(&self) -> bool {
        #[cfg(feature = "net-tailcat")]
        {
            let Some((stack, dir, life)) = self.node.lock().ok().and_then(|node| {
                node.as_ref().and_then(|slot| {
                    Some((
                        slot.stack.upgrade()?,
                        slot.dir.clone(),
                        Arc::clone(&slot.life),
                    ))
                })
            }) else {
                return false;
            };
            let Some(node) = stack.as_tailcat() else {
                return false;
            };
            // The read of the saved peers and the call of the node are one
            // step. The step holds the life of the profile. A second call waits,
            // so an older list never lands after a newer one. The node
            // takes the list only while the profile lives.
            let Some(_live) = life.hold() else {
                return false;
            };
            let names: HashMap<DeviceId, String> = match self.trust_store.lock() {
                Ok(store) => saved_peers(&dir)
                    .iter()
                    .filter_map(|(id, _)| {
                        store
                            .get(id)
                            .map(|record| (id.clone(), record.display_name.clone()))
                    })
                    .collect(),
                Err(_) => return false,
            };
            let entries: Vec<lptr_transport::tailcat::TailcatPeer> = saved_peers(&dir)
                .into_iter()
                .filter_map(|(id, file)| {
                    let name = names.get(&id)?.clone();
                    Some(lptr_transport::tailcat::TailcatPeer {
                        name,
                        token: file.peer_token,
                        client_key: file.peer_client_key,
                        own_client_key: file.own_client_key,
                    })
                })
                .collect();
            #[cfg(any(test, feature = "test-util"))]
            self.offers.wait_at(PathStop::PeerList);
            match node.set_peers(entries) {
                Ok(()) => true,
                Err(e) => {
                    tracing::debug!("the peer list of the Tailcat node: {e}");
                    false
                }
            }
        }
        #[cfg(not(feature = "net-tailcat"))]
        false
    }

    /// Give the outcome of one exchange to the node and to the log.
    async fn settle(self: &Arc<Self>, peer: &DeviceId, end: ExchangeEnd) {
        match end {
            ExchangeEnd::Saved => {
                let paths = Arc::clone(self);
                let _ = tokio::task::spawn_blocking(move || paths.apply_peers()).await;
                tracing::debug!("the path offer of {} is saved", peer.short());
            }
            ExchangeEnd::Broken => {
                tracing::debug!(
                    "the path stream of {} broke its order; nothing is saved",
                    peer.short()
                );
            }
            ExchangeEnd::Kept
            | ExchangeEnd::Nothing
            | ExchangeEnd::Refused(_)
            | ExchangeEnd::WriteFailed
            | ExchangeEnd::Older => {}
        }
    }

    /// Open a path stream on the Session of `sender`, and read the answer
    /// of the gate of the peer.
    async fn opened(
        &self,
        sender: &tokio::sync::mpsc::Sender<crate::SessionCmd>,
    ) -> Result<crate::StreamHandle, crate::PathOpenEnd> {
        let opened = crate::open_path_stream(sender).await;
        #[cfg(any(test, feature = "test-util"))]
        let opened = self.offers.hold_open(opened).await;
        opened
    }

    /// Answer one `path` stream that a peer opened.
    ///
    /// A Service with no running Tailcat node answers `path_none`. An
    /// `Older` end asks for one more exchange on the Session of the peer
    /// in `sessions`.
    pub(crate) async fn answer_stream(
        self: Arc<Self>,
        mut stream: crate::StreamHandle,
        peer: DeviceId,
        sessions: SessionSenders,
    ) {
        let own = self.own_side();
        let end = self.offers.answer(&mut stream, own.as_ref(), &peer).await;
        self.settle(&peer, end).await;
        if end == ExchangeEnd::Older {
            self.offer_path(&sessions, &peer);
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "net-tailcat")]
    use super::ProfileLife;
    use super::{HOLD_REACHED, PathHold, PathStop};

    /// The text of the panic of one release of `hold`, or nothing.
    fn release_text(hold: &PathHold) -> Option<String> {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hold.release()))
            .err()
            .and_then(|panic| panic.downcast_ref::<String>().cloned())
    }

    /// A hold that its bound ended fails its release, and the text names
    /// the stop. A hold that no step reached fails its release too.
    ///
    /// Falsification: let `PathHold::release` pass after the end by the
    /// bound. The first release then passes, and the test goes RED.
    #[test]
    fn a_hold_fails_its_release_after_the_bound_or_with_no_step() {
        let ended = PathHold::new(PathStop::Save);
        ended
            .state
            .store(HOLD_REACHED, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            ended.look(std::time::Instant::now()),
            Some(false),
            "the bound ends the wait"
        );
        let text = release_text(&ended).expect("the release of an ended hold fails");
        assert!(text.contains("Save") && text.contains("bound"), "{text}");

        let unreached = PathHold::new(PathStop::PeerList);
        let text = release_text(&unreached).expect("the release of an unreached hold fails");
        assert!(
            text.contains("PeerList") && text.contains("no step"),
            "{text}"
        );

        let released = PathHold::new(PathStop::Open);
        released
            .state
            .store(HOLD_REACHED, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(release_text(&released), None, "a release in time passes");
        assert_eq!(released.look(std::time::Instant::now()), Some(false));
    }

    /// The end of a profile life waits for a step that holds the life. The
    /// step sees the live profile for its whole time, and the life is over
    /// after the end.
    ///
    /// Falsification: let `ProfileLife::end` take the lock with `try_lock`.
    /// The end then returns at once and leaves the life on, and the test
    /// goes RED.
    #[cfg(feature = "net-tailcat")]
    #[test]
    fn the_end_of_a_life_waits_for_a_running_step() {
        let life = ProfileLife::new();
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let step = {
            let life = std::sync::Arc::clone(&life);
            std::thread::spawn(move || {
                let guard = life.hold().expect("the life holds");
                held_tx.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(300));
                drop(guard);
            })
        };
        held_rx.recv().unwrap();
        let clock = std::time::Instant::now();
        life.end();
        let waited = clock.elapsed();
        step.join().unwrap();
        assert!(life.hold().is_none(), "the life is over after the end");
        assert!(
            waited >= std::time::Duration::from_millis(200),
            "the end waits for the step: {waited:?}"
        );
    }
}
